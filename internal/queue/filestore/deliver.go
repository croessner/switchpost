package filestore

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// Candidate is queue.Candidate.
type Candidate = queue.Candidate

// ActiveLease is queue.ActiveLease.
type ActiveLease = queue.ActiveLease

// Candidates lists due work in due order, at most limit groups. It changes
// nothing; Lease decides atomically.
func (s *Store) Candidates(limit int) []Candidate {
	return s.Select(limit, func(*Candidate) bool { return true })
}

// Select lists due work in due order, at most limit groups that keep
// accepts. keep runs under the store lock: it may narrow c.Rcpts (keeping
// c.Addrs in step) but must not call the store. Every due group is
// considered, so a blocked destination never hides work behind it
// (ARCHITECTURE §5 "Delivery slots").
func (s *Store) Select(limit int, keep func(c *Candidate) bool) []Candidate {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed || limit <= 0 {
		return nil
	}

	all := s.dueGroups(s.now())
	out := all[:0]

	for i := range all {
		if len(out) == limit {
			break
		}

		if keep(&all[i]) && len(all[i].Rcpts) > 0 {
			out = append(out, all[i])
		}
	}

	return out
}

func (s *Store) dueGroups(now time.Time) []Candidate {
	slots := map[string]int{}
	for _, l := range s.st.Leases {
		slots[l.QID]++
	}

	var out []Candidate

	for _, qid := range sortedKeys(s.st.Jobs) {
		j := s.st.Jobs[qid]
		if j.ContentReleased || slots[qid] >= queue.MaxSlotsPerMessage {
			continue
		}

		type group struct {
			route  string
			hidden bool
		}

		byRoute := map[group]*Candidate{}

		var routes []group // in recipient order, for a stable result

		for i, r := range j.Rcpts {
			if !due(r, now) {
				continue
			}

			route := group{j.RouteOf(i), j.Env.Recipients[i].Hidden()}

			c := byRoute[route]
			if c == nil {
				c = &Candidate{QID: queue.QueueID(qid), Route: route.route, Retry: true, Due: r.Due, Hidden: route.hidden, Class: j.Env.Class}
				byRoute[route] = c
				routes = append(routes, route)
			}

			if len(c.Rcpts) < queue.MaxBundle {
				c.Rcpts = append(c.Rcpts, i)
				c.Addrs = append(c.Addrs, j.Env.Recipients[i].Effective)
				c.Bound = append(c.Bound, r.Binding)
				c.Selected = append(c.Selected, r.Selected)
				c.Retry = c.Retry && r.Attempts > 0
				c.Due = minTime(c.Due, r.Due)
			}
		}

		for _, route := range routes {
			out = append(out, *byRoute[route])
		}
	}

	sort.SliceStable(out, func(a, b int) bool { return out[a].Due.Before(out[b].Due) })

	return out
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}

	return a
}

// due reports a recipient that may be reserved: ready, deferred or
// uncertain, due, not held and within its lifetime.
func due(r RecipientInfo, now time.Time) bool {
	switch r.State {
	case queue.StateReady, queue.StateDeferred, queue.StateUncertain:
		return !r.Due.After(now) && len(r.Locks) == 0 && now.Before(r.Expires)
	default:
		return false
	}
}

func (s *Store) slots(qid string) int {
	n := 0

	for _, l := range s.st.Leases {
		if l.QID == qid {
			n++
		}
	}

	return n
}

// Cursor returns the number of successful assignments; the scheduler
// derives the 3:1 position from it.
func (s *Store) Cursor() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return 0
	}

	return s.st.Cursor
}

// Lease reserves the candidate's recipients for one attempt. Every
// recipient must still be due and unreserved and share the candidate's
// route, and the job's lifetime must not have ended, or the call fails
// with queue.ErrNotDue and changes nothing. The retry class is derived from
// the state. The lease, the attempt count and the cursor step are one
// durable record.
func (s *Store) Lease(c Candidate) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return Lease{}, queue.ErrFailed
	}

	if c.Judged > 0 && c.Judged != s.st.Cursor+1 {
		return Lease{}, queue.ErrRaced
	}

	now := s.now()

	j := s.st.Jobs[string(c.QID)]
	if j == nil || j.ContentReleased || len(c.Rcpts) == 0 || len(c.Rcpts) > queue.MaxBundle || s.slots(string(c.QID)) >= queue.MaxSlotsPerMessage {
		return Lease{}, queue.ErrNotDue
	}

	retry, ok := leasable(j, c, now)
	if !ok {
		return Lease{}, queue.ErrNotDue
	}

	// The fixed end bounds every renewal: the maximum attempt duration,
	// capped by the shortest remaining lifetime of the leased recipients.
	fixedEnd := now.Add(s.cfg.Tuning.LeaseMax)
	for _, i := range c.Rcpts {
		fixedEnd = minTime(fixedEnd, j.Rcpts[i].Expires)
	}

	r := &record{
		T: recLease, QID: string(c.QID), Token: string(queue.NewAcceptanceID()), Attempt: s.st.Attempt + 1,
		Deadline: minTime(now.Add(s.cfg.Tuning.LeaseDuration), fixedEnd), FixedEnd: fixedEnd,
		Rcpts: append([]int(nil), c.Rcpts...), Retry: retry, Binding: c.Binding,
	}

	if err := s.commit(r); err != nil {
		return Lease{}, err
	}

	l := *s.st.Leases[r.Token]
	l.Rcpts = append([]int(nil), l.Rcpts...)

	return l, nil
}

// leasable checks the candidate's recipients: distinct, due, on the
// candidate's route. It reports whether all were attempted before.
func leasable(j *Job, c Candidate, now time.Time) (retry, ok bool) {
	seen := map[int]bool{}
	retry = true

	for _, i := range c.Rcpts {
		if i < 0 || i >= len(j.Rcpts) || seen[i] || !due(j.Rcpts[i], now) || j.RouteOf(i) != c.Route || j.Env.Recipients[i].Hidden() != c.Hidden {
			return false, false
		}

		seen[i] = true
		retry = retry && j.Rcpts[i].Attempts > 0
	}

	return retry, true
}

// lease returns a valid lease for token.
func (s *Store) lease(token queue.Token, now time.Time) (*Lease, error) {
	if s.failed {
		return nil, queue.ErrFailed
	}

	l := s.st.Leases[string(token)]
	if l == nil || now.After(l.Deadline) {
		return nil, queue.ErrStaleToken
	}

	return l, nil
}

// Renew extends a valid lease, never beyond its fixed end.
func (s *Store) Renew(token queue.Token) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()

	l, err := s.lease(token, now)
	if err != nil {
		return time.Time{}, err
	}

	d := minTime(now.Add(s.cfg.Tuning.LeaseDuration), l.FixedEnd)
	if err := s.commit(&record{T: recRenew, Token: string(token), Deadline: d}); err != nil {
		return time.Time{}, err
	}

	return d, nil
}

// MarkRisk records that acceptance by the peer is possible for the given
// recipients of a valid lease. It is durable before it returns; the caller
// sends the terminator only afterwards.
func (s *Store) MarkRisk(token queue.Token, rcpts []int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	l, err := s.lease(token, s.now())
	if err != nil {
		return err
	}

	if !subset(rcpts, l.Rcpts) || len(rcpts) == 0 {
		return queue.ErrStaleToken
	}

	// A held recipient's attempt stops before the terminator.
	for _, i := range rcpts {
		if s.st.Jobs[l.QID].Rcpts[i].Held() {
			return queue.ErrHeld
		}
	}

	return s.commit(&record{T: recRisk, QID: l.QID, Token: string(token), Rcpts: rcpts})
}

// KeepHookData merges what outbound hooks changed into the job (M14).
func (s *Store) KeepHookData(token queue.Token, changed string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	l, err := s.lease(token, s.now())
	if err != nil {
		return err
	}

	data, err := queuewire.MergeHookData(s.st.Jobs[l.QID].Env.HookData, changed)
	if err != nil {
		return queue.ErrConflict
	}

	return s.commit(&record{T: recHookData, QID: l.QID, HookData: data})
}

func subset(a, b []int) bool {
	in := map[int]bool{}
	for _, i := range b {
		in[i] = true
	}

	for _, i := range a {
		if !in[i] {
			return false
		}
	}

	return true
}

// Report records results of a valid lease. A result after the deadline is
// refused. Recipients of the lease without a result stay reserved until the
// lease expires.
func (s *Store) Report(token queue.Token, results []queue.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()

	l, err := s.lease(token, now)
	if err != nil {
		return err
	}

	j := s.st.Jobs[l.QID]
	ups := make([]update, 0, len(results))
	seen := map[int]bool{}

	// One refused marker stops the whole attempt, so a hold on any
	// recipient of the lease uncounts it for all.
	leaseHeld := slices.ContainsFunc(l.Rcpts, func(i int) bool { return j.Rcpts[i].Held() })

	for _, res := range results {
		if !subset([]int{res.Recipient}, l.Rcpts) || seen[res.Recipient] {
			return queue.ErrStaleToken
		}

		seen[res.Recipient] = true

		u, err := s.next(j, res, leaseHeld, now)
		if err != nil {
			return err
		}

		ups = append(ups, u)
	}

	if err := s.commit(&record{T: recUpdate, QID: l.QID, Token: string(token), Updates: ups, At: now}); err != nil {
		return err
	}

	return s.releaseContent(j)
}

// wantsSuccess reports a success report owed for recipient i (M3.5
// WP-3); the split origins are computed once per Report call, and only
// for a recipient that asks.
func (s *Store) wantsSuccess(j *Job, i int) bool {
	r := j.Env.Recipients[i]
	if j.Env.From == "" || !r.WantsSuccessReport(nil) {
		return false
	}

	if s.split == nil || s.splitQID != j.QID {
		s.split, s.splitQID = j.Env.SplitOrigins(), j.QID
	}

	return r.WantsSuccessReport(s.split)
}

// finalState is the state of a delivered or relayed result.
func finalState(o queue.Outcome) queue.State {
	if o == queue.OutcomeDelivered {
		return queue.StateDelivered
	}

	return queue.StateRelayed
}

// next computes a recipient's state after one result.
func (s *Store) next(j *Job, res queue.Result, leaseHeld bool, now time.Time) (update, error) {
	r := j.Rcpts[res.Recipient]
	// A bound route is never replaced (ARCHITECTURE "Scope of
	// precedence"): a result or a risk marker bound it. Only a deferral
	// moves an unbound recipient, never a possible handoff (AK5).
	rebind := res.Route != "" && !r.Selected && res.Outcome == queue.OutcomeDeferred && (res.Route != j.RouteOf(res.Recipient) || res.Override != "")
	u := update{R: res.Recipient, Attempts: r.Attempts, Failures: r.Failures, Code: res.Code, Enhanced: res.Enhanced, Reason: res.Reason, Evidence: res.Evidence}

	switch res.Outcome {
	case queue.OutcomeDelivered, queue.OutcomeRelayed:
		// A next hop that took the DSN parameters reports itself, a final
		// one too (RFC 3461 §5.2.2, §6.2.1).
		u.State, u.ReportPending = finalState(res.Outcome), !res.DSN && s.wantsSuccess(j, res.Recipient)
	case queue.OutcomeFailed:
		u.State, u.ReportPending = queue.StateFailed, j.Env.OwesFailureReport(res.Recipient)
	case queue.OutcomeDiscarded:
		u.State, u.Reason = queue.StateFailed, cmp.Or(res.Reason, "discarded")
	case queue.OutcomeDeferred:
		s.deferred(j, r, res, &u, queue.DueAtOnce(res, rebind), leaseHeld, now)

		if u.State == queue.StateDeferred {
			// Applied only to a notice not yet recorded (applyUpdate).
			u.DelayAt = res.DelayAt.UTC()
		}
	case queue.OutcomeUncertain:
		// A controlled, delayed retry; the duplicate risk stays recorded
		// in the state until the next attempt.
		s.retry(j, &u, queue.StateUncertain, nil, now)
	default:
		return update{}, fmt.Errorf("filestore: unknown outcome %q", res.Outcome)
	}

	if res.Route != "" {
		u.Selected = true
		if rebind {
			u.Route, u.Override = res.Route, res.Override
		}
	}

	return u, nil
}

// deferred computes a deferral: a reroute or a hold counts no attempt
// and no failure, another reason without an attempt keeps the last
// reply, and a known next time triggers no backoff.
func (s *Store) deferred(j *Job, r RecipientInfo, res queue.Result, u *update, rerouted, leaseHeld bool, now time.Time) {
	if rerouted {
		// Bound to the chosen route and due at once on it: no
		// attempt, no failure, the last reply stays (M3.4 WP-9a).
		u.State, u.Attempts, u.Due, u.Base = queue.StateDeferred, max(r.Attempts-1, 0), now, r.Base
		u.Code, u.Enhanced = r.Code, r.Enhanced

		return
	}

	if res.Reason == queue.ReasonHeld && leaseHeld {
		// Stopped by the hold: not counted, no failure.
		u.State, u.Attempts, u.Due, u.Base = queue.StateDeferred, max(r.Attempts-1, 0), now, r.Base

		return
	}

	if queue.NoAttempt(res.Reason) {
		// No attempt: the last reply stays.
		u.Attempts, u.Code, u.Enhanced = max(r.Attempts-1, 0), r.Code, r.Enhanced
	}

	s.retry(j, u, queue.StateDeferred, res.Spacing(), now)

	if !res.NotBefore.IsZero() && u.State == queue.StateDeferred {
		// At least the initial interval: a scanner cannot drive a
		// tight retry loop.
		u.Due = r.ScheduleBefore(maxTime(res.NotBefore, now.Add(s.retryPolicy().InitialInterval)))

		if queue.NoAttempt(res.Reason) {
			// Waiting for a known time, such as the egress budget,
			// triggers no backoff.
			u.Failures--
		}
	}
}

// retry schedules the next attempt or ends the recipient when its attempts
// or lifetime are exhausted. A held recipient's lifetime is paused; the
// attempt cap still applies, since it counts real attempts.
func (s *Store) retry(j *Job, u *update, st queue.State, prof *queue.RetryProfile, now time.Time) {
	u.Failures++

	delay, base := s.retryPolicy().Advised(prof, u.Failures, s.cfg.Rand)
	r := j.Rcpts[u.R]

	if end := queue.Termination(r.Lifetime(now), j.MaxAttempts > 0 && u.Attempts >= j.MaxAttempts); end != "" {
		// The local reason ends the recipient; the last reply stays
		// (docs/status.md, M3.5 WP-6a). A possible handoff ends as such,
		// so the uncertainty stays evident.
		u.Reason = end
		if st == queue.StateUncertain || r.Doubt {
			u.Reason = queue.ReasonUncertain
		}

		expire(j, u)

		return
	}

	// A next attempt after the lifetime is not scheduled: the expiry check
	// runs at the end of the lifetime (ARCHITECTURE §5 "End of retries").
	u.State, u.Due, u.Base = st, r.ScheduleBefore(now.Add(delay)), base
}

// expiryReason is the reason the expiry sweep records: a possible
// handoff ends as such, any other recipient expired, keeping its last
// reply (M3.5 WP-6a).
func expiryReason(r RecipientInfo) string {
	if r.State == queue.StateUncertain || r.Doubt {
		return queue.ReasonUncertain
	}

	return queue.ReasonExpired
}

// expire ends a recipient: failed, with a report obligation unless the
// reverse-path is null or the recipient is an automatic copy, which never
// appears in a report to the sender.
func expire(j *Job, u *update) {
	u.State, u.ReportPending, u.Due, u.Base = queue.StateFailed, j.Env.OwesFailureReport(u.R), time.Time{}, 0
	if u.Reason == "" {
		u.Reason = "expired"
	}
}

// Expire ends leases past their deadline. A recipient whose handoff may
// have happened becomes uncertain; any other is deferred. Both get a
// delayed retry; the attempt was already counted.
func (s *Store) Expire() error {
	s.mu.Lock()
	err := s.expire()
	ended := s.ended
	s.ended = nil
	s.mu.Unlock()

	if s.cfg.CopyEnded != nil {
		for _, c := range ended {
			s.cfg.CopyEnded(c)
		}
	}

	return err
}

func (s *Store) expire() error {
	if s.failed {
		return queue.ErrFailed
	}

	now := s.now()

	for _, token := range sortedKeys(s.st.Leases) {
		l := s.st.Leases[token]
		if !now.After(l.Deadline) {
			continue
		}

		j := s.st.Jobs[l.QID]
		ups := make([]update, 0, len(l.Rcpts))

		for _, i := range l.Rcpts {
			res := queue.Result{Recipient: i, Outcome: queue.OutcomeDeferred, Reason: "lease_expired"}
			if j.Rcpts[i].Risk {
				res.Outcome, res.Reason = queue.OutcomeUncertain, "handoff_unconfirmed"
			}

			u, err := s.next(j, res, false, now)
			if err != nil {
				return err
			}

			ups = append(ups, u)
		}

		if err := s.commit(&record{T: recUpdate, QID: l.QID, Token: token, Updates: ups, At: now}); err != nil {
			return err
		}

		s.endedCopies(j, ups)

		// The expiry may have ended the job's last recipient.
		if err := s.releaseContent(j); err != nil {
			return err
		}
	}

	return s.expireJobs(now)
}

// expireJobs ends the open, unreserved recipients of jobs whose lifetime
// has ended: no new attempt starts afterwards.
func (s *Store) expireJobs(now time.Time) error {
	for _, qid := range sortedKeys(s.st.Jobs) {
		j := s.st.Jobs[qid]
		if j.ContentReleased {
			continue
		}

		var ups []update

		for i, r := range j.Rcpts {
			if !r.Lifetime(now) {
				continue
			}

			switch r.State {
			case queue.StateReady, queue.StateDeferred, queue.StateUncertain:
				u := update{R: i, Attempts: r.Attempts, Failures: r.Failures, Code: r.Code, Enhanced: r.Enhanced, Reason: expiryReason(r)}
				expire(j, &u)
				ups = append(ups, u)
			}
		}

		if len(ups) > 0 {
			if err := s.commit(&record{T: recUpdate, QID: qid, Updates: ups, At: now}); err != nil {
				return err
			}

			s.endedCopies(j, ups)
		}

		// Also heals a finished job whose content an earlier version kept.
		if err := s.releaseContent(j); err != nil {
			return err
		}
	}

	return nil
}

// endedCopies collects the automatic copies that committed updates
// failed, for Expire to report after unlocking.
func (s *Store) endedCopies(j *Job, ups []update) {
	for _, u := range ups {
		if u.State == queue.StateFailed && j.Env.Recipients[u.R].Hidden() {
			s.ended = append(s.ended, queue.EndedCopy{QID: j.QID, Recipient: u.R, Route: j.RouteOf(u.R), Reason: u.Reason})
		}
	}
}

// releaseContent removes the content once every recipient is final and no
// report obligation is pending; a failed recipient keeps it until its
// report is published (M3.5 WP-2).
func (s *Store) releaseContent(j *Job) error {
	for _, r := range j.Rcpts {
		if !r.State.Final() || r.ReportPending || r.ExpandPending {
			return nil
		}
	}

	// Marked now, deleted by Reclaim (ARCHITECTURE "Releasing message
	// content"); the bytes count until then.
	return s.commit(&record{T: recContent, QID: j.QID, At: s.now()})
}

// OpenContent opens the content of a valid lease's job and returns its
// published length and SHA-256; the caller verifies both while reading.
func (s *Store) OpenContent(token queue.Token) (io.ReadCloser, int64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	l, err := s.lease(token, s.now())
	if err != nil {
		return nil, 0, "", err
	}

	f, err := os.Open(s.contentPath(l.QID))
	if err != nil {
		return nil, 0, "", err
	}

	j := s.st.Jobs[l.QID]

	return f, j.Len, j.Sum, nil
}

// Events lists the recorded outcomes of qid's recipients from to
// from+count-1 (M4.5 WP-2c).
func (s *Store) Events(qid queue.QueueID, from, count int) ([]queue.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.failed:
		return nil, queue.ErrFailed
	case s.st.Jobs[string(qid)] == nil:
		return nil, queue.ErrNoJob
	}

	var out []queue.Event

	ev := s.st.Events[string(qid)]
	for r := max(from, 0); r < from+count && r < len(s.st.Jobs[string(qid)].Rcpts); r++ {
		out = append(out, ev[r]...)
	}

	return out, nil
}

// Submission is queue.Store's.
func (s *Store) Submission(id string, after int64, limit int) (queue.SubmissionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.SubmissionRecord{}, queue.ErrFailed
	}

	r := s.st.Submissions[id]
	if r == nil || r.Over(s.now()) {
		return queue.SubmissionRecord{}, queue.ErrNoSubmission
	}

	out := *r
	out.Statuses = r.Since(after, limit)

	return out, nil
}

// CopyFailures lists up to limit copy failure records after seq after,
// only pending ones when pending is set (M4.5f).
func (s *Store) CopyFailures(after int64, limit int, pending bool) ([]queue.CopyFailure, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil, queue.ErrFailed
	}

	var out []queue.CopyFailure

	for _, c := range s.st.Copies {
		if len(out) >= limit {
			break
		}

		if c.Seq > after && (!pending || !c.Escalated) {
			out = append(out, c)
		}
	}

	return out, nil
}

// EscalateCopyFailures marks the records seqs names escalated, in one
// journal record; nothing is written when none of them is pending.
func (s *Store) EscalateCopyFailures(seqs []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.ErrFailed
	}

	var marks []int64

	for _, seq := range seqs {
		i, ok := slices.BinarySearchFunc(s.st.Copies, seq, func(c queue.CopyFailure, seq int64) int { return cmp.Compare(c.Seq, seq) })
		if ok && !s.st.Copies[i].Escalated {
			marks = append(marks, seq)
		}
	}

	if len(marks) == 0 {
		return nil
	}

	return s.commit(&record{T: recEscalated, Seqs: marks, At: s.now()})
}

// Failed reports whether the store has failed and needs a restart.
func (s *Store) Failed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.failed
}

// Job returns a copy of a job's state.
func (s *Store) Job(qid queue.QueueID) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return Job{}, false
	}

	j := s.st.Jobs[string(qid)]
	if j == nil {
		return Job{}, false
	}

	c := *j
	c.Rcpts = make([]RecipientInfo, len(j.Rcpts))
	c.Env.Recipients = append([]queue.Recipient(nil), j.Env.Recipients...)

	for i, r := range j.Rcpts {
		r.Locks = append([]string(nil), r.Locks...)
		c.Rcpts[i] = r
		c.Held = c.Held || r.Held()
	}

	return c, true
}

// Active lists the leases that have not ended, in token order.
func (s *Store) Active() []ActiveLease {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil
	}

	out := make([]ActiveLease, 0, len(s.st.Leases))

	for _, token := range sortedKeys(s.st.Leases) {
		out = append(out, s.activeLease(s.st.Leases[token]))
	}

	return out
}

// Hold sets the integrity lock on the open recipients of a valid lease's
// job: its stored content failed the checksum. The lease itself still ends
// with a report. It returns the job's queue ID.
func (s *Store) Hold(token queue.Token) (queue.QueueID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	l, err := s.lease(token, s.now())
	if err != nil {
		return "", err
	}

	_, err = s.hold(recHold, l.QID, nil, queue.LockIntegrity)

	return queue.QueueID(l.QID), err
}

// HoldRecipients adds lock to the open recipients rcpts of qid, all when
// rcpts is empty, and returns those that changed.
func (s *Store) HoldRecipients(qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hold(recHold, string(qid), rcpts, lock)
}

// ReleaseRecipients removes lock from the recipients rcpts of qid, all
// when rcpts is empty, and returns those that changed.
func (s *Store) ReleaseRecipients(qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hold(recUnhold, string(qid), rcpts, lock)
}

// HoldChecked adds (or with release removes) lock on condition that the
// recipients' state version is version, under the store lock.
func (s *Store) HoldChecked(qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil, "", queue.ErrFailed
	}

	j := s.st.Jobs[string(qid)]
	if j == nil {
		return nil, "", queue.ErrNoJob
	}

	if queue.HoldVersion(j.Rcpts) != version {
		return nil, "", queue.ErrStale
	}

	t := recHold
	if release {
		t = recUnhold
	}

	changed, err := s.hold(t, string(qid), rcpts, lock)
	if err != nil {
		return nil, "", err
	}

	return changed, queue.HoldVersion(s.st.Jobs[string(qid)].Rcpts), nil
}

// ChangeChecked is queue.Store's.
func (s *Store) ChangeChecked(qid queue.QueueID, rcpts []int, c queue.Change, version string) ([]int, string, error) {
	changed, version, err := s.change(string(qid), rcpts, c, version)

	s.mu.Lock()
	ended := s.ended
	s.ended = nil
	s.mu.Unlock()

	if s.cfg.CopyEnded != nil {
		for _, e := range ended {
			s.cfg.CopyEnded(e)
		}
	}

	return changed, version, err
}

func (s *Store) change(qid string, rcpts []int, c queue.Change, version string) ([]int, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil, "", queue.ErrFailed
	}

	j := s.st.Jobs[qid]

	switch {
	case j == nil:
		return nil, "", queue.ErrNoJob
	case queue.HoldVersion(j.Rcpts) != version:
		return nil, "", queue.ErrStale
	}

	now := s.now()

	changed, err := queue.ChangePlan(j.Rcpts, rcpts, c, now)
	if err != nil || len(changed) == 0 {
		return nil, version, err
	}

	if !c.Cancel {
		err = s.commit(&record{T: recDue, QID: qid, Rcpts: changed, At: now, Route: c.Route})

		return changed, queue.HoldVersion(j.Rcpts), err
	}

	ups := make([]update, 0, len(changed))

	for _, i := range changed {
		r := j.Rcpts[i]
		ups = append(ups, update{
			R: i, State: queue.StateFailed, Attempts: r.Attempts, Failures: r.Failures, Code: r.Code, Enhanced: r.Enhanced, Reason: queue.ReasonCancelled,
			ReportPending: c.Report && j.Env.OwesFailureReport(i),
		})
	}

	if err := s.commit(&record{T: recUpdate, QID: qid, Updates: ups, At: now}); err != nil {
		return nil, "", err
	}

	s.endedCopies(j, ups)

	return changed, queue.HoldVersion(j.Rcpts), s.releaseContent(j)
}

// hold validates and writes one hold or unhold record.
func (s *Store) hold(t, qid string, rcpts []int, lock string) ([]int, error) {
	if s.failed {
		return nil, queue.ErrFailed
	}

	j := s.st.Jobs[qid]

	switch {
	case !queue.ValidLock(lock):
		return nil, queue.ErrInvalid
	case j == nil:
		return nil, queue.ErrNoJob
	}

	now := s.now()

	changed, err := queue.HoldPlan(j.Rcpts, rcpts, lock, t == recUnhold, now)
	if err != nil || len(changed) == 0 {
		return nil, err
	}

	if err := s.commit(&record{T: t, QID: qid, Rcpts: changed, Lock: lock, At: now}); err != nil {
		return nil, err
	}

	// A release may end recipients whose lifetime ran out during the
	// hold at the next expiry pass; content stays while any is open.
	return changed, nil
}

func (s *Store) activeLease(l *Lease) ActiveLease {
	j := s.st.Jobs[l.QID]
	a := ActiveLease{QID: queue.QueueID(l.QID), Class: j.Env.Class, Attempt: l.Attempt, Rcpts: append([]int(nil), l.Rcpts...)}
	seen := map[string]bool{}

	for _, i := range l.Rcpts {
		r := j.Env.Recipients[i]
		a.Route = j.RouteOf(i)

		if d := queue.Domain(r.Effective); !seen[d] {
			seen[d] = true
			a.Domains = append(a.Domains, d)
		}
	}

	return a
}

// LeaseInfo describes the lease of token while it is valid.
func (s *Store) LeaseInfo(token queue.Token) (ActiveLease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	l, err := s.lease(token, s.now())
	if err != nil {
		return ActiveLease{}, false
	}

	return s.activeLease(l), true
}

// maxTime is the later of a and b.
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}

	return b
}

// MarkDelayed records the delay notice obligation of up to limit open
// recipients accepted at or before acceptedBefore in one journal record
// (M3.5 WP-3b).
func (s *Store) MarkDelayed(acceptedBefore, now time.Time, limit int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return 0, queue.ErrFailed
	}

	var (
		marks []delayMark
		n     int
	)

	for _, qid := range sortedKeys(s.st.Jobs) {
		if n >= limit {
			break
		}

		if rcpts := owesDelay(s.st.Jobs[qid], acceptedBefore, now, limit-n); len(rcpts) > 0 {
			marks, n = append(marks, delayMark{QID: qid, Rcpts: rcpts}), n+len(rcpts)
		}
	}

	if len(marks) == 0 {
		return 0, nil
	}

	// One journal write for the whole batch: the lock is held for one
	// sync, not one per job.
	if err := s.commit(&record{T: recDelay, Delays: marks}); err != nil {
		return 0, err
	}

	return n, nil
}

// DropReports ends the obligations r names without a publication (M3.5
// WP-4).
func (s *Store) DropReports(r queue.ReportOf) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.ErrFailed
	}

	if !s.reportable(&r) {
		return queue.ErrConflict
	}

	if err := s.commit(&record{T: recDrop, Drop: &r}); err != nil {
		return err
	}

	return s.reported(&r)
}

// owesReport reports whether a recipient holds any report obligation.
func owesReport(r RecipientInfo) bool {
	return r.ReportPending || r.DelayPending || r.ExpandPending
}

// owesDelay lists up to limit recipients of j that now owe a delay
// notice: open, not held (an operator hold is no delivery delay), never marked and asking for DELAY, in a job with a
// reverse-path, and due: accepted at or before acceptedBefore, or at a
// hook's nextDsnAt no later than now (M3.5 WP-7).
func owesDelay(j *Job, acceptedBefore, now time.Time, limit int) []int {
	if j.Env.From == "" || j.ContentReleased {
		return nil
	}

	var rcpts []int

	for i, r := range j.Rcpts {
		due := !j.AcceptedAt.After(acceptedBefore)
		if !r.DelayAt.IsZero() {
			due = !r.DelayAt.After(now)
		}

		if len(rcpts) < limit && due && !r.State.Final() && !r.DelayDone && !r.Held() && j.Env.Recipients[i].WantsDelayReport() {
			rcpts = append(rcpts, i)
		}
	}

	return rcpts
}

// PendingReports lists up to limit jobs with a report obligation after
// the cursor, in queue ID order (M3.5 WP-2).
func (s *Store) PendingReports(after queue.QueueID, limit int) []queue.QueueID {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed || limit <= 0 {
		return nil
	}

	var jobs []*Job

	for _, j := range s.st.Jobs {
		if j.QID > string(after) && !j.ContentReleased && slices.ContainsFunc(j.Rcpts, owesReport) {
			jobs = append(jobs, j)
		}
	}

	slices.SortFunc(jobs, func(a, b *Job) int { return strings.Compare(a.QID, b.QID) })

	out := make([]queue.QueueID, 0, min(limit, len(jobs)))
	for _, j := range jobs[:min(limit, len(jobs))] {
		out = append(out, queue.QueueID(j.QID))
	}

	return out
}

// Jobs lists up to limit queue IDs after after, in order, of the jobs
// whose content is not released. It keeps only the limit smallest IDs
// while it scans, so a page allocates and sorts no more than its size;
// the scan itself is linear, like PendingReports.
func (s *Store) Jobs(after queue.QueueID, limit int) []queue.QueueID {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed || limit <= 0 {
		return nil
	}

	out := make([]queue.QueueID, 0, min(limit, len(s.st.Jobs)))

	for _, j := range s.st.Jobs {
		q := queue.QueueID(j.QID)
		if q <= after || j.ContentReleased || (len(out) == limit && q >= out[limit-1]) {
			continue
		}

		i, _ := slices.BinarySearch(out, q)
		if len(out) == limit {
			out = out[:limit-1]
		}

		out = slices.Insert(out, i, q)
	}

	return out
}

// ReportContent opens the content of a job that owes a report.
func (s *Store) ReportContent(qid queue.QueueID) (io.ReadCloser, int64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil, 0, "", queue.ErrFailed
	}

	j := s.st.Jobs[string(qid)]
	if j == nil || j.ContentReleased || !slices.ContainsFunc(j.Rcpts, owesReport) {
		return nil, 0, "", queue.ErrNoReport
	}

	f, err := os.Open(s.contentPath(j.QID))
	if err != nil {
		return nil, 0, "", err
	}

	return f, j.Len, j.Sum, nil
}
