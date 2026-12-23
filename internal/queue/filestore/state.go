package filestore

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Record types. Replaying the journal once, in order, gives the state the
// records produced when they were written. Lease records count (attempts,
// cursor) and release records add bytes, so a record must never be applied
// twice: recovery starts from the checkpoint's segment.
const (
	recPrepare  = "prepare"
	recRelease  = "release"
	recAbort    = "abort"
	recLease    = "lease"
	recRenew    = "renew"
	recRisk     = "risk"
	recHookData = "hook_data"
	recUpdate   = "update"
	recContent  = "content_released"
	recDeleted  = "content_deleted"
	recForget   = "forget"
	recHold     = "hold"
	recUnhold   = "unhold"
	recDue      = "due" // recipients due at At, on Route if set (M16.2)
	recSnapshot = "segment_start"
	// recDelay records delay notice obligations (M3.5 WP-3b).
	recDelay = "delay"
	// recDrop ends report obligations without a publication (M3.5 WP-4).
	recDrop = "drop"
	// recEscalated marks the copy failure records Seqs names escalated
	// (M4.5f).
	recEscalated = "copies_escalated"
	// recReceipt extends the receipt of a repeated prepared copy (M6.1).
	recReceipt = "copy_receipt"
)

type record struct {
	T          string          `json:"t"`
	Acc        string          `json:"acc,omitempty"`
	QID        string          `json:"qid,omitempty"`
	Deadline   time.Time       `json:"deadline,omitzero"`
	Env        *queue.Envelope `json:"env,omitempty"`
	Len        int64           `json:"len,omitempty"`
	Sum        string          `json:"sum,omitempty"`
	AcceptedAt time.Time       `json:"accepted_at,omitzero"`
	Expires    time.Time       `json:"expires,omitzero"`
	MaxAttempt int64           `json:"max_attempts,omitempty"`
	Token      string          `json:"token,omitempty"`
	Attempt    int64           `json:"attempt,omitempty"`
	FixedEnd   time.Time       `json:"fixed_end,omitzero"`
	Rcpts      []int           `json:"rcpts,omitempty"`
	Retry      bool            `json:"retry,omitempty"`
	// Binding of a lease record: the egress identity for recipients
	// that have none yet (M3.4 WP-6b).
	Binding string   `json:"binding,omitempty"`
	Updates []update `json:"updates,omitempty"`
	// HookData of a hook_data record replaces the job's (M14).
	HookData string `json:"hook_data,omitempty"`
	// Lock and At belong to hold and unhold records. A hold record
	// without them comes from before M2.3 (legacyHold).
	Lock string    `json:"lock,omitempty"`
	At   time.Time `json:"at,omitzero"`
	// Delays of a delay record: the recipients per job whose delay notice
	// obligation it records, in one journal write (M3.5 WP-3b).
	Delays []delayMark `json:"delays,omitempty"`
	// Charges of a release record: its admission quota contribution,
	// recorded with the release (M3.4 WP-8b).
	Charges []queue.Charge `json:"charges,omitempty"`
	// Expand of a release record: the recipients that carry an expanded
	// report obligation, decided at publication (M3.5 WP-3c).
	Expand []int `json:"expand,omitempty"`
	// Drop of a drop record: the obligations it ends (M3.5 WP-4).
	Drop *queue.ReportOf `json:"drop,omitempty"`
	// Report of a prepare record: a generated report's acceptance (M3.5
	// WP-4b).
	Report bool `json:"report,omitempty"`
	// Seqs of an escalated record: the copy failures it marks.
	Seqs []int64 `json:"seqs,omitempty"`
	// Receipt of a receipt record: the copy whose receipt now ends at
	// Expires.
	Receipt string `json:"receipt,omitempty"`
	// Route of a due record is the recipients' new one.
	Route string `json:"route,omitempty"`
}

// delayMark names the recipients of one job a delay record marks.
type delayMark struct {
	QID   string `json:"qid"`
	Rcpts []int  `json:"rcpts"`
}

// discharge clears the obligations a published report covers: a delay
// notice's, an expanded report's or the final ones.
func (s *state) discharge(rep *queue.ReportOf) {
	if rep == nil {
		return
	}

	o := s.Jobs[string(rep.QueueID)]
	if o == nil {
		return
	}

	for _, i := range rep.Recipients {
		switch {
		case i < 0 || i >= len(o.Rcpts):
		case rep.Delayed:
			o.Rcpts[i].DelayPending = false
		case rep.Expanded:
			o.Rcpts[i].ExpandPending = false
		default:
			o.Rcpts[i].ReportPending = false
		}
	}
}

// update sets the complete state of one recipient.
type update struct {
	R             int           `json:"r"`
	State         queue.State   `json:"state"`
	Attempts      int64         `json:"attempts"`
	Failures      int64         `json:"failures"`
	Due           time.Time     `json:"due,omitzero"`
	Base          time.Duration `json:"base,omitempty"`
	Code          int           `json:"code,omitempty"`
	Enhanced      string        `json:"enhanced,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	Evidence      string        `json:"evidence,omitempty"` // for the event only
	ReportPending bool          `json:"report_pending,omitempty"`
	// DelayAt reschedules a delay notice not yet recorded (M3.5 WP-7).
	DelayAt time.Time `json:"delay_at,omitzero"`
	// Selected binds the recipient's route; Route is a new one, which
	// also drops the egress identity of the old (M3.4 WP-9a).
	Selected bool   `json:"selected,omitempty"`
	Route    string `json:"route,omitempty"`
	// Override goes with a new Route (M14.3).
	Override string `json:"override,omitempty"`
}

// Job is queue.Job.
type Job = queue.Job

// RecipientInfo is queue.RecipientInfo.
type RecipientInfo = queue.RecipientInfo

// Lease is queue.Lease.
type Lease = queue.Lease

// Acceptance is the durable state of one acceptance ID.
type Acceptance struct {
	State    queue.Clarification `json:"state"`
	QID      string              `json:"qid"`
	Deadline time.Time           `json:"deadline"`
	Len      int64               `json:"len,omitempty"`
	Sum      string              `json:"sum,omitempty"`
	EnvSum   string              `json:"env_sum,omitempty"`
	// Report marks a generated report's acceptance, which may use the
	// report headroom (M3.5 WP-4b).
	Report bool `json:"report,omitempty"`
}

// state is the in-memory image of the journal. Checkpoints serialize it.
type state struct {
	Accs    map[string]*Acceptance `json:"accs"`
	Jobs    map[string]*Job        `json:"jobs"`
	Leases  map[string]*Lease      `json:"leases"`
	Cursor  int64                  `json:"cursor"`
	Attempt int64                  `json:"attempt"`
	Bytes   int64                  `json:"bytes"`
	// Pending holds released content not yet deleted; its bytes still
	// count in Bytes until the reclaimer removes the file (M2.5).
	Pending map[string]*Deletion `json:"pending,omitempty"`
	// Quota holds the admission charges per key within
	// queue.QuotaHorizon (M3.4 WP-8b).
	Quota map[string][]queue.QuotaEvent `json:"quota,omitempty"`
	// Routes marks state whose results bind routes (M3.4 WP-9a); state
	// from an older build binds its attempted recipients once at
	// recovery.
	Routes bool `json:"routes,omitempty"`
	// Events holds each job's recorded recipient outcomes, at most
	// queue.MaxEvents per recipient (M4.5 WP-2c).
	// Keyed by queue ID, then recipient.
	Events map[string]map[int][]queue.Event `json:"events,omitempty"`
	// Copies are the durable failure records of automatic copies, in
	// sequence order, and CopySeq the last number given (M4.5f). An
	// update that fails a copy adds its record, so a replayed journal
	// rebuilds them; they outlive the job.
	Copies  []queue.CopyFailure `json:"copies,omitempty"`
	CopySeq int64               `json:"copy_seq,omitempty"`
	// Receipts are those of prepared copies by queue.Copy.ID (M6.1); the
	// release record carries the copy, so a replayed journal rebuilds
	// them.
	Receipts map[string]Receipt `json:"receipts,omitempty"`
	// Submissions are the records of native submissions by
	// queue.Submission.ID (M17.1), rebuilt like Receipts.
	Submissions map[string]*queue.SubmissionRecord `json:"submissions,omitempty"`
	// submitted finds a job's submission, built on first use.
	submitted map[string]string
	// qids are the queue IDs of Accs, built on first use.
	qids map[string]bool
}

// taken reports a queue ID that an acceptance, a job or content not yet
// deleted uses.
func (s *state) taken(qid string) bool {
	if s.qids == nil {
		s.qids = make(map[string]bool, len(s.Accs))
		for _, a := range s.Accs {
			s.qids[a.QID] = true
		}
	}

	return s.qids[qid] || s.Jobs[qid] != nil || s.Pending[qid] != nil
}

// Receipt is the first publication of a prepared copy.
type Receipt struct {
	Binding string    `json:"binding"`
	QID     string    `json:"qid"`
	Expires time.Time `json:"expires"`
}

// copyReceipt answers a prepared copy that has a receipt with ErrReplayed
// and the first queue ID, or with ErrCopyConflict.
func (s *state) copyReceipt(c *queue.Copy, now time.Time) (queue.QueueID, error) {
	if c == nil {
		return "", nil
	}

	r, ok := s.Receipts[c.ID]

	switch {
	case !ok || !now.Before(r.Expires):
		if !now.Before(c.Expires) {
			return "", queue.ErrCopyExpired
		}

		return "", nil
	case r.Binding != c.Binding:
		return "", queue.ErrCopyConflict
	default:
		return queue.QueueID(r.QID), queue.ErrReplayed
	}
}

// submission answers a native submission that has a record, or whose time is
// over, as copyReceipt does.
func (s *state) submission(c *queue.Submission, now time.Time) (queue.QueueID, error) {
	if c == nil {
		return "", nil
	}

	r := s.Submissions[c.ID]

	switch {
	case r == nil || r.Over(now):
		if c.Stale(now) {
			return "", queue.ErrSubmissionStale
		}

		return "", nil
	case r.Binding != c.Binding:
		return "", queue.ErrSubmissionConflict
	default:
		return queue.QueueID(r.QID), queue.ErrReplayed
	}
}

// submit records the native submission a release publishes.
func (s *state) submit(r *record) {
	c := r.Env.Submission
	if c == nil {
		return
	}

	if s.Submissions == nil {
		s.Submissions = map[string]*queue.SubmissionRecord{}
	}

	s.Submissions[c.ID] = &queue.SubmissionRecord{ID: c.ID, Binding: c.Binding, QID: r.QID, Retain: c.Kept(r.AcceptedAt), Origins: r.Env.SubmittedOrigins()}

	if s.submitted != nil {
		s.submitted[r.QID] = c.ID
	}
}

// submissionOf is the record of the job's submission, nil without one.
func (s *state) submissionOf(qid string) *queue.SubmissionRecord {
	if s.submitted == nil {
		s.submitted = make(map[string]string, len(s.Submissions))
		for id, r := range s.Submissions {
			s.submitted[r.QID] = id
		}
	}

	return s.Submissions[s.submitted[qid]]
}

// pruneSubmissions drops the records that ended.
func (s *state) pruneSubmissions(now time.Time) {
	for id, r := range s.Submissions {
		if r.Over(now) {
			delete(s.Submissions, id)
			delete(s.submitted, r.QID)
		}
	}
}

// extendReceipt applies the later expiry of a repeated copy.
func (s *state) extendReceipt(r *record) error {
	old, ok := s.Receipts[r.Receipt]
	if !ok {
		return fmt.Errorf("%w: expiry of an unknown receipt", ErrCorrupt)
	}

	old.Expires = r.Expires
	s.Receipts[r.Receipt] = old

	return nil
}

// pruneReceipts drops the receipts that ended.
func (s *state) pruneReceipts(now time.Time) {
	for id, r := range s.Receipts {
		if !now.Before(r.Expires) {
			delete(s.Receipts, id)
		}
	}
}

// Deletion is released content marked for deletion.
type Deletion struct {
	Bytes int64     `json:"bytes"`
	At    time.Time `json:"at"`
}

func newState() *state {
	return &state{Accs: map[string]*Acceptance{}, Jobs: map[string]*Job{}, Leases: map[string]*Lease{}, Pending: map[string]*Deletion{}, Routes: true}
}

// bindAttempted binds every recipient with an attempt or a risk marker
// to its route: an older build bound none with its results.
func (s *state) bindAttempted() {
	for _, j := range s.Jobs {
		for i := range j.Rcpts {
			if r := &j.Rcpts[i]; r.Attempts > 0 || r.Risk {
				r.Selected = true
			}
		}
	}

	s.Routes = true
}

// apply changes the state by one record. Operations validate before they
// write, so an error here means the journal contradicts itself.
func (s *state) apply(r *record) error {
	switch r.T {
	case recPrepare:
		s.applyPrepare(r)
	case recRelease:
		return s.applyRelease(r)
	case recAbort:
		s.applyAbort(r)
	case recLease:
		return s.applyLease(r)
	case recRenew:
		return s.applyRenew(r)
	case recRisk:
		return s.applyRisk(r)
	case recUpdate:
		return s.applyUpdate(r)
	case recContent:
		s.applyContent(r)
	case recDeleted, recDrop, recForget:
		s.applyRemoval(r)
	case recHold, recUnhold:
		return s.applyHold(r)
	case recDelay:
		return s.applyDelay(r)
	case recEscalated:
		s.escalate(r.Seqs)
	case recReceipt:
		return s.extendReceipt(r)
	case recSnapshot:
	default:
		return s.applyKept(r)
	}

	return nil
}

// applyKept applies the records of facts kept with a job and of an operator's
// change.
func (s *state) applyKept(r *record) error {
	switch r.T {
	case recHookData:
		return s.applyHookData(r)
	case recDue:
		return s.applyDue(r)
	}

	return fmt.Errorf("%w: unknown record type", ErrCorrupt)
}

func (s *state) applyPrepare(r *record) {
	s.Accs[r.Acc] = &Acceptance{State: queue.ClarifyPrepared, QID: r.QID, Deadline: r.Deadline, Report: r.Report}

	if s.qids != nil {
		s.qids[r.QID] = true
	}
}

// applyRemoval applies the records that only remove state: deleted
// content, dropped report obligations (M3.5 WP-4) and a forgotten job.
func (s *state) applyRemoval(r *record) {
	switch r.T {
	case recDeleted:
		if p := s.Pending[r.QID]; p != nil {
			s.Bytes -= p.Bytes
			delete(s.Pending, r.QID)
		}
	case recDrop:
		s.discharge(r.Drop)
	case recForget:
		if a := s.Accs[r.Acc]; a != nil {
			delete(s.qids, a.QID)
		}

		if sub := s.submissionOf(r.QID); sub != nil {
			sub.Ended = r.At
		}

		delete(s.Accs, r.Acc)
		delete(s.Jobs, r.QID)
		delete(s.Events, r.QID)
	}
}

// applyDelay records the delay notice obligation of open recipients
// (M3.5 WP-3b); a final recipient keeps none.
func (s *state) applyDelay(r *record) error {
	for _, m := range r.Delays {
		j := s.Jobs[m.QID]
		if j == nil {
			return fmt.Errorf("%w: delay for an unknown job", ErrCorrupt)
		}

		for _, i := range m.Rcpts {
			if i < 0 || i >= len(j.Rcpts) {
				return fmt.Errorf("%w: delay for an unknown recipient", ErrCorrupt)
			}

			j.Rcpts[i].DelayDone = true
			j.Rcpts[i].DelayPending = !j.Rcpts[i].State.Final()
		}
	}

	return nil
}

// applyContent marks released content for deletion. A record without a
// time comes from before M2.5, when the file went in the same step.
func (s *state) applyContent(r *record) {
	j := s.Jobs[r.QID]
	if j == nil || j.ContentReleased {
		return
	}

	j.ContentReleased = true

	if r.At.IsZero() {
		s.Bytes -= j.Len
	} else {
		s.Pending[r.QID] = &Deletion{Bytes: j.Len, At: r.At}
	}
}

// applyHold sets or removes a lock on the record's recipients; their
// changes were validated before the record was written.
func (s *state) applyHold(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: hold for an unknown job", ErrCorrupt)
	}

	if r.Lock == "" {
		legacyHold(j)

		return nil
	}

	for _, i := range r.Rcpts {
		if i < 0 || i >= len(j.Rcpts) {
			return fmt.Errorf("%w: hold for an unknown recipient", ErrCorrupt)
		}

		if r.T == recUnhold {
			j.Rcpts[i].Release(r.Lock, r.At)
		} else if _, err := j.Rcpts[i].Hold(r.Lock, r.At); err != nil {
			return fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
	}

	return nil
}

// legacyHold converts the job-wide integrity hold of a journal or
// checkpoint written before M2.3: its pause start was not recorded, so the
// open recipients are locked as of the job's lifetime end and resume with
// no remaining budget. No production spool predates M2.3.
func legacyHold(j *Job) {
	for i := range j.Rcpts {
		_, _ = j.Rcpts[i].Hold(queue.LockIntegrity, j.Expires)
	}

	j.Held = false
}

// upgrade fills the per-recipient lifetime of a checkpoint written before
// M2.3 and converts its job-wide hold.
func (s *state) upgrade() {
	if s.Pending == nil {
		s.Pending = map[string]*Deletion{}
	}

	for _, j := range s.Jobs {
		for i := range j.Rcpts {
			if r := &j.Rcpts[i]; r.Expires.IsZero() && len(r.Locks) == 0 {
				r.Expires = j.Expires
			}
		}

		if j.Held {
			legacyHold(j)
		}
	}
}

func (s *state) applyAbort(r *record) {
	a := s.Accs[r.Acc]
	if a == nil {
		a = &Acceptance{Deadline: r.Deadline}
		s.Accs[r.Acc] = a
	}

	a.State = queue.ClarifyAborted
}

func (s *state) applyRenew(r *record) error {
	l := s.Leases[r.Token]
	if l == nil {
		return fmt.Errorf("%w: renew of an unknown lease", ErrCorrupt)
	}

	l.Deadline = r.Deadline

	return nil
}

func (s *state) applyRisk(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: risk for an unknown job", ErrCorrupt)
	}

	for _, i := range r.Rcpts {
		if i < 0 || i >= len(j.Rcpts) {
			return fmt.Errorf("%w: risk for an unknown recipient", ErrCorrupt)
		}

		// A possible handoff binds the route (ARCHITECTURE "Required stable mapping").
		j.Rcpts[i].Risk, j.Rcpts[i].Selected = true, true
	}

	return nil
}

func (s *state) applyHookData(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: hook data for an unknown job", ErrCorrupt)
	}

	j.Env.HookData = r.HookData

	return nil
}

func (s *state) applyRelease(r *record) error {
	a := s.Accs[r.Acc]
	if a == nil || r.Env == nil {
		return fmt.Errorf("%w: release without prepare", ErrCorrupt)
	}

	a.State, a.Len, a.Sum, a.EnvSum = queue.ClarifyReleased, r.Len, r.Sum, envSum(r.Env)

	j := &Job{
		QID: r.QID, Acc: r.Acc, Env: *r.Env, Len: r.Len, Sum: r.Sum,
		AcceptedAt: r.AcceptedAt, Expires: r.Expires, MaxAttempts: r.MaxAttempt,
		Rcpts: make([]RecipientInfo, len(r.Env.Recipients)),
	}

	s.submit(r)

	j.Env.Submission = nil

	for i := range j.Rcpts {
		j.Rcpts[i] = j.Env.Initial(i, r.AcceptedAt, r.Expires)

		if rm := r.Env.Recipients[i].Removed; rm != nil {
			s.removed(j, i, rm.Source, r.AcceptedAt)
		}

		if r.Env.Hold != nil {
			if _, err := j.Rcpts[i].Hold(queue.LockQuarantine, r.AcceptedAt); err != nil {
				return err
			}
		}
	}

	for _, i := range r.Expand {
		if i < 0 || i >= len(j.Rcpts) {
			return fmt.Errorf("%w: expanded report for an unknown recipient", ErrCorrupt)
		}

		j.Rcpts[i].ExpandPending = true
	}

	if c := r.Env.Copy; c != nil {
		if s.Receipts == nil {
			s.Receipts = map[string]Receipt{}
		}

		s.Receipts[c.ID] = Receipt{Binding: c.Binding, QID: r.QID, Expires: c.Expires.Add(queue.CopyReceiptSlack)}
		j.Env.Copy = nil
	}

	s.Jobs[r.QID] = j
	s.Bytes += r.Len

	// A generated report discharges the obligations it covers in the same
	// record (M3.5 WP-2).
	s.discharge(r.Env.Report)

	for _, c := range r.Charges {
		if s.Quota == nil {
			s.Quota = map[string][]queue.QuotaEvent{}
		}

		s.Quota[c.Key] = queue.Record(s.Quota[c.Key], c, r.AcceptedAt)
	}

	return nil
}

// pruneQuota drops keys whose charges are all beyond the horizon.
func (s *state) pruneQuota(now time.Time) {
	cut := now.Add(-queue.QuotaHorizon)

	for k, ev := range s.Quota {
		if len(ev) == 0 || !ev[len(ev)-1].At.After(cut) {
			delete(s.Quota, k)
		}
	}
}

func (s *state) applyLease(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: lease for an unknown job", ErrCorrupt)
	}

	s.Leases[r.Token] = &Lease{QID: r.QID, Token: r.Token, Attempt: r.Attempt, Deadline: r.Deadline, FixedEnd: r.FixedEnd, Rcpts: r.Rcpts}
	s.Attempt = max(s.Attempt, r.Attempt)
	s.Cursor++

	for _, i := range r.Rcpts {
		if i < 0 || i >= len(j.Rcpts) {
			return fmt.Errorf("%w: lease for an unknown recipient", ErrCorrupt)
		}

		ri := &j.Rcpts[i]
		ri.Doubt = ri.Doubt || ri.State == queue.StateUncertain
		ri.State, ri.Token, ri.Risk = queue.StateActive, r.Token, false
		ri.Attempts++

		if ri.Binding == "" {
			ri.Binding = r.Binding
		}
	}

	return nil
}

// record keeps an update's outcomes as events: with its lease's attempt
// ID for a result or an expired lease, attempt 0 for a lifetime end. A
// record written before M4.5 WP-2c carries no time; its events have none.
func (s *state) record(r *record, j *Job) {
	var attempt int64
	if l := s.Leases[r.Token]; l != nil {
		attempt = l.Attempt
	}

	for _, u := range r.Updates {
		s.happened(r.QID, queue.Event{
			Recipient: u.R, Attempt: attempt, At: r.At, Route: j.RouteOf(u.R),
			State: u.State, Code: u.Code, Enhanced: u.Enhanced, Reason: u.Reason, Evidence: u.Evidence,
		})
	}
}

// happened adds one outcome to the job's events and to the status of its
// native submission.
func (s *state) happened(qid string, e queue.Event) {
	ev := s.eventsOf(qid)
	ev[e.Recipient] = queue.AppendEvent(ev[e.Recipient], e)

	if sub := s.submissionOf(qid); sub != nil {
		sub.Put(e)
	}
}

// eventsOf is the job's events, to add to.
func (s *state) eventsOf(qid string) map[int][]queue.Event {
	if s.Events == nil {
		s.Events = map[string]map[int][]queue.Event{}
	}

	if s.Events[qid] == nil {
		s.Events[qid] = map[int][]queue.Event{}
	}

	return s.Events[qid]
}

// removed records the disposition of a recipient that never was due.
func (s *state) removed(j *Job, i int, source string, at time.Time) {
	r := j.Rcpts[i]

	s.happened(j.QID, queue.Event{
		Recipient: i, At: at, Route: j.RouteOf(i), State: r.State, Code: r.Code, Enhanced: r.Enhanced, Reason: r.Reason, Evidence: queue.RemovalEvidence(source),
	})
}

// applyUpdate sets recipient states and ends their part of the lease.
func (s *state) applyUpdate(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: update for an unknown job", ErrCorrupt)
	}

	for _, u := range r.Updates {
		if u.R < 0 || u.R >= len(j.Rcpts) {
			return fmt.Errorf("%w: update for an unknown recipient", ErrCorrupt)
		}

		old := j.Rcpts[u.R]

		j.Rcpts[u.R] = RecipientInfo{
			State: u.State, Attempts: u.Attempts, Failures: u.Failures, Due: u.Due, Base: u.Base,
			Code: u.Code, Enhanced: u.Enhanced, Reason: u.Reason, ReportPending: u.ReportPending,
			// A delay notice stays owed while the recipient is open and is
			// recorded once (M3.5 WP-3b).
			DelayPending: old.DelayPending && !u.State.Final(), DelayDone: old.DelayDone, DelayAt: old.DelayAt,
			// An expanded report is owed whatever the result (M3.5 WP-3c).
			ExpandPending: old.ExpandPending,
			// A result never changes the lifetime or the hold.
			Expires: old.Expires, Locks: old.Locks, PausedAt: old.PausedAt, Remaining: old.Remaining,
			Binding: old.Binding, Route: old.Route, Selected: old.Selected || u.Selected, Override: old.Override,
			// A possible handoff stays in doubt (finding F1).
			Doubt: old.Doubt,
		}

		if !u.DelayAt.IsZero() && !old.DelayDone {
			// A hook's nextDsnAt moves a notice not yet recorded.
			j.Rcpts[u.R].DelayAt = u.DelayAt
		}

		if u.Override != "" {
			j.Rcpts[u.R].Override = u.Override
		}

		if u.Route != "" && u.Route != j.RouteOf(u.R) {
			j.Rcpts[u.R].Route, j.Rcpts[u.R].Binding = u.Route, ""
		}

		// After the route, as PostgreSQL reads it.
		s.recordCopy(j, r, u, old.State)
	}

	s.record(r, j)

	if l := s.Leases[r.Token]; l != nil {
		l.Rcpts = remaining(l.Rcpts, r.Updates)
		if len(l.Rcpts) == 0 {
			delete(s.Leases, r.Token)
		}
	}

	return nil
}

// recordCopy adds the failure record of an automatic copy that u fails.
func (s *state) recordCopy(j *Job, r *record, u update, was queue.State) {
	if u.State != queue.StateFailed || was == queue.StateFailed || !j.Env.Recipients[u.R].Hidden() {
		return
	}

	s.CopySeq++
	s.Copies = append(s.Copies, queue.CopyFailure{Seq: s.CopySeq, QID: r.QID, Recipient: u.R, Route: j.RouteOf(u.R),
		Code: u.Code, Enhanced: u.Enhanced, Reason: u.Reason, At: r.At})
}

// escalate marks the copy failure records seqs names escalated and
// drops the oldest escalated ones beyond queue.MaxCopyFailures; pending
// records are never dropped, wherever they lie. Records are in
// sequence order, so each mark is a binary search and the drop is one
// pass.
func (s *state) escalate(seqs []int64) {
	for _, seq := range seqs {
		i, ok := slices.BinarySearchFunc(s.Copies, seq, func(c queue.CopyFailure, seq int64) int { return cmp.Compare(c.Seq, seq) })
		if ok {
			s.Copies[i].Escalated = true
		}
	}

	escalated := 0

	for _, c := range s.Copies {
		if c.Escalated {
			escalated++
		}
	}

	drop := escalated - queue.MaxCopyFailures
	if drop <= 0 {
		return
	}

	s.Copies = slices.DeleteFunc(s.Copies, func(c queue.CopyFailure) bool {
		if c.Escalated && drop > 0 {
			drop--

			return true
		}

		return false
	})
}

func remaining(rcpts []int, ups []update) []int {
	done := map[int]bool{}
	for _, u := range ups {
		done[u.R] = true
	}

	out := rcpts[:0:0]

	for _, i := range rcpts {
		if !done[i] {
			out = append(out, i)
		}
	}

	return out
}

// applyDue makes recipients due, on another route if the record names one: the
// egress identity and the properties bound with the old one go.
func (s *state) applyDue(r *record) error {
	j := s.Jobs[r.QID]
	if j == nil {
		return fmt.Errorf("%w: due record for an unknown job", ErrCorrupt)
	}

	for _, i := range r.Rcpts {
		if i < 0 || i >= len(j.Rcpts) {
			return fmt.Errorf("%w: due record for an unknown recipient", ErrCorrupt)
		}

		ri := &j.Rcpts[i]
		ri.Due = r.At

		if r.Route != "" {
			ri.Route, ri.Selected, ri.Binding, ri.Override = r.Route, true, "", ""
		}
	}

	return nil
}
