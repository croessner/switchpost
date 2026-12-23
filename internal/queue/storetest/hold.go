package storetest

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// M2.3: holds pause each recipient's lifetime (ARCHITECTURE §5 "Confirmed
// hold rule", "Persistence per recipient", "Ongoing handoffs"), with the
// suite's manual clock.

const lockA, lockB = "admin:a", "admin:b"

func (f *fixture) hold(qid queue.QueueID, rcpts []int, lock string) []int {
	f.t.Helper()

	changed, err := f.s.HoldRecipients(f.ctx, qid, rcpts, lock)
	if err != nil {
		f.t.Fatalf("hold %s: %v", lock, err)
	}

	return changed
}

func (f *fixture) release(qid queue.QueueID, rcpts []int, lock string) []int {
	f.t.Helper()

	changed, err := f.s.ReleaseRecipients(f.ctx, qid, rcpts, lock)
	if err != nil {
		f.t.Fatalf("release %s: %v", lock, err)
	}

	return changed
}

func (f *fixture) report(l queue.Lease, rcpt int, o queue.Outcome) {
	f.t.Helper()

	res := queue.Result{Recipient: rcpt, Outcome: o, Code: 250, Enhanced: "2.0.0", Reason: "peer.accepted"}
	if o == queue.OutcomeDeferred {
		res.Code, res.Enhanced, res.Reason = 451, "4.7.1", "peer.deferred"
		res.Evidence = "host=a tls=1.3"
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{res}); err != nil {
		f.t.Fatalf("report %s: %v", o, err)
	}
}

func (f *fixture) leaseOf(qid queue.QueueID, route string, rcpts ...int) queue.Lease {
	f.t.Helper()

	l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: route, Rcpts: rcpts})
	if err != nil {
		f.t.Fatalf("lease %v: %v", rcpts, err)
	}

	return l
}

// A hold freezes the remaining lifetime and a release resumes it: with 96
// hours left, a hold of ten days leaves exactly 96 hours. Time on hold never
// expires the recipient; the queue age goes on; a restart keeps the hold.
func testHoldPausesLifetime(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	f.advance(24 * time.Hour)

	if got := f.hold(qid, nil, lockA); !slices.Equal(got, []int{0}) {
		t.Fatalf("hold changed %v", got)
	}

	paused := f.now()

	f.reopen()

	r := f.job(qid).Rcpts[0]
	if !r.Held() || !r.Expires.IsZero() || r.Remaining != 96*time.Hour || !r.PausedAt.Equal(paused) || !f.job(qid).Held {
		t.Fatalf("held recipient after reopen: %+v", r)
	}

	f.advance(240 * time.Hour)
	f.expireAll()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateReady || r.ReportPending {
		t.Fatalf("a hold past the lifetime expired the recipient: %+v", r)
	}

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("held recipient selected: %+v", cs)
	}

	if j := f.job(qid); !f.now().After(j.AcceptedAt.Add(policy.MaxAge)) {
		t.Fatal("the queue age stopped during the hold")
	}

	f.release(qid, nil, lockA)
	f.checkResumed(qid, 96*time.Hour)
}

// checkResumed checks a released recipient: due now, lifetime ending after
// left, and expiring exactly then.
func (f *fixture) checkResumed(qid queue.QueueID, left time.Duration) {
	t := f.t
	t.Helper()

	r := f.job(qid).Rcpts[0]
	if r.Held() || !r.Expires.Equal(f.now().Add(left)) || r.Remaining != 0 || !r.Due.Equal(f.now()) || f.job(qid).Held {
		t.Fatalf("released recipient: %+v", r)
	}

	f.advance(left - time.Second)
	f.expireAll()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateReady {
		t.Fatalf("expired before its frozen budget ran out: %s", r.State)
	}

	f.advance(time.Second)
	f.expireAll()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateFailed || !r.ReportPending {
		t.Fatalf("not expired at the end of its budget: %+v", r)
	}
}

// Repeating a hold with the same lock changes nothing; the last of two
// locks releases; a second pause freezes the then remaining budget, so a
// consumed budget never returns. A lock not set releases nothing.
func testHoldLocks(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	f.hold(qid, nil, lockA)

	if got := f.hold(qid, nil, lockA); len(got) != 0 {
		t.Fatalf("repeated hold changed %v", got)
	}

	f.hold(qid, nil, lockB)
	f.advance(time.Hour)

	if got := f.release(qid, nil, "admin:c"); len(got) != 0 {
		t.Fatalf("release of a lock not set changed %v", got)
	}

	f.release(qid, nil, lockA)

	if r := f.job(qid).Rcpts[0]; !r.Held() || !slices.Equal(r.Locks, []string{lockB}) || r.Remaining != policy.MaxAge {
		t.Fatalf("one of two locks released: %+v", r)
	}

	f.release(qid, nil, lockB)

	if got := f.release(qid, nil, lockB); len(got) != 0 {
		t.Fatalf("repeated release changed %v", got)
	}

	f.advance(10 * time.Hour)
	f.hold(qid, nil, lockA)

	if r := f.job(qid).Rcpts[0]; r.Remaining != policy.MaxAge-10*time.Hour {
		t.Fatalf("second pause froze %s, want %s", r.Remaining, policy.MaxAge-10*time.Hour)
	}
}

// Delivered and failed recipients stay as they are; a hold of a finished
// job changes nothing. Hold and release never touch counters, results or
// report obligations, and a held open recipient keeps the content.
func testHoldCompletedBranches(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDelivered)

	if got := f.hold(qid, nil, lockA); !slices.Equal(got, []int{1}) {
		t.Fatalf("hold changed %v, want only the open recipient", got)
	}

	j := f.job(qid)
	if r := j.Rcpts[0]; r.State != queue.StateDelivered || len(r.Locks) != 0 || r.Attempts != 1 {
		t.Fatalf("delivered recipient changed by the hold: %+v", r)
	}

	if j.Rcpts[1].ReportPending || j.ContentReleased {
		t.Fatalf("hold changed obligations or content: %+v", j)
	}

	f.release(qid, nil, lockA)
	f.report(f.leaseOf(qid, "a", 1), 1, queue.OutcomeDelivered)

	if got := f.hold(qid, nil, lockA); len(got) != 0 {
		t.Fatalf("hold of a finished job changed %v", got)
	}

	if j := f.job(qid); !j.ContentReleased || j.Held {
		t.Fatalf("finished job: %+v", j)
	}
}

// A release never moves a due time earlier: a future retry keeps its time;
// one that fell due during the hold is due at the release, not before.
// Counters are untouched.
func testHoldNoPrematureRetry(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)

	before := f.job(qid).Rcpts[0]

	f.hold(qid, nil, lockA)
	f.advance(time.Minute)
	f.release(qid, nil, lockA)

	r := f.job(qid).Rcpts[0]
	if !r.Due.Equal(before.Due) || r.Attempts != before.Attempts || r.Failures != before.Failures || r.State != queue.StateDeferred {
		t.Fatalf("short hold moved the retry: %+v, before %+v", r, before)
	}

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("retry selected before its due time: %+v", cs)
	}

	f.hold(qid, nil, lockA)
	f.advance(time.Hour)
	f.release(qid, nil, lockA)

	if r := f.job(qid).Rcpts[0]; !r.Due.Equal(f.now()) || r.Attempts != before.Attempts {
		t.Fatalf("retry after a long hold: %+v", r)
	}
}

// An attempt under way when the hold comes: the handoff-risk marker is
// refused, so the attempt stops before the terminator; renewal still works;
// its result applies and the recipient stays held. A delivery already past
// the marker is secured; a lease that expires after its marker leaves the
// recipient uncertain, still held, and uncertain after the release.
func testHoldOngoingAttempt(f *fixture) {
	_, qid := f.publish(envelope(3, "a"), body)

	f.holdBeforeMarker(qid)
	f.holdAfterMarker(qid)
	f.holdThenLeaseExpiry(qid)
}

func (f *fixture) holdBeforeMarker(qid queue.QueueID) {
	t := f.t
	l := f.leaseOf(qid, "a", 0)
	f.hold(qid, []int{0}, lockA)

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateActive || !r.Held() {
		t.Fatalf("leased recipient after the hold: %+v", r)
	}

	is(t, "mark risk of a held recipient", f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{0}), queue.ErrHeld)

	if _, err := f.s.Renew(f.ctx, queue.Token(l.Token)); err != nil {
		t.Fatalf("renew under a hold: %v", err)
	}

	f.report(l, 0, queue.OutcomeDeferred)

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateDeferred || !r.Held() || r.Attempts != 1 || r.Failures != 1 {
		t.Fatalf("deferred under a hold: %+v", r)
	}
}

func (f *fixture) holdAfterMarker(qid queue.QueueID) {
	t := f.t

	l := f.leaseOf(qid, "a", 1)
	if err := f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{1}); err != nil {
		t.Fatal(err)
	}

	f.hold(qid, []int{1}, lockA)
	f.report(l, 1, queue.OutcomeDelivered)

	if r := f.job(qid).Rcpts[1]; r.State != queue.StateDelivered {
		t.Fatalf("delivery past the marker under a hold: %+v", r)
	}
}

func (f *fixture) holdThenLeaseExpiry(qid queue.QueueID) {
	t := f.t

	l := f.leaseOf(qid, "a", 2)
	if err := f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{2}); err != nil {
		t.Fatal(err)
	}

	f.hold(qid, []int{2}, lockA)
	f.advance(queue.LeaseDuration + time.Second)
	f.expireAll()

	if r := f.job(qid).Rcpts[2]; r.State != queue.StateUncertain || !r.Held() || r.Attempts != 1 {
		t.Fatalf("lease expired under a hold: %+v", r)
	}

	f.release(qid, []int{2}, lockA)

	if r := f.job(qid).Rcpts[2]; r.State != queue.StateUncertain || r.Due.Before(f.now()) {
		t.Fatalf("uncertain recipient after the release: %+v", r)
	}
}

// An attempt that a hold stopped before the terminator, reported with
// queue.ReasonHeld, is not counted: on the last allowed attempt the
// recipient stays deferred and held without a report obligation, and the
// release allows one more attempt.
func testHoldStopsLastAttempt(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	for range policy.MaxAttempts - 1 {
		f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)
		f.advance(policy.MaxInterval)
	}

	l := f.leaseOf(qid, "a", 0)
	f.hold(qid, nil, lockA)
	is(t, "mark risk", f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{0}), queue.ErrHeld)

	stopped := queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonHeld}
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{stopped}); err != nil {
		t.Fatal(err)
	}

	r := f.job(qid).Rcpts[0]
	if r.State != queue.StateDeferred || !r.Held() || r.ReportPending || r.Attempts != policy.MaxAttempts-1 || r.Failures != policy.MaxAttempts-1 {
		t.Fatalf("last attempt stopped by a hold: %+v", r)
	}

	f.release(qid, nil, lockA)
	f.leaseOf(qid, "a", 0)

	f.holdStopsBundle(stopped)
}

// holdStopsBundle: a hold on one recipient stops the whole attempt, so its
// unheld co-recipient is not counted either and is leased again alone,
// while the reason alone never uncounts an attempt of a lease without a
// held recipient.
func (f *fixture) holdStopsBundle(stopped queue.Result) {
	t := f.t
	_, pair := f.publish(envelope(2, "a"), body)
	l := f.leaseOf(pair, "a", 0, 1)
	f.hold(pair, []int{0}, lockA)
	is(t, "mark risk of a bundle", f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{0, 1}), queue.ErrHeld)

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonHeld},
		{Recipient: 1, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonHeld},
	}); err != nil {
		t.Fatal(err)
	}

	if r := f.job(pair).Rcpts[1]; r.State != queue.StateDeferred || r.Attempts != 0 || r.Failures != 0 || r.ReportPending || r.Held() {
		t.Fatalf("unheld co-recipient of a held one: %+v", r)
	}

	f.leaseOf(pair, "a", 1)

	_, free := f.publish(envelope(1, "a"), body)
	l = f.leaseOf(free, "a", 0)

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{stopped}); err != nil {
		t.Fatal(err)
	}

	if r := f.job(free).Rcpts[0]; r.Attempts != 1 || r.Failures != 1 {
		t.Fatalf("held reason without a hold: %+v", r)
	}
}

// The attempt cap counts real attempts, so a peer's deferral under a hold
// that reaches it ends the recipient.
func testHoldAttemptCap(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	for range policy.MaxAttempts - 1 {
		f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)
		f.advance(policy.MaxInterval)
	}

	l := f.leaseOf(qid, "a", 0)
	f.hold(qid, nil, lockA)
	f.report(l, 0, queue.OutcomeDeferred)

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateFailed || r.Attempts != policy.MaxAttempts || !r.ReportPending {
		t.Fatalf("attempt cap under a hold: %+v", r)
	}
}

// A candidate with a held recipient is refused as a whole; selection offers
// only the recipients that are not held.
func testHoldSelection(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	f.hold(qid, []int{1}, lockA)

	_, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0, 1}})
	is(t, "lease with a held recipient", err, queue.ErrNotDue)

	cs := f.selectAll()
	if len(cs) != 1 || !slices.Equal(cs[0].Rcpts, []int{0}) {
		t.Fatalf("selection with a held recipient: %+v", cs)
	}
}

// Holds racing 16 leases of one recipient: afterwards no new lease starts,
// at most one attempt was counted, and the hold covers the recipient.
func testHoldLeaseRace(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		granted int
	)

	start := make(chan struct{})

	for range 16 {
		wg.Go(func() {
			<-start

			if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}}); err == nil {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		})
	}

	wg.Go(func() {
		<-start

		if _, err := f.s.HoldRecipients(f.ctx, qid, nil, lockA); err != nil {
			t.Errorf("hold: %v", err)
		}
	})

	close(start)
	wg.Wait()

	r := f.job(qid).Rcpts[0]
	if granted > 1 || r.Attempts != int64(granted) || !r.Held() {
		t.Fatalf("hold racing leases: %d granted, %+v", granted, r)
	}

	_, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}})
	is(t, "lease after the hold", err, queue.ErrNotDue)
}

// Held rows never hide work: more held due recipients than one selection
// page, and more held expired ones than one expiry batch, ahead of the rows
// that must be found.
func testHoldStarvation(f *fixture) {
	t := f.t

	for range 300 {
		_, qid := f.publish(envelope(1, "a"), body)
		f.hold(qid, nil, lockA)
	}

	f.advance(time.Second)

	_, free := f.publish(envelope(1, "a"), body)

	cs := f.selectAll()
	if len(cs) != 1 || cs[0].QID != free {
		t.Fatalf("selection behind held rows: %d candidates", len(cs))
	}

	f.advance(policy.MaxAge)
	f.expireAll()

	if r := f.job(free).Rcpts[0]; r.State != queue.StateFailed {
		t.Fatalf("expiry behind held rows: %s", r.State)
	}
}

// Invalid requests change nothing.
func testHoldRefusals(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	_, err := f.s.HoldRecipients(f.ctx, "unknown", nil, lockA)
	is(t, "unknown queue ID", err, queue.ErrNoJob)

	for _, rcpts := range [][]int{{2}, {-1}, {0, 0}} {
		_, err = f.s.HoldRecipients(f.ctx, qid, rcpts, lockA)
		is(t, "recipient index", err, queue.ErrInvalid)
	}

	for _, lock := range []string{"", "Admin", "admin a", "admin:\n", string(make([]byte, 65))} {
		_, err = f.s.HoldRecipients(f.ctx, qid, nil, lock)
		is(t, "lock name", err, queue.ErrInvalid)
	}

	for i := range queue.MaxLocks {
		f.hold(qid, []int{0}, "admin:"+string(rune('a'+i)))
	}

	_, err = f.s.HoldRecipients(f.ctx, qid, nil, "admin:z")
	is(t, "lock limit", err, queue.ErrFull)

	if j := f.job(qid); len(j.Rcpts[0].Locks) != queue.MaxLocks || j.Rcpts[1].Held() {
		t.Fatalf("refused hold changed the job: %+v", j.Rcpts)
	}
}

// A checksum failure sets the integrity lock on the job's open recipients:
// no expiry while it stands; only its release resumes delivery.
func testIntegrityHold(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	l := f.leaseOf(qid, "a", 0)

	if got, err := f.s.Hold(f.ctx, queue.Token(l.Token)); err != nil || got != qid {
		t.Fatalf("integrity hold: %q %v", got, err)
	}

	f.report(l, 0, queue.OutcomeDeferred)
	f.advance(policy.MaxAge + time.Hour)
	f.expireAll()

	for i, r := range f.job(qid).Rcpts {
		if !slices.Equal(r.Locks, []string{queue.LockIntegrity}) || r.State.Final() {
			t.Fatalf("recipient %d under the integrity hold: %+v", i, r)
		}
	}

	f.release(qid, nil, queue.LockIntegrity)

	// The one attempted before and the other come apart: retries have a turn of
	// their own.
	if cs := f.selectAll(); len(cs) != 2 || cs[0].Retry == cs[1].Retry {
		t.Fatalf("after the integrity release: %+v", cs)
	}
}

// A changed lifetime reaches only new mail: each recipient keeps the
// lifetime of its acceptance, held or not, across a reopen.
func testLifetimeNewMailOnly(f *fixture) {
	t := f.t
	_, old := f.publish(envelope(1, "a"), body)
	_, held := f.publish(envelope(1, "a"), body)

	f.hold(held, nil, lockA)

	longer := policy
	longer.MaxAge = 192 * time.Hour

	acc, _ := f.prepare()
	f.write(acc, body)

	fresh, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), longer)
	if err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if r := f.job(old).Rcpts[0]; !r.Expires.Equal(Start.Add(policy.MaxAge)) {
		t.Fatalf("old mail took the new lifetime: %s", r.Expires)
	}

	if r := f.job(held).Rcpts[0]; r.Remaining != policy.MaxAge {
		t.Fatalf("held mail took the new lifetime: %s", r.Remaining)
	}

	if r := f.job(fresh).Rcpts[0]; !r.Expires.Equal(Start.Add(longer.MaxAge)) {
		t.Fatalf("new mail lifetime: %s", r.Expires)
	}
}

// A hold taken after the lifetime ended but before an expiry pass keeps no
// budget: the recipient survives the hold and expires at the first pass
// after the release.
func testHoldAfterLifetime(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	f.advance(policy.MaxAge + time.Minute)
	f.hold(qid, nil, lockA)

	if r := f.job(qid).Rcpts[0]; r.Remaining != 0 || !r.Held() {
		t.Fatalf("hold after the lifetime: %+v", r)
	}

	f.advance(24 * time.Hour)
	f.expireAll()

	if r := f.job(qid).Rcpts[0]; r.State.Final() {
		t.Fatalf("expired during the hold: %+v", r)
	}

	f.release(qid, nil, lockA)

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("expired recipient selected after the release: %+v", cs)
	}

	f.expireAll()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateFailed || !r.ReportPending {
		t.Fatalf("after the release: %+v", r)
	}
}

// A checked hold (M4.5 WP-2) applies only while the recipients' version
// is the one the caller read from Job: a lease or a report in between
// makes it stale and changes nothing; the returned version is the one Job
// reads afterwards, and a release with it applies.
func testHoldChecked(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	v := queue.HoldVersion(f.job(qid).Rcpts)

	l := f.leaseOf(qid, "a", 0)
	f.report(l, 0, queue.OutcomeDeferred)

	if _, _, err := f.s.HoldChecked(f.ctx, qid, nil, lockA, false, v); !errors.Is(err, queue.ErrStale) {
		t.Fatalf("hold with a stale version: %v", err)
	}

	if j := f.job(qid); len(j.Rcpts[0].Locks)+len(j.Rcpts[1].Locks) != 0 {
		t.Fatalf("a stale hold changed the job: %+v", j.Rcpts)
	}

	v = queue.HoldVersion(f.job(qid).Rcpts)

	changed, after, err := f.s.HoldChecked(f.ctx, qid, []int{1}, lockA, false, v)
	if err != nil || !slices.Equal(changed, []int{1}) || after == v || after != queue.HoldVersion(f.job(qid).Rcpts) {
		t.Fatalf("checked hold: %v %v %q", changed, err, after)
	}

	f.reopen()

	if got := queue.HoldVersion(f.job(qid).Rcpts); got != after {
		t.Fatalf("version after reopen %q, want %q", got, after)
	}

	if changed, _, err := f.s.HoldChecked(f.ctx, qid, []int{1}, lockA, true, after); err != nil || !slices.Equal(changed, []int{1}) {
		t.Fatalf("checked release: %v %v", changed, err)
	}

	if _, _, err := f.s.HoldChecked(f.ctx, "no-such-job", nil, lockA, false, v); !errors.Is(err, queue.ErrNoJob) {
		t.Fatalf("unknown job: %v", err)
	}
}

// The job listing (M4.5 WP-2b) pages through the published jobs in queue
// ID order and leaves out a job whose content is released.
func testJobListing(f *fixture) {
	t := f.t

	var qids []queue.QueueID

	for range 3 {
		_, qid := f.publish(envelope(1, "a"), body)
		qids = append(qids, qid)
	}

	slices.Sort(qids)

	page, err := f.s.Jobs(f.ctx, "", 2)
	if err != nil || !slices.Equal(page, qids[:2]) {
		t.Fatalf("first page %v %v, want %v", page, err, qids[:2])
	}

	page, err = f.s.Jobs(f.ctx, page[1], 2)
	if err != nil || !slices.Equal(page, qids[2:]) {
		t.Fatalf("second page %v %v, want %v", page, err, qids[2:])
	}

	if page, err := f.s.Jobs(f.ctx, "", 0); err != nil || len(page) != 0 {
		t.Fatalf("limit 0: %v %v", page, err)
	}

	l := f.leaseOf(qids[0], "a", 0)
	f.report(l, 0, queue.OutcomeDelivered)
	f.sweepAll()

	if !f.job(qids[0]).ContentReleased {
		t.Fatal("content not released after the only recipient was delivered and swept")
	}

	if page, err := f.s.Jobs(f.ctx, "", 10); err != nil || !slices.Equal(page, qids[1:]) {
		t.Fatalf("after release %v %v, want %v", page, err, qids[1:])
	}
}

// The attempt history (M4.5 WP-2c) records each result with its lease's
// attempt ID and time, an expired lease and a lifetime end, keeps them
// across a restart, keeps the newest queue.MaxEvents per recipient and
// ends with the job.
func testAttemptHistory(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	if ev := f.events(qid); len(ev) != 0 {
		t.Fatalf("events of a new job: %+v", ev)
	}

	l := f.leaseOf(qid, "a", 0)
	at := f.now()
	f.report(l, 0, queue.OutcomeDeferred)

	l1 := f.leaseOf(qid, "a", 1)
	f.advance(time.Hour)
	f.expireAll()

	ev := f.events(qid)
	if len(ev) != 2 {
		t.Fatalf("events after a result and an expired lease: %+v", ev)
	}

	f.checkFirstEvents(ev, l, l1, at)

	f.reopen()

	if again := f.events(qid); len(again) != 2 || again[0].ID() != ev[0].ID() || !again[0].At.Equal(ev[0].At) {
		t.Fatalf("events after reopen %+v, want %+v", again, ev)
	}

	f.advance(30 * 24 * time.Hour)
	f.expireAll()

	// By recipient: each one's lifetime end follows its earlier event
	// and keeps the last reply.
	ev = f.events(qid)
	if len(ev) != 4 || ev[1].ID() != "L0" || ev[3].ID() != "L1" || ev[1].State != queue.StateFailed || ev[1].Code != 451 || ev[1].Enhanced != "4.7.1" {
		t.Fatalf("events after the lifetime end: %+v", ev)
	}

	f.checkEventPages(qid)
}

// Many attempts keep only the newest queue.MaxEvents events of the
// recipient, in order.
func testAttemptHistoryBound(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	var last int64

	for range queue.MaxEvents + 3 {
		var (
			l   queue.Lease
			err error
		)

		for range 1000 {
			if l, err = f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}}); !errors.Is(err, queue.ErrNotDue) {
				break
			}

			f.advance(time.Minute)
		}

		if err != nil {
			t.Fatalf("lease: %v", err)
		}

		res := queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "peer.deferred", Evidence: "host=a tls=1.3", NotBefore: f.now()}
		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{res}); err != nil {
			t.Fatalf("report: %v", err)
		}

		last = l.Attempt
	}

	ev := f.events(qid)
	if len(ev) != queue.MaxEvents || ev[len(ev)-1].Attempt != last {
		t.Fatalf("%d events, last %+v, want %d ending with attempt %d", len(ev), ev[len(ev)-1], queue.MaxEvents, last)
	}

	for i := 1; i < len(ev); i++ {
		if ev[i].Attempt <= ev[i-1].Attempt {
			t.Fatalf("events out of order: %+v", ev)
		}
	}
}

func (f *fixture) events(qid queue.QueueID) []queue.Event {
	f.t.Helper()

	ev, err := f.s.Events(f.ctx, qid, 0, 1000)
	if err != nil {
		f.t.Fatalf("events: %v", err)
	}

	return ev
}

// checkFirstEvents checks the result event of lease l, reported at at,
// and the expired lease l1.
func (f *fixture) checkFirstEvents(ev []queue.Event, l, l1 queue.Lease, at time.Time) {
	f.t.Helper()

	want := queue.Event{Recipient: 0, Attempt: l.Attempt, At: at, Route: "a", State: queue.StateDeferred, Code: 451, Enhanced: "4.7.1", Reason: "peer.deferred", Evidence: "host=a tls=1.3"}
	if got := ev[0]; !got.At.Equal(want.At) {
		f.t.Fatalf("result event at %v, want %v", got.At, want.At)
	} else if got.At = want.At; got != want {
		f.t.Fatalf("result event %+v, want %+v", got, want)
	}

	if got := ev[1]; got.Recipient != 1 || got.Attempt != l1.Attempt || got.State != queue.StateDeferred || got.Reason != "lease_expired" {
		f.t.Fatalf("expired lease event %+v", got)
	}
}

// checkEventPages checks that a page of recipients holds only theirs
// and that an unknown job is refused.
func (f *fixture) checkEventPages(qid queue.QueueID) {
	f.t.Helper()

	// A page of recipients holds only theirs.
	if page, err := f.s.Events(f.ctx, qid, 1, 5); err != nil || len(page) != 2 || page[0].Recipient != 1 || page[1].ID() != "L1" {
		f.t.Fatalf("page from recipient 1: %+v %v", page, err)
	}

	if page, err := f.s.Events(f.ctx, qid, 0, 1); err != nil || len(page) != 2 || page[1].ID() != "L0" {
		f.t.Fatalf("page of recipient 0: %+v %v", page, err)
	}

	if page, err := f.s.Events(f.ctx, qid, 2, 5); err != nil || len(page) != 0 {
		f.t.Fatalf("page past the recipients: %+v %v", page, err)
	}

	if _, err := f.s.Events(f.ctx, "no-such-job", 0, 1); !errors.Is(err, queue.ErrNoJob) {
		f.t.Fatalf("unknown job: %v", err)
	}
}

// testAcceptHold (M13.1): a message held at its acceptance is there with its
// lock and its reason from the first moment, also after a restart, and never
// due. The hold area is bounded: what no longer fits is refused with nothing
// published, while other mail and a later administrative hold go on. A
// release lets the job run its whole lifetime.
func testAcceptHold(f *fixture) {
	t := f.t
	held := func(n int) queue.Envelope {
		e := envelope(n, "a")
		e.Hold = &queue.AcceptHold{Source: "milter:scan", Reason: "looks bad"}

		return e
	}

	_, qid := f.publish(held(2), body)
	f.reopen()

	j := f.job(qid)
	if j.Env.Hold == nil || *j.Env.Hold != (queue.AcceptHold{Source: "milter:scan", Reason: "looks bad"}) {
		t.Fatalf("hold %+v", j.Env.Hold)
	}

	for i, r := range j.Rcpts {
		if !r.Held() || !slices.Equal(r.Locks, []string{queue.LockQuarantine}) || !r.Expires.IsZero() || r.Remaining <= 0 {
			t.Errorf("recipient %d: %+v", i, r)
		}
	}

	f.advance(1000 * time.Hour)
	fullHoldArea(f, held)

	if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}}); !errors.Is(err, queue.ErrNotDue) {
		t.Fatalf("a held recipient was leased: %v", err)
	}

	left := j.Rcpts[0].Remaining

	f.release(qid, []int{0}, queue.LockQuarantine)

	j = f.job(qid)
	if r := j.Rcpts[0]; r.Held() || !r.Expires.Equal(f.now().Add(left)) || !j.Rcpts[1].Held() {
		t.Fatalf("after the release: %+v", j.Rcpts)
	}

	f.leaseOf(qid, "a", 0)
}

// fullHoldArea fills the area beside the one message held and frees it.
func fullHoldArea(f *fixture, held func(int) queue.Envelope) {
	t := f.t

	// By bytes, then by messages.
	refuse := func(data []byte) {
		t.Helper()

		acc, _ := f.prepare()

		n, sum, err := f.s.WriteContent(f.ctx, acc, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}

		_, err = f.s.Publish(f.ctx, acc, held(1), n, sum, policy)
		is(t, "a full hold area", err, queue.ErrHoldFull)
		is(t, "a full hold area", err, queue.ErrFull)

		if err := f.s.Abort(f.ctx, acc, f.now()); err != nil {
			t.Fatalf("nothing was published, yet the abort fails: %v", err)
		}
	}

	refuse(bytes.Repeat([]byte("x"), 1000))

	_, second := f.publish(held(1), body)
	refuse(body)

	_, plain := f.publish(envelope(1, "a"), body)
	f.hold(plain, nil, "operator")

	if inv, err := f.s.Inventory(f.ctx, f.now()); err != nil || inv.HeldMessages != 3 {
		t.Fatalf("inventory %+v %v", inv, err)
	}

	f.release(plain, nil, "operator")
	f.release(second, nil, queue.LockQuarantine)
	f.publish(held(1), body)
}

// testRemovedRecipient (M13.2): a recipient a filter removed is published
// with its final state, who removed it and, when wanted, the failure report
// NOTIFY asks for; it is never due, a hold passes it by, and the job ends with
// the recipients that stayed.
func testRemovedRecipient(f *fixture) {
	t := f.t
	env := envelope(4, "a")
	env.From = "sender@example.org"
	env.Recipients[1].Removed = &queue.Removal{Source: "milter:scan", Report: true}
	env.Recipients[2].Removed = &queue.Removal{Source: "lua:fix"}
	env.Recipients[3].Removed = &queue.Removal{Source: "milter:scan", Report: true}
	env.Recipients[3].Via = []queue.Via{{Origin: 3, Address: env.Recipients[3].Original, Notify: "NEVER"}}
	env.Hold = &queue.AcceptHold{Source: "rule:x"}

	_, qid := f.publish(env, body)
	f.reopen()

	j := f.job(qid)
	if !j.Rcpts[0].Held() || j.Rcpts[0].State != queue.StateReady {
		t.Errorf("the recipient that stayed: %+v", j.Rcpts[0])
	}

	checkRemoved(t, j, f.events(qid))

	f.release(qid, nil, queue.LockQuarantine)

	if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{1}}); !errors.Is(err, queue.ErrNotDue) {
		t.Errorf("a removed recipient was leased: %v", err)
	}

	f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDelivered)

	if j := f.job(qid); j.ContentReleased || !j.Rcpts[0].State.Final() {
		t.Errorf("the owed report lost its content: %+v", j)
	}
}

// testPrepareAs (M13.2): a queue ID the receiver chose names the message; one
// that an acceptance or a job uses is refused, a repeat is not.
func testPrepareAs(f *fixture) {
	t := f.t
	until := f.now().Add(time.Hour)
	acc, qid := queue.NewAcceptanceID(), queue.QueueID(queue.NewAcceptanceID())

	for range 2 {
		if got, err := f.s.PrepareAs(f.ctx, acc, qid, until); err != nil || got != qid {
			t.Fatalf("chosen ID: %q %v", got, err)
		}
	}

	_, err := f.s.PrepareAs(f.ctx, queue.NewAcceptanceID(), qid, until)
	is(t, "an ID that is reserved", err, queue.ErrConflict)

	f.write(acc, body)

	if got, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy); err != nil || got != qid {
		t.Fatalf("publish: %q %v", got, err)
	}

	f.reopen()

	_, err = f.s.PrepareAs(f.ctx, queue.NewAcceptanceID(), qid, until)
	is(t, "an ID in the queue", err, queue.ErrConflict)

	_, err = f.s.PrepareAs(f.ctx, queue.NewAcceptanceID(), "../x", until)
	is(t, "no ID", err, queue.ErrConflict)

	if got, err := f.s.PrepareAs(f.ctx, queue.NewAcceptanceID(), "", until); err != nil || got == "" || got == qid {
		t.Errorf("without a choice: %q %v", got, err)
	}
}

// checkRemoved checks the removed recipients 1 to 3 and their events.
func checkRemoved(t *testing.T, j queue.Job, ev []queue.Event) {
	t.Helper()

	for i, report := range map[int]bool{1: true, 2: false, 3: false} {
		r := j.Rcpts[i]
		if r.State != queue.StateFailed || r.Held() || r.ReportPending != report || r.Attempts != 0 {
			t.Errorf("recipient %d: %+v", i, r)
		}

		if r.Code != 550 || r.Enhanced != "5.7.1" || r.Reason != queue.ReasonRemoved {
			t.Errorf("recipient %d: %+v", i, r)
		}
	}

	if len(ev) != 3 || ev[0].Recipient != 1 || ev[0].State != queue.StateFailed || ev[0].Attempt != 0 {
		t.Fatalf("events %+v", ev)
	}

	if ev[0].Evidence != "removed_by=milter:scan" || ev[1].Evidence != "removed_by=lua:fix" {
		t.Errorf("evidence %+v", ev)
	}
}

// testHookData (M14): what scanners keep is published with a message and
// survives a restart; a lease adds and removes namespaces without touching the
// others, and a stale one changes nothing.
func testHookData(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Route = "b"
	env.HookData = `{"ext":{"org.a":{"n":1}}}`

	_, qid := f.publish(env, body)
	f.reopen()

	is := func(want string) {
		t.Helper()

		if got := f.job(qid).Env.HookData; got != want {
			t.Errorf("hook data %s, want %s", got, want)
		}
	}
	is(env.HookData)

	one, two := f.leaseOf(qid, "a", 0), f.leaseOf(qid, "b", 1)

	if err := f.s.KeepHookData(f.ctx, queue.Token(one.Token), `{"traceId":"t1","ext":{"org.b":{"x":"y"}}}`); err != nil {
		t.Fatal(err)
	}

	if err := f.s.KeepHookData(f.ctx, queue.Token(two.Token), `{"traceId":"t2","ext":{"org.a":null,"org.c":{}}}`); err != nil {
		t.Fatal(err)
	}

	f.reopen()
	is(`{"traceId":"t1","ext":{"org.b":{"x":"y"},"org.c":{}}}`)

	if err := f.s.KeepHookData(f.ctx, queue.Token(one.Token), `{"ext":{"org.d":1}}`); !errors.Is(err, queue.ErrConflict) {
		t.Errorf("no object: %v", err)
	}

	f.report(one, 0, queue.OutcomeDelivered)

	if err := f.s.KeepHookData(f.ctx, queue.Token(one.Token), `{"ext":{"org.d":{}}}`); !errors.Is(err, queue.ErrStaleToken) {
		t.Errorf("stale lease: %v", err)
	}
}

// testRouteOverride (M14.3): properties chosen beside a route bind the recipient
// with it, also where the route stays, are due at once without an attempt, and
// neither a later choice nor a restart changes them.
func testRouteOverride(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(3, "base"), body)

	const one, two = `{"port":2525}`, `{"tls":"verified"}`

	l := f.leaseOf(qid, "base", 0, 1, 2)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "base", Override: one},
		{Recipient: 1, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "hub", Override: two},
		{Recipient: 2, Outcome: queue.OutcomeDeferred, Reason: "connect.refused", Route: "base"},
	}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	check := func() {
		t.Helper()

		j := f.job(qid)
		for i, want := range [][2]string{{"base", one}, {"hub", two}, {"base", ""}} {
			if j.RouteOf(i) != want[0] || j.Rcpts[i].Override != want[1] || !j.Rcpts[i].Selected {
				t.Errorf("recipient %d: %s %+v", i, j.RouteOf(i), j.Rcpts[i])
			}
		}
	}
	check()

	if j := f.job(qid); j.Rcpts[0].Attempts != 0 || j.Rcpts[0].Failures != 0 {
		t.Errorf("the choice counted as an attempt: %+v", j.Rcpts[0])
	}

	l = f.leaseOf(qid, "base", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "base", Override: two}}); err != nil {
		t.Fatal(err)
	}

	check()

	// A choice after a failure leaves the backoff as it was.
	_, qid = f.publish(envelope(1, "base"), body)

	l = f.leaseOf(qid, "base", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: "hook.skipped"}}); err != nil {
		t.Fatal(err)
	}

	before := f.job(qid).Rcpts[0]
	f.advance(before.Due.Sub(f.now()) + time.Second)

	l = f.leaseOf(qid, "base", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "base", Override: one}}); err != nil {
		t.Fatal(err)
	}

	if now := f.job(qid).Rcpts[0]; before.Base == 0 || now.Base != before.Base || now.Failures != before.Failures {
		t.Errorf("backoff %v after %d, was %v after %d", now.Base, now.Failures, before.Base, before.Failures)
	}
}
