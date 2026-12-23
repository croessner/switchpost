package storetest

import (
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

const submissionRetain = queue.SubmissionClaim

func submissionEnvelope(id, binding string, first time.Time) queue.Envelope {
	env := envelope(2, "a")
	env.Submission = &queue.Submission{ID: id, Binding: binding, FirstDispatch: first, Retain: submissionRetain}

	for i := range env.Recipients {
		env.Recipients[i].Via = []queue.Via{{Origin: i, Address: env.Recipients[i].Original}, {Origin: queue.NoOrigin, Address: "x@example.test", Hidden: true}}
	}

	return env
}

func (f *fixture) submission(id string, after int64) queue.SubmissionRecord {
	f.t.Helper()

	r, err := f.s.Submission(f.ctx, id, after, 100)
	if err != nil {
		f.t.Fatalf("submission %s: %v", id, err)
	}

	return r
}

func (f *fixture) outcomes(l queue.Lease, results ...queue.Result) {
	f.t.Helper()

	if err := f.s.Report(f.ctx, queue.Token(l.Token), results); err != nil {
		f.t.Fatal(err)
	}
}

// again repeats a submission that has a record.
func (f *fixture) again(env queue.Envelope, first queue.QueueID, when string) {
	f.t.Helper()

	acc, qid, err := f.tryPublish(env, append([]byte("Received: again\r\n"), body...))
	if !errors.Is(err, queue.ErrReplayed) || qid != first {
		f.t.Fatalf("%s: %q %v, want %q replayed", when, qid, err, first)
	}

	if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		f.t.Fatalf("%s: abort: %v", when, err)
	}
}

// testSubmission (M17.1): a repeated native submission names its first job,
// other data under its ID is refused, and each recipient's latest outcome is
// kept under a growing number, across a restart.
func testSubmission(f *fixture) {
	t := f.t

	if _, err := f.s.Submission(f.ctx, "s1", 0, 1); !errors.Is(err, queue.ErrNoSubmission) {
		t.Fatalf("before: %v", err)
	}

	env := submissionEnvelope("s1", "b1", Start)

	_, first, err := f.tryPublish(env, body)
	if err != nil {
		t.Fatal(err)
	}

	f.again(env, first, "at once")
	f.refusedCopy(submissionEnvelope("s1", "b2", Start), queue.ErrSubmissionConflict)

	r := f.submission("s1", 0)
	if r.QID != string(first) || r.Binding != "b1" || len(r.Statuses) != 0 || !r.Ended.IsZero() || !reflect.DeepEqual(r.Origins, [][]int{{0}, {1}}) {
		t.Fatalf("record %+v", r)
	}

	f.submissionStatuses("s1")
	f.again(env, first, "after the delivery")
}

// submissionStatuses delivers a submission's two recipients in two rounds.
func (f *fixture) submissionStatuses(id string) {
	t := f.t

	_, l := f.lease()
	f.outcomes(l, queue.Result{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}, queue.Result{Recipient: 1, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1"})

	one := f.submission(id, 0).Statuses
	if len(one) != 2 || one[0].Seq >= one[1].Seq || !hasStatus(one[0], 0, queue.StateDelivered, "2.0.0", f.now()) || !hasStatus(one[1], 1, queue.StateDeferred, "4.7.1", f.now()) {
		t.Fatalf("statuses %+v", one)
	}

	f.reopen()
	f.advance(2 * time.Hour)
	_, l = f.lease()
	f.outcomes(l, queue.Result{Recipient: 1, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1"})

	// The later outcome replaces the recipient's former one.
	two := f.submission(id, one[1].Seq).Statuses
	if len(two) != 1 || !hasStatus(two[0], 1, queue.StateFailed, "5.1.1", f.now()) || two[0].Seq <= one[1].Seq {
		t.Fatalf("later statuses %+v", two)
	}

	if all := f.submission(id, 0).Statuses; len(all) != 2 || all[0] != one[0] || all[1] != two[0] {
		t.Fatalf("all statuses %+v", all)
	}

	if p, err := f.s.Submission(f.ctx, id, 0, 1); err != nil || len(p.Statuses) != 1 || p.Statuses[0] != one[0] {
		t.Fatalf("page %+v %v", p, err)
	}
}

func hasStatus(s queue.SubmissionStatus, rcpt int, st queue.State, enhanced string, at time.Time) bool {
	return s.Recipient == rcpt && s.State == st && s.Enhanced == enhanced && s.Code != 0 && s.At.Equal(at)
}

// testSubmissionWindow: a record stays for its time after the end of the job,
// however long that ran, and whatever has none is stale after the claim time.
func testSubmissionWindow(f *fixture) {
	t := f.t
	env := submissionEnvelope("w", "b", Start)

	_, first, err := f.tryPublish(env, body)
	if err != nil {
		t.Fatal(err)
	}

	f.refusedCopy(submissionEnvelope("old", "b", Start.Add(-queue.SubmissionClaim-time.Second)), queue.ErrSubmissionStale)

	// The job is still open after the claim time: it answers all the same.
	f.advance(queue.SubmissionClaim + time.Hour)
	f.sweepAll()
	f.again(env, first, "while the job is open")

	f.expireAll()

	if err := f.s.DropReports(f.ctx, queue.ReportOf{QueueID: first, Recipients: []int{0, 1}}); err != nil {
		t.Fatal(err)
	}

	f.reclaimAll()
	f.advance(2 * time.Hour)
	f.sweepAll()

	if _, ok, err := f.s.Job(f.ctx, first); err != nil || ok {
		t.Fatalf("the job is still there: %v %v", ok, err)
	}

	r := f.submission("w", 0)
	if r.Ended.IsZero() || len(r.Statuses) != 2 || r.Statuses[1].State != queue.StateFailed {
		t.Fatalf("record after the job %+v", r)
	}

	f.reopen()
	f.advance(submissionRetain - time.Second)
	f.again(env, first, "just before the record ends")
	f.advance(2 * time.Second)

	if _, err := f.s.Submission(f.ctx, "w", 0, 1); !errors.Is(err, queue.ErrNoSubmission) {
		t.Fatalf("after the record ended: %v", err)
	}

	f.sweepAll()
	f.reopen()
	f.refusedCopy(env, queue.ErrSubmissionStale)
}

// testSubmissionRace: of concurrent publications of one submission exactly one
// releases a job.
func testSubmissionRace(f *fixture) {
	t := f.t

	const n = 8

	env := submissionEnvelope("race", "b", Start)
	accs := make([]queue.AcceptanceID, n)

	for i := range accs {
		accs[i], _ = f.prepare()
		f.write(accs[i], body)
	}

	var (
		wg   sync.WaitGroup
		qids = make([]queue.QueueID, n)
		errs = make([]error, n)
	)

	for i := range accs {
		wg.Go(func() { qids[i], errs[i] = f.s.Publish(f.ctx, accs[i], env, int64(len(body)), sum(body), policy) })
	}

	wg.Wait()

	released := 0

	for i := range accs {
		if errs[i] == nil {
			released++
		} else if !errors.Is(errs[i], queue.ErrReplayed) {
			t.Errorf("publication %d: %v", i, errs[i])
		}

		if qids[i] != qids[0] || qids[i] == "" {
			t.Errorf("publication %d names %q, the first %q", i, qids[i], qids[0])
		}
	}

	if released != 1 {
		t.Fatalf("%d released", released)
	}
}

// testSubmissionAhead: a producer whose clock is ahead claims for longer, and the
// record stays as long: at no time is the job neither known nor stale.
func testSubmissionAhead(f *fixture) {
	t := f.t
	first := Start.Add(5 * time.Hour)
	env := submissionEnvelope("ahead", "b", first)

	_, qid, err := f.tryPublish(env, body)
	if err != nil {
		t.Fatal(err)
	}

	_, l := f.lease()
	f.outcomes(l, queue.Result{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250}, queue.Result{Recipient: 1, Outcome: queue.OutcomeDelivered, Code: 250})
	f.reclaimAll()
	f.advance(3 * time.Hour)
	f.sweepAll()

	if _, ok, err := f.s.Job(f.ctx, qid); err != nil || ok {
		t.Fatalf("the job is still there: %v %v", ok, err)
	}

	f.advance(first.Add(queue.SubmissionClaim).Sub(f.now()) - time.Second)
	f.sweepAll()
	f.again(env, qid, "at the end of the claim")
	f.advance(first.Add(submissionRetain + 5*time.Hour).Sub(f.now()))
	f.refusedCopy(env, queue.ErrSubmissionStale)
}
