package storetest

import (
	"fmt"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testChange (M16.2): an operator makes waiting recipients due, moves them to
// another route or ends them, on condition of the version seen; what is final,
// held or under way keeps to its rules, and all of it survives a restart.
func testChange(f *fixture) {
	t := f.t
	env := envelope(6, "a")
	env.From = "sender@example.org"
	_, qid := f.publish(env, body)

	f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeRelayed)
	f.report(f.leaseOf(qid, "a", 1), 1, queue.OutcomeDeferred)
	f.report(f.leaseOf(qid, "a", 2), 2, queue.OutcomeUncertain)
	f.hold(qid, []int{3}, "operator")

	l := f.leaseOf(qid, "a", 4)

	_, _, err := f.s.ChangeChecked(f.ctx, qid, nil, queue.Change{}, "0000000000000000")
	is(t, "an old version", err, queue.ErrStale)
	_, _, err = f.s.ChangeChecked(f.ctx, qid, []int{9}, queue.Change{}, queue.HoldVersion(f.job(qid).Rcpts))
	is(t, "an unknown recipient", err, queue.ErrInvalid)

	// Due now are the deferred and the uncertain; 5 is due already.
	before := f.job(qid).Rcpts[1]

	if got := f.change(qid, queue.Change{}); got != "[1 2]" {
		t.Errorf("retried %s", got)
	}

	if r := f.job(qid).Rcpts[1]; !r.Due.Equal(f.now().Truncate(time.Microsecond)) || r.Attempts != before.Attempts || r.Failures != before.Failures || r.Base != before.Base || r.Code != before.Code {
		t.Errorf("after the retry %+v, before %+v", r, before)
	}

	// An uncertain one may have arrived already: it is not sent elsewhere.
	if got := f.change(qid, queue.Change{Route: "b"}); got != "[1 5]" {
		t.Errorf("moved %s", got)
	}

	f.reopen()

	j := f.job(qid)
	if j.RouteOf(1) != "b" || j.RouteOf(5) != "b" || j.RouteOf(2) != "a" || !j.Rcpts[1].Selected || j.Rcpts[1].Binding != "" {
		t.Errorf("routes %s %s %s, %+v", j.RouteOf(1), j.RouteOf(5), j.RouteOf(2), j.Rcpts[1])
	}

	checkCancel(f, qid, l)
}

// checkCancel ends what testChange left open.
func checkCancel(f *fixture, qid queue.QueueID, l queue.Lease) {
	t := f.t

	if got := f.change(qid, queue.Change{Cancel: true, Report: true}, 1); got != "[1]" {
		t.Errorf("cancelled %s", got)
	}

	if got := f.change(qid, queue.Change{Cancel: true}); got != "[2 3 5]" {
		t.Errorf("cancelled the rest: %s", got)
	}

	f.reopen()

	j := f.job(qid)
	for i, report := range map[int]bool{1: true, 2: false, 3: false, 5: false} {
		if r := j.Rcpts[i]; r.State != queue.StateFailed || r.Reason != queue.ReasonCancelled || r.ReportPending != report || r.Held() {
			t.Errorf("recipient %d: %+v", i, r)
		}
	}

	if r := j.Rcpts[1]; r.Code != 451 {
		t.Errorf("the last reply went: %+v", r)
	}

	checkLastEnd(f, qid, l)
}

// checkLastEnd: the one under way ends by its own result, and the content with the
// last obligation.
func checkLastEnd(f *fixture, qid queue.QueueID, l queue.Lease) {
	t := f.t

	f.report(l, 4, queue.OutcomeRelayed)

	if err := f.s.DropReports(f.ctx, queue.ReportOf{QueueID: qid, Recipients: []int{1}}); err != nil {
		t.Fatal(err)
	}

	if !f.job(qid).ContentReleased {
		t.Error("the content stays after every end")
	}

	ev, err := f.s.Events(f.ctx, qid, 1, 1)
	if err != nil || len(ev) != 2 || ev[1].Attempt != 0 || ev[1].Reason != queue.ReasonCancelled || ev[1].Route != "b" {
		t.Errorf("history %+v %v", ev, err)
	}
}

// change carries out c on the job as it is now and returns what changed.
func (f *fixture) change(qid queue.QueueID, c queue.Change, rcpts ...int) string {
	f.t.Helper()

	v := queue.HoldVersion(f.job(qid).Rcpts)

	got, after, err := f.s.ChangeChecked(f.ctx, qid, rcpts, c, v)
	if err != nil {
		return err.Error()
	}

	if now := queue.HoldVersion(f.job(qid).Rcpts); after != now {
		f.t.Errorf("%+v: version %s, the job has %s", c, after, now)
	}

	return fmt.Sprint(got)
}
