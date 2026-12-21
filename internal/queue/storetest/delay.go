package storetest

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testDelayNotice (M3.5 WP-3b, ARCHITECTURE "Delay notices"): MarkDelayed
// records the obligation once for each open recipient whose paths ask for
// DELAY, only past the interval and only with a reverse-path; it
// survives a reopen and a deferral, a delay notice discharges it, a
// repeat is refused, a final result drops it, and nothing records it
// again.
func testDelayNotice(f *fixture) {
	t := f.t
	notify := []string{"", "DELAY", "FAILURE", "NEVER"}
	env := envelope(len(notify), "a")
	env.From = "sender@example.org"

	for i, n := range notify {
		env.Recipients[i].Via = []queue.Via{{Origin: i, Address: env.Recipients[i].Original, Notify: n}}
	}

	_, qid := f.publish(env, body)

	bounce := envelope(1, "a") // a null reverse-path owes no notice
	bounce.From = ""
	_, nul := f.publish(bounce, body)

	_, held := f.publish(envelope(1, "a"), body) // an operator hold is no delay
	f.hold(held, nil, lockA)

	f.advance(time.Hour)

	if n, err := f.s.MarkDelayed(f.ctx, f.now().Add(-2*time.Hour), f.now(), 100); err != nil || n != 0 {
		t.Fatalf("marked %d before the interval: %v", n, err)
	}

	if n, err := f.s.MarkDelayed(f.ctx, f.now(), f.now(), 100); err != nil || n != 2 {
		t.Fatalf("marked %d: %v", n, err)
	}

	if n, _ := f.s.MarkDelayed(f.ctx, f.now(), f.now(), 100); n != 0 {
		t.Fatalf("marked again: %d", n)
	}

	f.reopen()
	checkDelay(f, qid, []bool{true, true, false, false})

	for what, q := range map[string]queue.QueueID{"a bounce": nul, "a held recipient": held} {
		if r := f.job(q).Rcpts[0]; r.DelayPending || r.DelayDone {
			t.Errorf("%s owes a delay notice", what)
		}
	}

	if got, err := f.s.PendingReports(f.ctx, "", 10); err != nil || len(got) != 1 || got[0] != qid {
		t.Fatalf("pending reports: %v %v", got, err)
	}

	// A deferral keeps the obligation; a final result drops it.
	f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)
	f.report(f.leaseOf(qid, "a", 1), 1, queue.OutcomeDelivered)
	checkDelay(f, qid, []bool{true, false, false, false})

	notice := func(rcpts ...int) queue.Envelope {
		e := envelope(1, "a")
		e.From = ""
		e.Report = &queue.ReportOf{QueueID: qid, Recipients: rcpts, Delayed: true}

		return e
	}

	acc, _ := f.prepare()
	f.write(acc, body)

	_, err := f.s.Publish(f.ctx, acc, notice(0, 1), int64(len(body)), sum(body), policy)
	is(t, "notice for a final recipient", err, queue.ErrConflict)

	if _, err := f.s.Publish(f.ctx, acc, notice(0), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("notice: %v", err)
	}

	f.reopen()
	checkDelay(f, qid, []bool{false, false, false, false})

	acc2, _ := f.prepare()
	f.write(acc2, body)

	_, err = f.s.Publish(f.ctx, acc2, notice(0), int64(len(body)), sum(body), policy)
	is(t, "a second notice", err, queue.ErrConflict)

	if n, _ := f.s.MarkDelayed(f.ctx, f.now(), f.now(), 100); n != 0 {
		t.Fatalf("marked after the notice: %d", n)
	}
}

// checkDelay checks each recipient's delay notice obligation.
func checkDelay(f *fixture, qid queue.QueueID, want []bool) {
	f.t.Helper()

	for i, r := range f.job(qid).Rcpts {
		if r.DelayPending != want[i] || r.DelayDone != (i < 2) {
			f.t.Errorf("recipient %d: delay pending %v done %v", i, r.DelayPending, r.DelayDone)
		}
	}
}

// testDelayReschedule (M3.5 WP-7, MTA Hooks -03 §6.5): a deferral's
// DelayAt (an outbound hook's nextDsnAt) replaces the interval for a
// notice not yet recorded, later or earlier; it survives a reopen, a
// later deferral without one keeps it, and a recorded notice ignores
// it.
func testDelayReschedule(f *fixture) {
	t := f.t
	env := envelope(3, "a")
	env.From = "sender@example.org"
	_, qid := f.publish(env, body)

	defer3 := func(rcpt int, at time.Time) {
		t.Helper()

		res := queue.Result{Recipient: rcpt, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "hook.deferred", DelayAt: at}
		if err := f.s.Report(f.ctx, queue.Token(f.leaseOf(qid, "a", rcpt).Token), []queue.Result{res}); err != nil {
			t.Fatalf("report %d: %v", rcpt, err)
		}

		f.advance(time.Hour) // past the retry
	}

	start := f.now()
	defer3(0, start.Add(5*time.Hour))    // later than the interval
	defer3(1, start.Add(90*time.Minute)) // earlier than the interval
	defer3(2, time.Time{})

	f.reopen()

	if got := f.job(qid).Rcpts[0].DelayAt; !got.Equal(start.Add(5 * time.Hour)) {
		t.Fatalf("delay at %v", got)
	}

	// At start+3h, before the interval: only recipient 1, whose time has
	// come.
	if n, err := f.s.MarkDelayed(f.ctx, start.Add(-time.Hour), f.now(), 100); err != nil || n != 1 {
		t.Fatalf("marked %d before the interval: %v", n, err)
	}

	checkMarked(f, qid, []bool{false, true, false})

	// Past the interval: recipient 2; recipient 0 waits for its time.
	if n, _ := f.s.MarkDelayed(f.ctx, start, f.now(), 100); n != 1 {
		t.Fatalf("marked %d past the interval", n)
	}

	checkMarked(f, qid, []bool{false, true, true})

	// A later deferral without a time keeps recipient 0's; a time for a
	// recorded notice changes nothing.
	defer3(0, time.Time{})

	if got := f.job(qid).Rcpts[0].DelayAt; !got.Equal(start.Add(5 * time.Hour)) {
		t.Errorf("delay at %v after a deferral without a time", got)
	}

	defer3(1, start.Add(10*time.Hour))

	if got := f.job(qid).Rcpts[1].DelayAt; !got.Equal(start.Add(90 * time.Minute)) {
		t.Errorf("recorded notice moved to %v", got)
	}

	if n, _ := f.s.MarkDelayed(f.ctx, start, f.now(), 100); n != 1 {
		t.Fatalf("marked %d at its time", n)
	}

	checkMarked(f, qid, []bool{true, true, true})
}

// checkMarked checks that exactly the wanted recipients have their delay
// notice recorded and owed.
func checkMarked(f *fixture, qid queue.QueueID, want []bool) {
	f.t.Helper()

	for i, r := range f.job(qid).Rcpts {
		if r.DelayPending != want[i] || r.DelayDone != want[i] {
			f.t.Errorf("recipient %d: delay pending %v done %v, want %v", i, r.DelayPending, r.DelayDone, want[i])
		}
	}
}
