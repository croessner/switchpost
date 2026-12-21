package storetest

import (
	"io"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testReportDischarge (M3.5 WP-2): a generated report's publication
// clears the obligations it covers in the same durable step and lets the
// original's content go; a report for a recipient without an obligation,
// a repeat for one already covered or an unknown job publishes nothing.
func testReportDischarge(f *fixture) {
	t := f.t
	orig := failedForReport(f)
	report := func(rcpts ...int) queue.Envelope {
		e := envelope(1, "a")
		e.From = ""
		e.Report = &queue.ReportOf{QueueID: orig, Recipients: rcpts}

		return e
	}

	acc := refusedReports(f, orig, report)

	qid, err := f.s.Publish(f.ctx, acc, report(0), int64(len(body)), sum(body), policy)
	if err != nil {
		t.Fatalf("report: %v", err)
	}

	f.reopen()
	checkDischarged(f, orig, qid, acc, report)
}

// failedForReport publishes a two-recipient job, fails recipient 0 and
// delivers recipient 1, and checks the pending report and its content.
func failedForReport(f *fixture) queue.QueueID {
	t := f.t

	env := envelope(2, "a")
	env.From = "sender@example.org"
	_, orig := f.publish(env, body)
	_, l := f.lease()

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
		{Recipient: 1, Outcome: queue.OutcomeDelivered, Code: 250},
	}); err != nil {
		t.Fatal(err)
	}

	if got, err := f.s.PendingReports(f.ctx, "", 10); err != nil || len(got) != 1 || got[0] != orig {
		t.Fatalf("pending reports: %v %v", got, err)
	}

	rc, n, s, err := f.s.ReportContent(f.ctx, orig)
	if err != nil {
		t.Fatalf("report content: %v", err)
	}

	got, _ := io.ReadAll(rc)
	_ = rc.Close()

	if string(got) != string(body) || n != int64(len(body)) || s != sum(body) {
		t.Fatalf("report content %q %d %s", got, n, s)
	}

	return orig
}

// refusedReports publishes nothing for wrong links and returns the
// still prepared acceptance.
func refusedReports(f *fixture, orig queue.QueueID, report func(...int) queue.Envelope) queue.AcceptanceID {
	t := f.t

	// Recipient 1 was delivered: no obligation, nothing published.
	acc, _ := f.prepare()
	f.write(acc, body)
	_, err := f.s.Publish(f.ctx, acc, report(0, 1), int64(len(body)), sum(body), policy)
	is(t, "report without an obligation", err, queue.ErrConflict)

	if !f.job(orig).Rcpts[0].ReportPending {
		t.Fatal("refused report cleared the obligation")
	}

	_, err = f.s.Publish(f.ctx, acc, report(5), int64(len(body)), sum(body), policy)
	is(t, "report beyond the recipients", err, queue.ErrConflict)

	unknown := report(0)
	unknown.Report.QueueID = "nosuchjob"
	_, err = f.s.Publish(f.ctx, acc, unknown, int64(len(body)), sum(body), policy)
	is(t, "report for an unknown job", err, queue.ErrConflict)

	return acc
}

// checkDischarged checks the state after the report: no obligation, the
// content released, the link stored, repeats idempotent or refused.
func checkDischarged(f *fixture, orig, qid queue.QueueID, acc queue.AcceptanceID, report func(...int) queue.Envelope) {
	t := f.t

	j := f.job(orig)
	if j.Rcpts[0].ReportPending || !j.ContentReleased {
		t.Fatalf("after the report: pending %v released %v", j.Rcpts[0].ReportPending, j.ContentReleased)
	}

	if r := f.job(qid).Env.Report; r == nil || r.QueueID != orig || len(r.Recipients) != 1 || r.Recipients[0] != 0 {
		t.Fatalf("stored link %+v", r)
	}

	// The identical repeat of the same acceptance is the same job.
	if again, err := f.s.Publish(f.ctx, acc, report(0), int64(len(body)), sum(body), policy); err != nil || again != qid {
		t.Fatalf("identical repeat: %q %v", again, err)
	}

	// A second report for the same recipient publishes nothing.
	acc2, _ := f.prepare()
	f.write(acc2, body)
	_, err := f.s.Publish(f.ctx, acc2, report(0), int64(len(body)), sum(body), policy)
	is(t, "second report", err, queue.ErrConflict)

	if got, err := f.s.PendingReports(f.ctx, "", 10); err != nil || len(got) != 0 {
		t.Fatalf("pending after the report: %v %v", got, err)
	}

	_, _, _, err = f.s.ReportContent(f.ctx, orig)
	is(t, "content after the report", err, queue.ErrNoReport)
}

// testReportNotify (M3.5 WP-2): a final failure owes a report only when
// a visible path asks for it: no NOTIFY or one with FAILURE; NEVER and
// SUCCESS or DELAY alone owe none, on failure and on expiry alike
// (RFC 3461 §4.1).
func testReportNotify(f *fixture) {
	t := f.t
	notify := []string{"NEVER", "SUCCESS", "DELAY,FAILURE", "", "DELAY"}
	env := envelope(len(notify), "a")
	env.From = "sender@example.org"

	for i, n := range notify {
		env.Recipients[i].Via = []queue.Via{{Origin: i, Address: env.Recipients[i].Original, Notify: n}}
	}

	_, qid := f.publish(env, body)

	for _, c := range f.selectAll() {
		l, err := f.s.Lease(f.ctx, c)
		if err != nil {
			t.Fatalf("lease: %v", err)
		}

		var res []queue.Result

		for _, r := range l.Rcpts {
			if r < 3 {
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"})
			}
		}

		if err := f.s.Report(f.ctx, queue.Token(l.Token), res); err != nil {
			t.Fatalf("report: %v", err)
		}
	}

	// A refusal decides before any recovery repairs (M3.5 WP-3).
	for i, r := range f.job(qid).Rcpts[:3] {
		if r.ReportPending != (i == 2) {
			t.Errorf("recipient %d (NOTIFY %q) after the refusal: pending %v", i, notify[i], r.ReportPending)
		}
	}

	f.advance(f.job(qid).Rcpts[4].Expires.Sub(f.now()) + time.Second)
	f.expireAll()
	f.reopen()

	want := []bool{false, false, true, true, false}

	for i, r := range f.job(qid).Rcpts {
		if r.State != queue.StateFailed || r.ReportPending != want[i] {
			t.Errorf("recipient %d (NOTIFY %q): %s pending %v", i, notify[i], r.State, r.ReportPending)
		}
	}
}

// testReportSuccess (M3.5 WP-3, RFC 3461 §6.2): a delivery or a relay to
// a hop without DSN owes a success report where the path asked for
// SUCCESS; a relay to a hop that took the DSN parameters, a path without
// SUCCESS, a split alias's targets and a hidden copy owe none. The
// obligation survives a reopen.
func testReportSuccess(f *fixture) {
	t := f.t
	env := envelope(7, "a")
	env.From = "sender@example.org"

	for i := range 7 {
		env.Recipients[i].Via = []queue.Via{{Origin: i, Address: env.Recipients[i].Original, Notify: "SUCCESS,FAILURE"}}
	}

	env.Recipients[3].Via[0].Notify = "FAILURE"
	env.Recipients[0].Via[0].Notify = "SUCCESS" // no failure report: a reopen keeps it
	env.Recipients[5].Via[0].Origin = 4         // with 4, one alias split in two
	env.Recipients[4].Via = append(env.Recipients[4].Via, queue.Via{Origin: 9, Hidden: true, Notify: "NEVER"})

	_, qid := f.publish(env, body)

	for _, c := range f.selectAll() {
		l, err := f.s.Lease(f.ctx, c)
		if err != nil {
			t.Fatalf("lease: %v", err)
		}

		var res []queue.Result

		for _, r := range l.Rcpts {
			switch r {
			case 0, 3:
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeDelivered, Code: 250})
			case 1:
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeRelayed, Code: 250, DSN: true})
			case 6: // a final hop that took the DSN parameters reports itself
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeDelivered, Code: 250, DSN: true})
			default:
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeRelayed, Code: 250})
			}
		}

		if err := f.s.Report(f.ctx, queue.Token(l.Token), res); err != nil {
			t.Fatalf("report: %v", err)
		}
	}

	f.reopen()

	want := []bool{true, false, true, false, false, false, false}

	for i, r := range f.job(qid).Rcpts {
		if r.ReportPending != want[i] {
			t.Errorf("recipient %d: %s pending %v", i, r.State, r.ReportPending)
		}
	}

	if f.job(qid).ContentReleased {
		t.Error("content released before the success report")
	}
}

// testReportNotifyExpiry (M3.5 WP-2): a deferral that
// reaches the attempt cap fails the recipient in the same result, and
// NOTIFY still decides the report before any recovery repairs it.
func testReportNotifyExpiry(f *fixture) {
	t := f.t
	notify := []string{"NEVER", "", "SUCCESS"}
	env := envelope(len(notify), "a")
	env.From = "sender@example.org"

	for i, n := range notify {
		env.Recipients[i].Via = []queue.Via{{Origin: i, Address: env.Recipients[i].Original, Notify: n}}
	}

	_, qid := f.publish(env, body)

	for range policy.MaxAttempts {
		for i := range notify {
			f.report(f.leaseOf(qid, "a", i), i, queue.OutcomeDeferred)
		}

		f.advance(policy.MaxInterval)
	}

	for i, r := range f.job(qid).Rcpts {
		if r.State != queue.StateFailed || r.ReportPending != (i == 1) {
			t.Errorf("recipient %d (NOTIFY %q): %s pending %v", i, notify[i], r.State, r.ReportPending)
		}
	}
}

// testTermination (M3.5 WP-6a, docs/status.md): a recipient ended by its
// attempt cap or lifetime after temporary failures records the local
// reason and keeps the last reply; a possible handoff ends as such,
// end, in the retry path and in the sweep.
func testTermination(f *fixture) {
	t := f.t
	env := envelope(5, "a")
	env.From = "sender@example.org"
	_, qid := f.publish(env, body)

	uncertain := func(i int) {
		res := queue.Result{Recipient: i, Outcome: queue.OutcomeUncertain, Code: 451, Enhanced: "4.4.2", Reason: "handoff_unconfirmed"}
		if err := f.s.Report(f.ctx, queue.Token(f.leaseOf(qid, "a", i).Token), []queue.Result{res}); err != nil {
			t.Fatal(err)
		}
	}

	for n := range policy.MaxAttempts {
		f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)

		if n < policy.MaxAttempts-1 {
			f.report(f.leaseOf(qid, "a", 2), 2, queue.OutcomeDeferred)
		} else {
			uncertain(2)
		}

		f.advance(policy.MaxInterval)
	}

	f.report(f.leaseOf(qid, "a", 3), 3, queue.OutcomeDeferred)
	uncertain(4)

	f.ended(qid, 0, queue.ReasonAttempts, "4.7.1")
	f.ended(qid, 2, queue.ReasonUncertain, "4.4.2")

	// The second recipient's lifetime ends as its last attempt reports;
	// a lease never outlives the lifetime.
	f.advance(policy.MaxAge - time.Duration(policy.MaxAttempts)*policy.MaxInterval - 10*time.Second)
	l := f.leaseOf(qid, "a", 1)
	f.advance(10 * time.Second) // the lease ends exactly at the expiry
	f.report(l, 1, queue.OutcomeDeferred)

	f.ended(qid, 1, queue.ReasonExpired, "4.7.1")

	// The sweep ends the waiting ones.
	f.advance(time.Second)
	f.expireAll()

	f.ended(qid, 3, queue.ReasonExpired, "4.7.1")
	f.ended(qid, 4, queue.ReasonUncertain, "4.4.2")
}

// ended checks a recipient failed with reason, its last 451 reply and
// a report obligation.
func (f *fixture) ended(qid queue.QueueID, i int, reason, enhanced string) {
	f.t.Helper()

	if r := f.job(qid).Rcpts[i]; r.State != queue.StateFailed || r.Reason != reason || r.Code != 451 || r.Enhanced != enhanced || !r.ReportPending {
		f.t.Fatalf("recipient %d: %s reason %q reply %d %s pending %v", i, r.State, r.Reason, r.Code, r.Enhanced, r.ReportPending)
	}
}
