package storetest

import (
	"github.com/croessner/switchpost/internal/queue"
)

// testExpandedReport (M3.5 WP-3c): a split origin asking for SUCCESS
// owes one expanded report from publication, carried by its first
// target; it survives results and a reopen, keeps the content after the
// last result, and its publication discharges it once.
func testExpandedReport(f *fixture) {
	t := f.t
	env := envelope(4, "a")
	env.From = "sender@example.org"
	team := queue.Via{Origin: 0, Address: "team@example.test", ORCPT: "rfc822;team@example.test", Notify: "SUCCESS,FAILURE", Rule: "alias"}
	quiet := queue.Via{Origin: 1, Address: "quiet@example.test", Notify: "FAILURE", Rule: "alias"}
	env.Recipients[0].Via = []queue.Via{team}
	env.Recipients[1].Via = []queue.Via{team, quiet}
	env.Recipients[2].Via = []queue.Via{quiet}
	env.Recipients[3].Via = []queue.Via{{Origin: 2, Address: env.Recipients[3].Original, Notify: "SUCCESS"}}

	_, qid := f.publish(env, body)

	bounce := env // a null reverse-path owes none
	bounce.From = ""
	_, nul := f.publish(bounce, body)

	checkExpand(f, qid, []bool{true, false, false, false})
	checkExpand(f, nul, []bool{false, false, false, false})

	for i := range 4 {
		f.report(f.leaseOf(qid, "a", i), i, queue.OutcomeDelivered)
	}

	f.reopen()
	checkExpand(f, qid, []bool{true, false, false, false})

	if got, err := f.s.PendingReports(f.ctx, "", 10); err != nil || len(got) != 1 || got[0] != qid {
		t.Fatalf("pending reports: %v %v", got, err)
	}

	report := func(e bool, rcpts ...int) queue.Envelope {
		r := envelope(1, "a")
		r.From = ""
		r.Report = &queue.ReportOf{QueueID: qid, Recipients: rcpts, Expanded: e}

		return r
	}

	acc, _ := f.prepare()
	f.write(acc, body)

	_, err := f.s.Publish(f.ctx, acc, report(true, 0, 1), int64(len(body)), sum(body), policy)
	is(t, "expanded report for a recipient without one", err, queue.ErrConflict)

	// The direct SUCCESS recipient's success report goes first.
	if _, err := f.s.Publish(f.ctx, acc, report(false, 3), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("success report: %v", err)
	}

	if j := f.job(qid); j.ContentReleased {
		t.Fatal("content released with an expanded report owed")
	}

	if got, err := f.s.PendingReports(f.ctx, "", 10); err != nil || len(got) != 1 || got[0] != qid {
		t.Fatalf("pending expanded report: %v %v", got, err)
	}

	acc2, _ := f.prepare()
	f.write(acc2, body)

	if _, err := f.s.Publish(f.ctx, acc2, report(true, 0), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("expanded report: %v", err)
	}

	f.reopen()
	checkExpand(f, qid, []bool{false, false, false, false})

	if j := f.job(qid); !j.ContentReleased {
		t.Error("content kept after the last report")
	}

	acc3, _ := f.prepare()
	f.write(acc3, body)

	_, err = f.s.Publish(f.ctx, acc3, report(true, 0), int64(len(body)), sum(body), policy)
	is(t, "a second expanded report", err, queue.ErrConflict)
}

// checkExpand checks each recipient's expanded report obligation.
func checkExpand(f *fixture, qid queue.QueueID, want []bool) {
	f.t.Helper()

	for i, r := range f.job(qid).Rcpts {
		if r.ExpandPending != want[i] {
			f.t.Errorf("recipient %d: expand pending %v", i, r.ExpandPending)
		}
	}
}
