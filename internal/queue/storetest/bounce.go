package storetest

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testDoubleBounce (M3.5 WP-4): a generated report that fails owes the
// double-bounce alert, on a refusal and at the attempt cap alike, while
// another null reverse-path message owes nothing; DropReports ends an
// obligation without a publication, checks it like one and releases the
// content no obligation keeps.
func testDoubleBounce(f *fixture) {
	t := f.t
	orig := envelope(2, "a")
	orig.From = "sender@example.org"
	_, oq := f.publish(orig, body)
	l := f.leaseOf(oq, "a", 0, 1)
	f.report(l, 0, queue.OutcomeFailed)
	f.report(l, 1, queue.OutcomeFailed)

	bounce := envelope(1, "a")
	bounce.From = ""
	bounce.Report = &queue.ReportOf{QueueID: oq, Recipients: []int{0}}
	_, bq := f.publish(bounce, body)

	plain := envelope(1, "a")
	plain.From = ""
	_, pq := f.publish(plain, body)

	// A second report expires by age and owes the alert as well.
	aged := envelope(1, "a")
	aged.From = ""
	aged.Report = &queue.ReportOf{QueueID: oq, Recipients: []int{1}}
	_, gq := f.publish(aged, body)

	f.report(f.leaseOf(bq, "a", 0), 0, queue.OutcomeFailed)
	f.report(f.leaseOf(pq, "a", 0), 0, queue.OutcomeFailed)

	if !f.job(bq).Rcpts[0].ReportPending || f.job(pq).Rcpts[0].ReportPending {
		t.Fatalf("obligations: report %v, plain %v", f.job(bq).Rcpts[0].ReportPending, f.job(pq).Rcpts[0].ReportPending)
	}

	f.advance(policy.MaxAge + time.Minute)
	f.expireAll()

	if r := f.job(gq).Rcpts[0]; r.State != queue.StateFailed || !r.ReportPending {
		t.Fatalf("expired report: %s pending %v", r.State, r.ReportPending)
	}

	alert := envelope(1, "a")
	alert.From = ""
	alert.Report = &queue.ReportOf{QueueID: bq, Recipients: []int{0}, Alert: true}
	_, aq := f.publish(alert, body)

	if f.job(bq).Rcpts[0].ReportPending {
		t.Error("the alert did not discharge the report's obligation")
	}

	// A failed alert owes its discard at the attempt cap too.
	for range policy.MaxAttempts {
		f.report(f.leaseOf(aq, "a", 0), 0, queue.OutcomeDeferred)
		f.advance(policy.MaxInterval)
	}

	f.reopen()

	if r := f.job(aq).Rcpts[0]; r.State != queue.StateFailed || !r.ReportPending {
		t.Fatalf("failed alert: %s pending %v", r.State, r.ReportPending)
	}

	if j := f.job(aq); j.ContentReleased {
		t.Fatal("content released with an obligation")
	}

	err := f.s.DropReports(f.ctx, queue.ReportOf{QueueID: aq, Recipients: []int{0}, Delayed: true})
	is(t, "dropping an obligation of another kind", err, queue.ErrConflict)

	if err := f.s.DropReports(f.ctx, queue.ReportOf{QueueID: aq, Recipients: []int{0}}); err != nil {
		t.Fatalf("drop: %v", err)
	}

	f.reopen()

	if j := f.job(aq); j.Rcpts[0].ReportPending || !j.ContentReleased {
		t.Errorf("after the drop: pending %v released %v", j.Rcpts[0].ReportPending, j.ContentReleased)
	}

	err = f.s.DropReports(f.ctx, queue.ReportOf{QueueID: aq, Recipients: []int{0}})
	is(t, "a second drop", err, queue.ErrConflict)
}
