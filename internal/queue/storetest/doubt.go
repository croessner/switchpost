package storetest

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testDoubt: a recipient leased again after a possible handoff keeps the
// doubt through a deferral and a restart; a permanent refusal keeps its
// reason and reply, and a local end is handoff.uncertain (WP-7c5a
// finding F1).
func testDoubt(f *fixture) {
	t := f.t
	_, refused := f.publish(envelope(1, "a"), body)
	_, expired := f.publish(envelope(1, "a"), body)
	_, ended := f.publish(envelope(1, "a"), body)
	all := []queue.QueueID{refused, expired, ended}

	for _, qid := range all {
		f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeUncertain)
	}

	f.advance(24 * time.Hour)

	for _, qid := range all {
		if r := f.job(qid).Rcpts[0]; r.Doubt || r.State != queue.StateUncertain {
			t.Fatalf("uncertain before the next lease: %+v", r)
		}

		f.report(f.leaseOf(qid, "a", 0), 0, queue.OutcomeDeferred)
	}

	checkDoubtEnds(f, refused, expired, ended)
}

// checkDoubtEnds ends the doubted recipients of testDoubt: refused,
// capped and expired.
func checkDoubtEnds(f *fixture, refused, expired, ended queue.QueueID) {
	t := f.t

	f.reopen()

	if r := f.job(refused).Rcpts[0]; !r.Doubt || r.State != queue.StateDeferred {
		t.Fatalf("deferred after a possible handoff: %+v", r)
	}

	f.advance(24 * time.Hour)

	l := f.leaseOf(refused, "a", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.7.1", Reason: "smtp.data"}}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if r := f.job(refused).Rcpts[0]; !r.Doubt || r.State != queue.StateFailed || r.Reason != "smtp.data" || r.Code != 550 || !r.ReportPending {
		t.Fatalf("refused after a possible handoff: %+v", r)
	}

	// The attempt cap ends the recipient as a possible handoff, not as
	// exhausted.
	f.report(f.leaseOf(ended, "a", 0), 0, queue.OutcomeDeferred)

	if r := f.job(ended).Rcpts[0]; r.State != queue.StateFailed || r.Reason != queue.ReasonUncertain || r.Code != 451 {
		t.Fatalf("ended after a possible handoff: %+v", r)
	}

	// The lifetime ends while deferred: the end is the possible handoff.
	f.advance(30 * 24 * time.Hour)
	f.expireAll()

	if r := f.job(expired).Rcpts[0]; r.State != queue.StateFailed || r.Reason != queue.ReasonUncertain {
		t.Fatalf("expired after a possible handoff: %+v", r)
	}
}
