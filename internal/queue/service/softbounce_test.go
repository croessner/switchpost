package service

import (
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestSoftBounceOutbound (M3.5 WP-6b, docs/status.md "Outbound soft
// bounce"): a permanent peer refusal is stored as a deferral with the
// peer's reply, the log sees the observed outcome, and the lifetime
// still ends the recipient with that reply and one failure report.
func TestSoftBounceOutbound(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()

	var (
		mu  sync.Mutex
		got []Reported
	)

	f.softBounce = true
	f.onReport = func(r Reported) {
		mu.Lock()
		defer mu.Unlock()

		got = append(got, r)
	}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	qid := f.publishOn("hub", "r@example.test")
	j := job(t, f, qid)

	l, ok := de.reserve()
	if !ok {
		t.Fatal("no lease")
	}

	refusal := queuewire.Result{Recipient: l.Recipients[0].Index, Outcome: queuewire.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}
	if op, code := de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{refusal}}, nil); op != queuewire.OpReported {
		t.Fatalf("report: %s %s", op, code)
	}

	if r := job(t, f, qid).Rcpts[0]; !softDeferred(r) {
		t.Fatalf("after a softened refusal: %+v", r)
	}

	mu.Lock()
	if len(got) != 1 || got[0].Results[0].Outcome != queue.OutcomeFailed || len(got[0].Softened) != 1 || !got[0].Softened[0] {
		t.Fatalf("reported %+v", got)
	}
	mu.Unlock()

	// At the end of the lifetime the same refusal ends the recipient
	// locally: failed, expired, the peer's reply kept, a report owed.
	f.clk.Advance(j.AcceptedAt.Add(policy.MaxAge - time.Minute).Sub(f.clk.Now()))

	l, ok = de.reserve()
	if !ok {
		t.Fatal("no second lease")
	}

	f.clk.Advance(j.AcceptedAt.Add(policy.MaxAge).Sub(f.clk.Now()))

	if op, code := de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{refusal}}, nil); op != queuewire.OpReported {
		t.Fatalf("second report: %s %s", op, code)
	}

	r := job(t, f, qid).Rcpts[0]
	if r.State != queue.StateFailed || r.Reason != queue.ReasonExpired || r.Code != 550 || r.Enhanced != "5.1.1" || !r.ReportPending {
		t.Fatalf("at the end of the lifetime: %+v", r)
	}
}

// softDeferred reports a recipient deferred by soft bounce after one
// attempt, the peer's refusal kept and no report owed.
func softDeferred(r queue.RecipientInfo) bool {
	return r.State == queue.StateDeferred && r.Code == 550 && r.Enhanced == "5.1.1" && r.Reason == "smtp.rcpt" && !r.ReportPending && r.Attempts == 1
}

// TestSoftenResults: only failures change, the worker's slice stays, and
// without soft bounce nothing changes.
func TestSoftenResults(t *testing.T) {
	res := []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250},
		{Recipient: 1, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.7.1", Reason: "smtp.final"},
		{Recipient: 2, Outcome: queue.OutcomeDiscarded},
		{Recipient: 3, Outcome: queue.OutcomeUncertain},
	}

	off := &Service{}
	if out, soft := off.soften(res); soft != nil || &out[0] != &res[0] {
		t.Fatal("changed without soft bounce")
	}

	on := &Service{cfg: Config{SoftBounce: true}}
	out, soft := on.soften(res)

	want := []queue.Outcome{queue.OutcomeDelivered, queue.OutcomeDeferred, queue.OutcomeDiscarded, queue.OutcomeUncertain}
	for i, o := range want {
		if out[i].Outcome != o || soft[i] != (i == 1) {
			t.Errorf("%d: %s %v", i, out[i].Outcome, soft[i])
		}
	}

	if res[1].Outcome != queue.OutcomeFailed || out[1].Code != 550 || out[1].Enhanced != "5.7.1" || out[1].Reason != "smtp.final" {
		t.Fatalf("worker result changed or reply lost: %+v %+v", res[1], out[1])
	}

	if _, soft := on.soften(res[:1]); soft != nil {
		t.Fatal("marked a report without failures")
	}
}
