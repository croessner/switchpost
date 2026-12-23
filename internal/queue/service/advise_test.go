package service

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// fakeAdvice answers from fixed values and records what it was asked.
type fakeAdvice struct {
	mu      sync.Mutex
	class   func(queue.Envelope) string
	profile *queue.RetryProfile
	brake   *queuewire.Brake
	hold    bool

	retries, paces []Failure
	prepared, done []ReportFacts
}

func (a *fakeAdvice) Classify(_ context.Context, env queue.Envelope, _ int64) string {
	if a.class == nil {
		return ""
	}

	return a.class(env)
}

func (a *fakeAdvice) Retry(_ context.Context, f Failure) *queue.RetryProfile {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.retries = append(a.retries, f)

	return a.profile
}

func (a *fakeAdvice) Pace(_ context.Context, f Failure) *queuewire.Brake {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.paces = append(a.paces, f)

	return a.brake
}

func (a *fakeAdvice) DeferReport(_ context.Context, r ReportFacts) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.prepared = append(a.prepared, r)

	return a.hold
}

func (a *fakeAdvice) ReportResult(r ReportFacts) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.done = append(a.done, r)
}

func (a *fakeAdvice) Has(stage string) bool {
	return stage == "queue.pace" && a.brake != nil || stage == "queue.retry" && a.profile != nil
}

func adviseFixture(t *testing.T, a *fakeAdvice, classes map[string]int) *fixture {
	t.Helper()

	f := newFixture(t, Limits{})
	f.stop()
	f.advice, f.classes = a, classes
	f.start()

	return f
}

const adviceBody = "Subject: synthetic\r\n\r\nbody\r\n"

// TestClassLimit (M7.1): a class bounds its own parallel deliveries;
// other work, also of the same age or younger, is still leased.
func TestClassLimit(t *testing.T) {
	f := adviseFixture(t, &fakeAdvice{class: func(e queue.Envelope) string {
		if e.Recipients[0].Effective == "plain@remote.test" {
			return ""
		}

		return "bulk"
	}}, map[string]int{"bulk": 1})

	in, de := f.dial(f.ingestP, queuewire.RoleCleanup), f.dial(f.deliveP, queuewire.RoleDeliver)

	for _, r := range []string{"one@remote.test", "two@remote.test", "plain@remote.test"} {
		in.accept(adviceBody, r)
		f.clk.Advance(time.Second)
	}

	next := func() bool {
		op, _ := de.call(queuewire.OpReserve, nil, nil)

		return op == queuewire.OpLease
	}

	for i, want := range []bool{true, true, false} {
		if ok := next(); ok != want {
			t.Fatalf("reservation %d: %v", i+1, ok)
		}
	}

	as, _ := f.store.Contract().Active(context.Background())
	if len(as) != 2 || as[0].Class == as[1].Class {
		t.Fatalf("leases %+v: one bulk and the plain job expected", as)
	}

	// Without the bound, as after a reload that drops the class, the
	// second bulk job goes too.
	f.svc.Reload(Live{})

	if !next() {
		t.Fatal("a job of a class without a bound was held")
	}
}

// deferAll reports the leased recipients as res says and returns the
// answer.
func deferAll(t *testing.T, de *client, res func(queuewire.LeaseRecipient) queuewire.Result) queuewire.Reported {
	t.Helper()

	var l queuewire.Lease
	if op, code := de.call(queuewire.OpReserve, nil, &l); op != queuewire.OpLease {
		t.Fatalf("reserve: %s %s", op, code)
	}

	rep := queuewire.Report{Token: l.Token}

	for _, r := range l.Recipients {
		x := res(r)
		x.Recipient = r.Index
		rep.Results = append(rep.Results, x)
	}

	var out queuewire.Reported
	if op, code := de.call(queuewire.OpReport, rep, &out); op != queuewire.OpReported {
		t.Fatalf("report: %s %s", op, code)
	}

	return out
}

// TestRetryAndPaceAdvice (M7.1): both rows see one failure per diagnostic
// or domain with this attempt's counts; the profile widens the delay and
// the brake reaches the worker. A final result, a deferral without an
// attempt and a soft bounce ask nothing.
func TestRetryAndPaceAdvice(t *testing.T) {
	a := &fakeAdvice{profile: &queue.RetryProfile{InitialInterval: time.Hour, MaxInterval: 8 * time.Hour}, brake: &queuewire.Brake{Domain: "slow.test", Percent: 50, DurationMS: 60000, Rule: "pace", Reason: "busy"}}
	f := adviseFixture(t, a, nil)
	in, de := f.dial(f.ingestP, queuewire.RoleCleanup), f.dial(f.deliveP, queuewire.RoleDeliver)

	_, qid := in.accept(adviceBody, "a@slow.test", "b@slow.test", "c@slow.test", "d@slow.test")

	out := deferAll(t, de, func(r queuewire.LeaseRecipient) queuewire.Result {
		switch r.Index {
		case 2:
			return queuewire.Result{Outcome: queuewire.OutcomeDelivered, Code: 250}
		case 3:
			return queuewire.Result{Outcome: queuewire.OutcomeDeferred, Reason: queue.ReasonLuaDeferred}
		default:
			return queuewire.Result{Outcome: queuewire.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "smtp.rcpt"}
		}
	})

	if len(out.Brakes) != 1 || out.Brakes[0] != *a.brake {
		t.Fatalf("brakes %+v", out.Brakes)
	}

	if len(a.retries) != 1 || len(a.paces) != 1 {
		t.Fatalf("%d retry and %d pace calls, want one each", len(a.retries), len(a.paces))
	}

	if r := a.retries[0]; r.Attempts != 1 || r.Consecutive != 1 || r.Domain != "slow.test" || r.Remaining <= 0 || r.Result.Code != 451 {
		t.Fatalf("retry facts %+v", r)
	}

	if a.paces[0].Recent != 1 {
		t.Fatalf("recent failures %d", a.paces[0].Recent)
	}

	j, _, _ := f.store.Contract().Job(context.Background(), queue.QueueID(qid))
	if w, n := j.Rcpts[0].Due.Sub(f.clk.Now()), j.Rcpts[3].Due.Sub(f.clk.Now()); w != time.Hour || n >= time.Hour {
		t.Fatalf("advised delay %v, without an attempt %v", w, n)
	}
}

// TestAdviceCounts: failures at a domain add up within the window, and a
// soft bounce asks for no profile.
func TestAdviceCounts(t *testing.T) {
	a := &fakeAdvice{brake: &queuewire.Brake{Domain: "slow.test", Percent: 50, DurationMS: 60000, Rule: "pace", Reason: "busy"}}
	f := adviseFixture(t, a, nil)
	in, de := f.dial(f.ingestP, queuewire.RoleCleanup), f.dial(f.deliveP, queuewire.RoleDeliver)

	for range 2 {
		in.accept(adviceBody, "e@slow.test")
		deferAll(t, de, func(queuewire.LeaseRecipient) queuewire.Result {
			return queuewire.Result{Outcome: queuewire.OutcomeDeferred, Code: 421, Reason: "smtp.greeting"}
		})
	}

	if n := a.paces[len(a.paces)-1].Recent; n != 2 {
		t.Fatalf("recent failures %d, want 2", n)
	}

	soft := *f.svc.live()
	soft.SoftBounce = true
	f.svc.Reload(soft)
	in.accept(adviceBody, "g@slow.test")

	before := len(a.retries)

	deferAll(t, de, func(queuewire.LeaseRecipient) queuewire.Result {
		return queuewire.Result{Outcome: queuewire.OutcomeFailed, Code: 550, Reason: "smtp.rcpt"}
	})

	if len(a.retries) != before {
		t.Fatal("a soft bounce asked for a retry profile")
	}
}

// TestRecentFailures: the window slides and the table stays bounded.
func TestRecentFailures(t *testing.T) {
	r, d := recentFailures{}, destination{"r", "d"}

	for i := range maxRecent + 5 {
		if n := r.add(d, start.Add(time.Duration(i)*time.Millisecond)); n != int64(min(i+1, maxRecent)) {
			t.Fatalf("failure %d counts %d", i, n)
		}
	}

	if n := r.add(d, start.Add(recentWindow+time.Hour)); n != 1 {
		t.Fatalf("%d failures after the window", n)
	}
}

// TestReportAdvice (M7.1): dsn.prepare may hold a report but never longer
// than maxReportAdvice; the report's own outcome reaches dsn.result.
func TestReportAdvice(t *testing.T) {
	f, rl := reportFixture(t, nil)
	a := &fakeAdvice{hold: true}

	f.stop()
	f.advice = a
	f.start()

	_, qid := f.dial(f.ingestP, queuewire.RoleCleanup).accept(adviceBody, "b@remote.test")
	failAll(t, f, qid)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	held := time.Duration(0)

	for held < maxReportAdvice {
		f.svc.reportRound(context.Background(), rp)

		if len(rl.reports()) != 0 {
			t.Fatalf("report published after %v although held", held)
		}

		f.clk.Advance(reportBackoffMax)
		held += reportBackoffMax
	}

	if e := rl.errors(); len(e) == 0 || slices.ContainsFunc(e, func(r string) bool { return r != reasonAdvised }) {
		t.Fatalf("reasons %v", e)
	}

	want := ReportFacts{Kind: "final", Original: queue.QueueID(qid), Return: "headers", Bytes: int64(len(adviceBody)), Results: []ReportResult{{Class: "failed", Final: true, Code: 550, Enhanced: "5.1.1"}}}

	a.mu.Lock()
	first := a.prepared[0]
	a.mu.Unlock()

	if !reflect.DeepEqual(first, want) {
		t.Fatalf("facts %+v, want %+v", first, want)
	}

	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatal("the held report was suppressed")
	}

	deferAll(t, f.dial(f.deliveP, queuewire.RoleDeliver), func(queuewire.LeaseRecipient) queuewire.Result {
		return queuewire.Result{Outcome: queuewire.OutcomeRelayed, Code: 250}
	})

	if len(a.done) != 1 || a.done[0].Kind != "final" || a.done[0].Original != queue.QueueID(qid) || !a.done[0].Results[0].Final {
		t.Fatalf("report outcomes %+v", a.done)
	}
}
