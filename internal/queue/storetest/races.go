package storetest

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// racers is the number of concurrent callers in the race cases.
const racers = 16

// Concurrent workers lease the same recipient: exactly one lease, the
// recipient's attempt counted once (M2.2).
func testLeaseRace(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)
	c := f.selectAll()[0]

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		tokens []string
		other  []error
	)

	for range racers {
		wg.Go(func() {
			l, err := f.s.Lease(f.ctx, c)

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				tokens = append(tokens, l.Token)
			case !errors.Is(err, queue.ErrNotDue):
				other = append(other, err)
			}
		})
	}

	wg.Wait()

	if len(tokens) != 1 || len(other) != 0 {
		t.Fatalf("concurrent leases: %d granted, unexpected errors %v", len(tokens), other)
	}

	if r := f.job(qid).Rcpts[0]; r.Token != tokens[0] || r.Attempts != 1 {
		t.Fatalf("raced recipient: %+v", r)
	}
}

// A report, a renewal and an expiry race while the clock crosses the
// lease deadline, and a second report with the same token runs alongside:
// the recipient ends either reported once or expired, the attempt counted
// once (M2.2).
func testReportExpireRace(f *fixture) {
	t := f.t
	delivered := []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}}

	for range 8 {
		_, qid := f.publish(envelope(1, "a"), body)

		l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}})
		if err != nil {
			t.Fatal(err)
		}

		tok := queue.Token(l.Token)

		f.advance(queue.LeaseDuration - time.Millisecond)

		var (
			wg      sync.WaitGroup
			reports [2]error
		)

		for i := range reports {
			wg.Go(func() { reports[i] = f.s.Report(f.ctx, tok, delivered) })
		}

		wg.Go(func() { _, _ = f.s.Renew(f.ctx, tok) })
		wg.Go(func() {
			if _, err := f.s.Expire(f.ctx); err != nil {
				t.Errorf("expire: %v", err)
			}
		})
		wg.Go(func() { f.advance(queue.LeaseDuration + time.Second) })
		wg.Wait()

		f.advance(queue.LeaseDuration + time.Second)
		f.expireAll()

		ok := 0

		for _, err := range reports {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, queue.ErrStaleToken):
				t.Fatalf("report: %v", err)
			}
		}

		r := f.job(qid).Rcpts[0]

		switch {
		case ok > 1:
			t.Fatal("both reports with one token applied")
		case ok == 1 && r.State != queue.StateDelivered:
			t.Fatalf("report accepted but recipient %s", r.State)
		case ok == 0 && r.State != queue.StateDeferred:
			t.Fatalf("reports refused but recipient %s", r.State)
		case r.Attempts != 1:
			t.Fatalf("attempts: %d", r.Attempts)
		}
	}
}

// A result of an expired lease never changes the attempt that followed
// it; the newer lease's report applies (M2.2 exit evidence).
func testStaleResult(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)
	_, old := f.lease()
	stale := queue.Token(old.Token)

	f.advance(queue.LeaseDuration + time.Second)
	f.expireAll()
	f.advance(f.job(qid).Rcpts[0].Due.Sub(f.now()) + time.Second)

	_, cur := f.lease()
	if cur.Token == old.Token {
		t.Fatal("token reused")
	}

	delivered := []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}}

	_, err := f.s.Renew(f.ctx, stale)
	is(t, "stale renew", err, queue.ErrStaleToken)
	is(t, "stale risk", f.s.MarkRisk(f.ctx, stale, []int{0}), queue.ErrStaleToken)
	is(t, "stale report", f.s.Report(f.ctx, stale, delivered), queue.ErrStaleToken)

	_, err = f.s.Hold(f.ctx, stale)
	is(t, "stale hold", err, queue.ErrStaleToken)

	_, _, _, err = f.s.OpenContent(f.ctx, stale)
	is(t, "stale content", err, queue.ErrStaleToken)

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateActive || r.Token != cur.Token || r.Attempts != 2 {
		t.Fatalf("newer attempt after stale calls: %+v", r)
	}

	if err := f.s.Report(f.ctx, queue.Token(cur.Token), delivered); err != nil {
		t.Fatal(err)
	}

	// The stale lease's report arrives after the newer one reported.
	failed := []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "peer.rejected"}}
	is(t, "late stale report", f.s.Report(f.ctx, stale, failed), queue.ErrStaleToken)

	f.reopen()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateDelivered || r.Code != 250 {
		t.Fatalf("newer report: %+v", r)
	}
}

// A risk marker on one recipient of a multi-recipient lease makes only
// that recipient uncertain at expiry (M2.2).
func testUncertaintyIsolated(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(3, "a"), body)
	_, l := f.lease()

	if len(l.Rcpts) != 3 {
		t.Fatalf("lease recipients: %v", l.Rcpts)
	}

	if err := f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{1}); err != nil {
		t.Fatal(err)
	}

	f.advance(queue.LeaseDuration + time.Second)
	f.expireAll()
	f.reopen()

	for i, r := range f.job(qid).Rcpts {
		want := queue.StateDeferred
		if i == 1 {
			want = queue.StateUncertain
		}

		if r.State != want || r.Token != "" {
			t.Fatalf("recipient %d after expiry: %+v, want %s", i, r, want)
		}
	}
}

// Concurrent leases of different routes of one message never hold more
// than queue.MaxSlotsPerMessage slots (M2.2).
func testSlotRace(f *fixture) {
	t := f.t
	n := queue.MaxSlotsPerMessage + 4
	env := envelope(n, "r0")

	for i := range env.Recipients {
		env.Recipients[i].Route = fmt.Sprintf("r%d", i)
	}

	_, qid := f.publish(env, body)

	var (
		wg      sync.WaitGroup
		granted atomic.Int32
	)

	for i := range n {
		wg.Go(func() {
			_, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: fmt.Sprintf("r%d", i), Rcpts: []int{i}})

			switch {
			case err == nil:
				granted.Add(1)
			case !errors.Is(err, queue.ErrNotDue):
				t.Errorf("lease: %v", err)
			}
		})
	}

	wg.Wait()

	if got := granted.Load(); got != queue.MaxSlotsPerMessage {
		t.Fatalf("concurrent slots of one message: %d, want %d", got, queue.MaxSlotsPerMessage)
	}
}
