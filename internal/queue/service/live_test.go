package service

import (
	"context"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestLivePinned (M4.5 WP-1): a reload swaps the live
// values for the next report, while a report in generation keeps the
// settings it pinned; a service built without New reads its
// configuration.
func TestLivePinned(t *testing.T) {
	old, next := &Reports{ReturnFull: false, MaxFull: 1}, &Reports{ReturnFull: true, MaxFull: 2}

	bare := &Service{cfg: Config{Reports: old, SoftBounce: true, DSNMaxAge: time.Hour}}
	if l := bare.live(); l.Reports != old || !l.SoftBounce || l.DSNMaxAge != time.Hour {
		t.Fatalf("bare: %+v", l)
	}

	s := New(Config{Reports: old})
	ctx := context.WithValue(context.Background(), reportsKey{}, s.reports())

	s.Reload(Live{Reports: next, DSNMaxAge: time.Minute})

	if s.reportsOf(ctx) != old || s.reportsOf(context.Background()) != next || s.live().DSNMaxAge != time.Minute {
		t.Fatalf("pinned %p, current %p", s.reportsOf(ctx), s.reportsOf(context.Background()))
	}

	if p := s.policy(true); p.MaxAge != time.Minute {
		t.Fatalf("report policy: %v", p.MaxAge)
	}
}

// TestSoftBounceReload: a reload turns soft bounce on
// for the next result and off again.
func TestSoftBounceReload(t *testing.T) {
	s := New(Config{})
	failed := []queue.Result{{Outcome: queue.OutcomeFailed}}

	if out, _ := s.soften(failed); out[0].Outcome != queue.OutcomeFailed {
		t.Fatal("softened before the reload")
	}

	s.Reload(Live{SoftBounce: true})

	if out, soft := s.soften(failed); out[0].Outcome != queue.OutcomeDeferred || !soft[0] {
		t.Fatal("not softened after the reload")
	}

	s.Reload(Live{})

	if out, _ := s.soften(failed); out[0].Outcome != queue.OutcomeFailed {
		t.Fatal("still softened after turning it off")
	}
}

// TestRoutesReload (M16.3): a reload changes the retry schedule, the limits and the
// shape of leases for what comes next.
func TestRoutesReload(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 1})
	in, de := f.dial(f.ingestP, queuewire.RoleCleanup), f.dial(f.deliveP, queuewire.RoleDeliver)

	in.accept("one", "a@one.test", "b@two.test")
	in.accept("two", "c@one.test", "d@two.test")

	reserve := func() int {
		var l queuewire.Lease

		if op, code := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease {
			t.Fatalf("no lease: %s %s", op, code)
		}

		return len(l.Recipients)
	}

	if n := reserve(); n != 2 {
		t.Fatalf("a lease of %d recipients, want both", n)
	}

	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("a second lease past the limit: %s", op)
	}

	live := *f.svc.live()
	live.Limits.MaxActive = 5
	live.Routes.OneRecipient = map[string]bool{"mailbox": true, "relay": true, "out": true, "": true}
	f.svc.Reload(live)

	if n := reserve(); n != 1 {
		t.Errorf("a lease of %d recipients, want one by the new shape", n)
	}
}

// TestIntervalReload (M16.3): a changed start interval counts from the route's last
// start, whether it was longer, shorter or none before.
func TestIntervalReload(t *testing.T) {
	f := newFixture(t, Limits{Interval: map[string]time.Duration{"mailbox": time.Hour}})
	now := f.clk.Now()

	set := func(d time.Duration) {
		live := *f.svc.live()
		live.Limits.Interval = map[string]time.Duration{"mailbox": d}
		f.svc.Reload(live)
	}

	after := func() time.Duration {
		return f.svc.startAfter("mailbox", f.svc.live().Limits.Interval["mailbox"]).Sub(now)
	}

	if d := after(); d != time.Hour {
		t.Errorf("before the first start: %v", d)
	}

	f.svc.started["mailbox"] = now

	for _, d := range []time.Duration{time.Hour, time.Second, time.Minute} {
		if set(d); after() != d {
			t.Errorf("interval %v: next start after %v", d, after())
		}
	}

	if set(0); !f.svc.startAfter("mailbox", 0).IsZero() {
		t.Error("no interval still waits")
	}
}
