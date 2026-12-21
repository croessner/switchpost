package service

import (
	"context"
	"testing"
	"time"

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
