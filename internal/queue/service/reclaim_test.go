package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// endlessReclaim always reports more deletion work and counts the
// maintenance calls.
type endlessReclaim struct {
	queue.Store
	mu                     sync.Mutex
	expire, reclaim, sweep int
	swept                  chan struct{}
}

func (s *endlessReclaim) count(n *int) {
	s.mu.Lock()
	*n++
	s.mu.Unlock()
}

func (s *endlessReclaim) Expire(ctx context.Context) (bool, error) {
	s.count(&s.expire)

	return s.Store.Expire(ctx)
}

func (s *endlessReclaim) Reclaim(context.Context) (bool, error) {
	s.count(&s.reclaim)

	return true, nil
}

func (s *endlessReclaim) Sweep(ctx context.Context) (bool, error) {
	s.count(&s.sweep)

	more, err := s.Store.Sweep(ctx)

	select {
	case s.swept <- struct{}{}:
	default:
	}

	return more, err
}

// A deletion backlog takes at most the reclaim budget of one tick and
// never starves Expire or Sweep.
func TestReclaimBoundedPerTick(t *testing.T) {
	w := &endlessReclaim{swept: make(chan struct{}, 1)}
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store {
		w.Store = s

		return w
	})

	f.clk.BlockUntil(1)

	t0 := time.Now()

	f.clk.Advance(time.Hour)

	select {
	case <-w.swept:
	case <-time.After(10 * time.Second):
		t.Fatal("sweep never ran behind an endless deletion backlog")
	}

	took := time.Since(t0)

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.expire != 1 || w.reclaim < 2 || w.sweep != 1 {
		t.Fatalf("one tick: expire %d reclaim %d sweep %d", w.expire, w.reclaim, w.sweep)
	}

	if took < reclaimBudget || took > reclaimBudget+5*time.Second {
		t.Fatalf("tick took %s with a budget of %s", took, reclaimBudget)
	}
}
