package service

import (
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Of several managers of one queue one at a time ends lifetimes and leases,
// deletes content, escalates failed copies, writes reports and watches the hold
// area (M15.2). Each manager selects, leases, throttles and pauses endpoints for
// its own workers.

// leadFor is how long a manager keeps the upkeep without asking again; one that
// hangs loses it after that.
const leadFor = 10 * time.Second

func (s *Service) lead() bool {
	ctx, cancel := s.decide()
	defer cancel()

	asked := time.Now()

	led, err := s.cfg.Store.Lead(ctx, leadFor)
	if err != nil {
		s.failed(err)
	}

	if !led || err != nil {
		s.leading.Store(0)

		return false
	}

	s.leading.Store(asked.Add(leadFor).UnixNano())

	return true
}

// Leading reports whether this manager does the queue's upkeep now. The time it
// was given counts from before it asked, so another one never leads as well.
func (s *Service) Leading() bool {
	return !s.cfg.Shared || time.Now().UnixNano() < s.leading.Load()
}

// grants are the leases a manager gave out, by their attempt number.
type grants struct {
	mu   sync.Mutex
	gave map[int64]bool
}

func (g *grants) add(attempt int64) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.gave == nil {
		g.gave = map[int64]bool{}
	}

	g.gave[attempt] = true
}

// keep forgets the leases that are not active any more and counts the others.
func (g *grants) keep(active []queue.ActiveLease) int {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := map[int64]bool{}

	for _, a := range active {
		if g.gave[a.Attempt] {
			now[a.Attempt] = true
		}
	}

	g.gave = now

	return len(now)
}

// busy reports leases a stop waits for: every one of a queue that is this
// manager's alone, its own of a shared one.
func (s *Service) busy(active []queue.ActiveLease) bool {
	if s.cfg.Shared {
		return s.granted.keep(active) > 0
	}

	return len(active) > 0
}
