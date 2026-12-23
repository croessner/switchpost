package lookup

import (
	"context"
	"sync"
	"time"
)

// Limiter bounds the concurrent external lookups of an instance
// (lookup.max_parallel); at most waiting more wait up to wait for a
// slot. A saturated limiter answers Unavailable, never a miss.
type Limiter struct {
	slots         *Slots
	parallel, max int
	wait          time.Duration
}

// Slots are the lookups under way of an instance. Limiters of overlapping
// configurations share them, each with its own bounds: after a reload the lookups
// of both together stay within the limit of whoever asks for a slot.
type Slots struct {
	mu            sync.Mutex
	used, waiting int
	freed         chan struct{} // closed when a slot comes free
}

// NewLimiter returns a limiter with parallel slots of its own.
func NewLimiter(parallel, waiting int, wait time.Duration) *Limiter {
	return NewSharedLimiter(&Slots{}, parallel, waiting, wait)
}

// NewSharedLimiter returns a limiter over slots.
func NewSharedLimiter(slots *Slots, parallel, waiting int, wait time.Duration) *Limiter {
	return &Limiter{slots: slots, parallel: parallel, max: waiting, wait: wait}
}

// Wrap returns m behind the limiter.
func (l *Limiter) Wrap(m Map) Map { return limited{l: l, m: m} }

type limited struct {
	l *Limiter
	m Map
}

func (x limited) Lookup(ctx context.Context, key string) Result {
	if !x.l.acquire(ctx) {
		return Result{Kind: Unavailable, Detail: "lookup slots saturated"}
	}
	defer x.l.release()

	return x.m.Lookup(ctx, key)
}

// LimitSender returns c behind the limiter and the overall budget d.
func (l *Limiter) LimitSender(c SenderChecker, d time.Duration) SenderChecker {
	return limitedSender{l: l, c: c, d: d}
}

type limitedSender struct {
	l *Limiter
	c SenderChecker
	d time.Duration
}

func (x limitedSender) CheckSender(ctx context.Context, account, sender string) (SenderVerdict, Result) {
	ctx, cancel := context.WithTimeout(ctx, x.d)
	defer cancel()

	if !x.l.acquire(ctx) {
		return 0, Result{Kind: Unavailable, Detail: "lookup slots saturated"}
	}
	defer x.l.release()

	return x.c.CheckSender(ctx, account, sender)
}

// try takes a slot, or returns what tells of the next free one.
func (l *Limiter) try() (bool, <-chan struct{}) {
	s := l.slots

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.used < l.parallel {
		s.used++

		return true, nil
	}

	if s.freed == nil {
		s.freed = make(chan struct{})
	}

	return false, s.freed
}

func (l *Limiter) release() {
	s := l.slots

	s.mu.Lock()
	defer s.mu.Unlock()

	s.used--

	if s.freed != nil {
		close(s.freed)
		s.freed = nil
	}
}

// queue counts one more that waits, or refuses it.
func (l *Limiter) queue(n int) bool {
	s := l.slots

	s.mu.Lock()
	defer s.mu.Unlock()

	if n > 0 && s.waiting >= l.max {
		return false
	}

	s.waiting += n

	return true
}

func (l *Limiter) acquire(ctx context.Context) bool {
	ok, freed := l.try()
	if ok || !l.queue(1) {
		return ok
	}
	defer l.queue(-1)

	t := time.NewTimer(l.wait)
	defer t.Stop()

	for !ok {
		select {
		case <-freed:
			ok, freed = l.try()
		case <-t.C:
			return false
		case <-ctx.Done():
			return false
		}
	}

	return true
}

// WithTimeout starts the overall lookup clock before m, so the wait for
// a limiter slot counts against the same budget (ARCHITECTURE "Time
// budget").
func WithTimeout(m Map, d time.Duration) Map { return timed{m: m, d: d} }

type timed struct {
	m Map
	d time.Duration
}

func (x timed) Lookup(ctx context.Context, key string) Result {
	ctx, cancel := context.WithTimeout(ctx, x.d)
	defer cancel()

	return x.m.Lookup(ctx, key)
}
