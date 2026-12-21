package lookup

import (
	"context"
	"sync/atomic"
	"time"
)

// Limiter bounds the concurrent external lookups of an instance
// (lookup.max_parallel); at most waiting more wait up to wait for a
// slot. A saturated limiter answers Unavailable, never a miss.
type Limiter struct {
	slots   chan struct{}
	waiting atomic.Int64
	max     int64
	wait    time.Duration
}

// NewLimiter returns a limiter with parallel slots.
func NewLimiter(parallel, waiting int, wait time.Duration) *Limiter {
	return &Limiter{slots: make(chan struct{}, parallel), max: int64(waiting), wait: wait}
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
	defer func() { <-x.l.slots }()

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
	defer func() { <-x.l.slots }()

	return x.c.CheckSender(ctx, account, sender)
}

func (l *Limiter) acquire(ctx context.Context) bool {
	select {
	case l.slots <- struct{}{}:
		return true
	default:
	}

	if l.waiting.Add(1) > l.max {
		l.waiting.Add(-1)

		return false
	}
	defer l.waiting.Add(-1)

	t := time.NewTimer(l.wait)
	defer t.Stop()

	select {
	case l.slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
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
