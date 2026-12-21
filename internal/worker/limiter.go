// Package worker provides bounded admission, panic isolation and supervised
// restarts for SwitchPost components. Each component owns its own limiters;
// there is no global work queue. A slot only limits local parallelism: it
// never authorizes a delivery or an acceptance.
package worker

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

// Admission errors. Callers map them to their own protocol replies.
var (
	// ErrSaturated reports that all slots are busy and the waiting list is
	// full (or the limiter has no waiting list).
	ErrSaturated = errors.New("worker: admission saturated")
	// ErrWaitTimeout reports that the waiting period expired.
	ErrWaitTimeout = errors.New("worker: admission wait expired")
	// ErrStopped reports that admission has ended.
	ErrStopped = errors.New("worker: admission stopped")
)

// LimiterConfig configures a Limiter.
type LimiterConfig struct {
	// Name identifies the pool in diagnostics and metrics.
	Name string
	// Capacity is the maximum number of concurrently held slots (>= 1).
	Capacity int
	// MaxWaiting is the maximum number of callers that may wait for a slot.
	// Zero means callers are refused immediately when saturated.
	MaxWaiting int
	// MaxWait bounds the time a caller waits. Required when MaxWaiting > 0.
	MaxWait time.Duration
	// Clock drives the waiting period. Defaults to the system clock.
	Clock clock.Clock
}

// Stats is a snapshot of a limiter's counters.
type Stats struct {
	Name      string
	Capacity  int
	Active    int
	Waiting   int
	Admitted  uint64
	Saturated uint64
	TimedOut  uint64
	Cancelled uint64
	Refused   uint64 // refused because admission stopped
	Released  uint64
	WaitTime  time.Duration
}

// Limiter admits work up to a capacity with a bounded waiting list.
type Limiter struct {
	mu         sync.Mutex
	cfg        LimiterConfig
	capacity   int
	active     int
	waiters    *list.List // of *waiter
	stopped    bool
	drained    chan struct{}
	drainClose sync.Once
	stats      Stats
}

type waiter struct {
	ch      chan struct{}
	granted bool
	stopped bool
}

// NewLimiter validates cfg and returns a limiter.
func NewLimiter(cfg LimiterConfig) (*Limiter, error) {
	switch {
	case cfg.Name == "":
		return nil, errors.New("worker: limiter name is required")
	case cfg.Capacity < 1:
		return nil, fmt.Errorf("worker: limiter %q: capacity must be at least 1", cfg.Name)
	case cfg.MaxWaiting < 0:
		return nil, fmt.Errorf("worker: limiter %q: waiting list must not be negative", cfg.Name)
	case cfg.MaxWaiting > 0 && cfg.MaxWait <= 0:
		return nil, fmt.Errorf("worker: limiter %q: a waiting list requires a positive wait period", cfg.Name)
	}

	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}

	return &Limiter{cfg: cfg, capacity: cfg.Capacity, waiters: list.New(), drained: make(chan struct{})}, nil
}

// Slot is an acquired unit of capacity. Release returns it exactly once;
// further calls have no effect.
type Slot struct {
	l    *Limiter
	once sync.Once
}

// Release returns the slot to its limiter. It is safe to call more than once
// and from any goroutine; only the first call has an effect.
func (s *Slot) Release() {
	s.once.Do(func() {
		s.l.mu.Lock()
		defer s.l.mu.Unlock()

		s.l.stats.Released++
		s.l.releaseLocked()
	})
}

// TryAcquire takes a slot only if one is free and nobody is waiting.
func (l *Limiter) TryAcquire() (*Slot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.stopped {
		l.stats.Refused++

		return nil, ErrStopped
	}

	if l.active < l.capacity && l.waiters.Len() == 0 {
		return l.grantLocked(), nil
	}

	l.stats.Saturated++

	return nil, ErrSaturated
}

// Acquire takes a slot, waiting at most MaxWait in the bounded waiting list.
// It returns ctx.Err() if ctx ends first. A slot granted concurrently with
// cancellation is released again, so a failed Acquire never holds capacity.
func (l *Limiter) Acquire(ctx context.Context) (*Slot, error) {
	if err := ctx.Err(); err != nil {
		l.mu.Lock()
		l.stats.Cancelled++
		l.mu.Unlock()

		return nil, err
	}

	l.mu.Lock()

	if l.stopped {
		l.stats.Refused++
		l.mu.Unlock()

		return nil, ErrStopped
	}

	if l.active < l.capacity && l.waiters.Len() == 0 {
		s := l.grantLocked()
		l.mu.Unlock()

		return s, nil
	}

	if l.waiters.Len() >= l.cfg.MaxWaiting {
		l.stats.Saturated++
		l.mu.Unlock()

		return nil, ErrSaturated
	}

	w := &waiter{ch: make(chan struct{})}
	elem := l.waiters.PushBack(w)
	start := l.cfg.Clock.Now()
	l.mu.Unlock()

	timer := l.cfg.Clock.NewTimer(l.cfg.MaxWait)
	defer timer.Stop()

	var err error

	select {
	case <-w.ch:
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C():
		err = ErrWaitTimeout
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.stats.WaitTime += l.cfg.Clock.Now().Sub(start)

	switch {
	case w.stopped:
		l.stats.Refused++

		return nil, ErrStopped
	case w.granted && err == nil:
		l.stats.Admitted++

		return &Slot{l: l}, nil
	case w.granted:
		// Granted while we gave up: hand the slot on.
		l.releaseLocked()
	default:
		l.waiters.Remove(elem)
	}

	if errors.Is(err, ErrWaitTimeout) {
		l.stats.TimedOut++
	} else {
		l.stats.Cancelled++
	}

	return nil, err
}

// Resize changes the capacity. Active slots are never revoked: after a
// reduction, waiting callers are admitted only once the number of active
// slots is below the new capacity.
func (l *Limiter) Resize(capacity int) error {
	if capacity < 1 {
		return fmt.Errorf("worker: limiter %q: capacity must be at least 1", l.cfg.Name)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.capacity = capacity
	l.dispatchLocked()

	return nil
}

// Stop ends admission. Waiting callers receive ErrStopped immediately;
// active slots stay valid until released. A caller that was granted a slot
// just before Stop still receives it; Drain waits for that slot too. Stop is
// idempotent.
func (l *Limiter) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.stopped {
		return
	}

	l.stopped = true

	for e := l.waiters.Front(); e != nil; e = e.Next() {
		w, _ := e.Value.(*waiter)
		w.stopped = true
		close(w.ch)
	}

	l.waiters.Init()

	if l.active == 0 {
		l.drainClose.Do(func() { close(l.drained) })
	}
}

// Drain waits until all slots are released after Stop, or ctx ends.
func (l *Limiter) Drain(ctx context.Context) error {
	l.mu.Lock()
	stopped := l.stopped
	l.mu.Unlock()

	if !stopped {
		return errors.New("worker: Drain before Stop")
	}

	select {
	case <-l.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Do acquires a slot, runs fn inside a recovery boundary and releases the
// slot exactly once, also when fn panics or exits the goroutine.
func (l *Limiter) Do(ctx context.Context, component, phase string, fn func(ctx context.Context) error) error {
	s, err := l.Acquire(ctx)
	if err != nil {
		return err
	}

	defer s.Release()

	return Protect(component, phase, func() error { return fn(ctx) })
}

// Stats returns a snapshot of the counters.
func (l *Limiter) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()

	s := l.stats
	s.Name = l.cfg.Name
	s.Capacity = l.capacity
	s.Active = l.active
	s.Waiting = l.waiters.Len()

	return s
}

func (l *Limiter) grantLocked() *Slot {
	l.active++
	l.stats.Admitted++

	return &Slot{l: l}
}

func (l *Limiter) releaseLocked() {
	l.active--
	l.dispatchLocked()

	if l.stopped && l.active == 0 {
		l.drainClose.Do(func() { close(l.drained) })
	}
}

func (l *Limiter) dispatchLocked() {
	for l.active < l.capacity && l.waiters.Len() > 0 {
		e := l.waiters.Front()
		l.waiters.Remove(e)

		w, _ := e.Value.(*waiter)
		// Admitted is counted when the waiter takes the slot, so the
		// counter never decreases if the waiter has already given up.
		w.granted = true
		l.active++

		close(w.ch)
	}
}
