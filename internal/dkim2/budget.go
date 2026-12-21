package dkim2

import (
	"context"
	"sync"
)

// Budget is a byte budget users wait on: the working set of
// signing and verification (dkim2.working_set_bytes).
type Budget struct {
	mu    sync.Mutex
	size  int64
	free  int64
	ready chan struct{} // closed and replaced on every release
}

// NewBudget returns a budget of n bytes.
func NewBudget(n int64) *Budget { return &Budget{size: n, free: n, ready: make(chan struct{})} }

// Size reports the whole budget: a larger reservation never succeeds.
func (b *Budget) Size() int64 { return b.size }

// Acquire waits until n bytes are free or ctx ends.
func (b *Budget) Acquire(ctx context.Context, n int64) error {
	for {
		b.mu.Lock()
		if b.free >= n {
			b.free -= n
			b.mu.Unlock()

			return nil
		}

		ready := b.ready
		b.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
		}
	}
}

// TryAcquire takes n bytes if they are free now, without waiting.
func (b *Budget) TryAcquire(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.free < n {
		return false
	}

	b.free -= n

	return true
}

// Release returns n bytes and wakes the waiters.
func (b *Budget) Release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.free += n
	close(b.ready)
	b.ready = make(chan struct{})
}

// Free reports the bytes not held.
func (b *Budget) Free() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.free
}
