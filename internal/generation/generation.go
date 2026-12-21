// Package generation pins the configuration generation a unit of work
// started under (ARCHITECTURE "Confirmed reload contract": work in
// progress retains its generation). A reload swaps the active generation;
// the replaced one closes once its last user released it.
package generation

import "sync"

// Pin is one generation in use.
type Pin[T any] struct {
	ID    uint64
	Value T

	refs    int  // guarded by Set.mu
	retired bool // guarded by Set.mu
	closed  bool // guarded by Set.mu
}

// Set holds the active generation and counts its users.
type Set[T any] struct {
	mu    sync.Mutex
	cur   *Pin[T]
	close func(id uint64, v T)
	// down is set by Shutdown: a later Swap closes its value at once, so a
	// reload that finishes during shutdown leaks nothing.
	down bool
}

// New starts a set with generation id; close runs once per generation
// after it was replaced (or shut down) and its last user released it.
func New[T any](id uint64, v T, close func(id uint64, v T)) *Set[T] {
	if close == nil {
		close = func(uint64, T) {}
	}

	return &Set[T]{cur: &Pin[T]{ID: id, Value: v}, close: close}
}

// Acquire pins the active generation; Release ends the pin. After
// Shutdown it still returns the retired generation, whose value may be
// closed already; it is never closed twice.
func (s *Set[T]) Acquire() *Pin[T] {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cur.refs++

	return s.cur
}

// Release unpins p and closes it if it was replaced and is now unused.
func (s *Set[T]) Release(p *Pin[T]) {
	s.mu.Lock()
	p.refs--
	done := p.retired && p.refs == 0 && !p.closed
	p.closed = p.closed || done
	s.mu.Unlock()

	if done {
		s.close(p.ID, p.Value)
	}
}

// Swap activates generation id; the previous one closes once unused.
// After Shutdown it closes v instead and keeps the retired generation.
func (s *Set[T]) Swap(id uint64, v T) {
	s.mu.Lock()

	if s.down {
		s.mu.Unlock()
		s.close(id, v)

		return
	}

	old := s.cur
	s.cur = &Pin[T]{ID: id, Value: v}
	s.mu.Unlock()

	s.retire(old)
}

// Current returns the active generation without pinning it.
func (s *Set[T]) Current() (uint64, T) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.cur.ID, s.cur.Value
}

// Shutdown retires the active generation at the end of the role; it
// closes once its last user released it.
func (s *Set[T]) Shutdown() {
	s.mu.Lock()
	s.down = true
	g := s.cur
	s.mu.Unlock()

	s.retire(g)
}

func (s *Set[T]) retire(p *Pin[T]) {
	s.mu.Lock()

	if p.retired {
		s.mu.Unlock()

		return
	}

	p.retired = true
	done := p.refs == 0 && !p.closed
	p.closed = p.closed || done
	s.mu.Unlock()

	if done {
		s.close(p.ID, p.Value)
	}
}
