package generation

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// TestLifetime: a replaced generation closes after its last user, the
// active one only at shutdown, and each closes once.
func TestLifetime(t *testing.T) {
	var closed []uint64

	s := New(1, "a", func(id uint64, _ string) { closed = append(closed, id) })

	p1 := s.Acquire()
	s.Swap(2, "b")

	if len(closed) != 0 {
		t.Fatalf("closed in use: %v", closed)
	}

	if id, v := s.Current(); id != 2 || v != "b" || p1.Value != "a" {
		t.Fatalf("current %d %q, pinned %q", id, v, p1.Value)
	}

	p2 := s.Acquire()
	s.Release(p1)

	if !slices.Equal(closed, []uint64{1}) {
		t.Fatalf("after release: %v", closed)
	}

	s.Swap(3, "c") // generation 2 is still pinned

	s.Shutdown()

	if !slices.Equal(closed, []uint64{1, 3}) {
		t.Fatalf("after shutdown: %v", closed)
	}

	s.Release(p2)
	s.Shutdown()

	if !slices.Equal(closed, []uint64{1, 3, 2}) {
		t.Fatalf("final: %v", closed)
	}
}

// TestConcurrent: pins taken around swaps never close early (run with
// -race).
func TestConcurrent(t *testing.T) {
	var (
		mu     sync.Mutex
		closed = map[uint64]int{}
		live   = map[uint64]int{}
	)

	s := New(1, 0, func(id uint64, _ int) {
		mu.Lock()
		defer mu.Unlock()

		if live[id] != 0 {
			t.Errorf("generation %d closed with %d users", id, live[id])
		}

		closed[id]++
	})

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 200 {
				p := s.Acquire()

				mu.Lock()
				live[p.ID]++
				mu.Unlock()

				mu.Lock()
				live[p.ID]--
				mu.Unlock()

				s.Release(p)
			}
		})
	}

	for id := uint64(2); id < 100; id++ {
		s.Swap(id, int(id))
	}

	wg.Wait()
	s.Shutdown()

	for id, n := range closed {
		if n != 1 {
			t.Errorf("generation %d closed %d times", id, n)
		}
	}

	if len(closed) != 99 {
		t.Errorf("closed %d generations", len(closed))
	}
}

// TestSwapAfterShutdown: a candidate activated after
// shutdown closes at once and never becomes current.
func TestSwapAfterShutdown(t *testing.T) {
	var closed []uint64

	s := New(1, "a", func(id uint64, _ string) { closed = append(closed, id) })
	s.Shutdown()
	s.Swap(2, "b")

	if id, _ := s.Current(); id != 1 || !slices.Equal(closed, []uint64{1, 2}) {
		t.Fatalf("current %d, closed %v", id, closed)
	}

	// A late user of the retired generation never closes it again.
	s.Release(s.Acquire())
	s.Shutdown()

	if !slices.Equal(closed, []uint64{1, 2}) {
		t.Fatalf("closed twice: %v", closed)
	}
}

// TestDraining: a replaced generation is listed until its last user is gone.
func TestDraining(t *testing.T) {
	s := New(1, "one", nil)
	a, b := s.Acquire(), s.Acquire()

	if len(s.Draining()) != 0 {
		t.Error("the active generation drains")
	}

	s.Swap(2, "two")
	s.Swap(3, "three")

	if d := s.Draining(); len(d) != 1 || d[0].ID != 1 || d[0].Users != 2 || time.Since(d[0].Since) > time.Minute {
		t.Errorf("%+v", d)
	}

	s.Release(a)
	s.Release(b)

	if d := s.Draining(); len(d) != 0 {
		t.Errorf("%+v", d)
	}
}
