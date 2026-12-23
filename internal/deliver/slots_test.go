package deliver

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSlots (M16.3): the number of slots grows and shrinks while they run, a slot too
// many ends between two turns, and the end leaves none behind.
func TestSlots(t *testing.T) {
	var (
		s       slots
		active  atomic.Int32
		stopped atomic.Bool
		done    = make(chan struct{})
	)

	go func() {
		defer close(done)

		s.run(2, func(goOn func() bool) {
			active.Add(1)
			defer active.Add(-1)

			for !stopped.Load() && goOn() {
				time.Sleep(100 * time.Microsecond)
			}
		})
	}()

	reach := func(n int32) {
		t.Helper()

		for end := time.Now().Add(5 * time.Second); active.Load() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d slots, want %d", active.Load(), n)
			}
		}
	}

	reach(2)
	s.resize(5)
	reach(5)
	s.resize(1)
	reach(1)
	s.resize(0) // keeps
	reach(1)

	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() { s.resize(1 + i%7) })
	}

	wg.Wait()
	s.resize(3)
	reach(3)
	stopped.Store(true)
	<-done

	s.resize(4)

	if n := active.Load(); n != 0 {
		t.Errorf("%d slots after the end", n)
	}
}
