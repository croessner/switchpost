package gate

import (
	"testing"
	"time"
)

func TestGate(t *testing.T) {
	g := New(3, 2, 10*time.Millisecond)

	a1, _ := g.Acquire(t.Context(), "a")
	a2, ok := g.Acquire(t.Context(), "a")

	if !ok {
		t.Fatal("the second request of a person is refused")
	}

	if _, ok := g.Acquire(t.Context(), "a"); ok {
		t.Error("a third request of a person is admitted")
	}

	b1, ok := g.Acquire(t.Context(), "b")
	if !ok {
		t.Error("another person is refused with a free slot")
	}

	if _, ok := g.Acquire(t.Context(), "c"); ok {
		t.Error("a request beyond all slots is admitted")
	}

	a1()
	a1() // a release counts once

	if c, ok := g.Acquire(t.Context(), "c"); !ok {
		t.Error("a released slot stays taken")
	} else {
		c()
	}

	a2()
	b1()

	if len(g.shares) != 0 || len(g.slots) != 0 {
		t.Errorf("left: %v, %d slots", g.shares, len(g.slots))
	}
}

// TestGateWaits: a request of a person beyond their share waits for a place.
func TestGateWaits(t *testing.T) {
	g := New(3, 1, 10*time.Second)
	release, _ := g.Acquire(t.Context(), "a")

	time.AfterFunc(20*time.Millisecond, release)

	if second, ok := g.Acquire(t.Context(), "a"); !ok {
		t.Error("the request did not wait")
	} else {
		second()
	}
}
