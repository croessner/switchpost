package lookup

import (
	"context"
	"testing"
	"time"
)

type blocking chan struct{}

func (b blocking) Lookup(ctx context.Context, _ string) Result {
	select {
	case <-b:
	case <-ctx.Done():
	}

	return Result{Kind: Miss}
}

// TestLimiterSaturation: with one slot and one waiter, a third lookup is
// refused at once and the waiter gives up after the wait time; both are
// errors, never misses.
func TestLimiterSaturation(t *testing.T) {
	l := NewLimiter(1, 1, 50*time.Millisecond)
	b := make(blocking)
	m := l.Wrap(b)

	done := make(chan Result)
	go func() { done <- m.Lookup(context.Background(), "a") }()

	time.Sleep(20 * time.Millisecond)

	waiter := make(chan Result)
	go func() { waiter <- m.Lookup(context.Background(), "b") }()

	time.Sleep(10 * time.Millisecond)

	if r := m.Lookup(context.Background(), "c"); r.Kind != Unavailable {
		t.Fatalf("third: %+v", r)
	}

	if r := <-waiter; r.Kind != Unavailable {
		t.Fatalf("waiter: %+v", r)
	}

	close(b)

	if r := <-done; r.Kind != Miss {
		t.Fatalf("first: %+v", r)
	}

	if r := m.Lookup(context.Background(), "d"); r.Kind != Miss {
		t.Fatalf("after release: %+v", r)
	}
}

func TestItems(t *testing.T) {
	for _, tc := range []struct {
		r    Result
		want int
	}{
		{Result{Kind: Hit, Value: []byte("u-anna,u ben")}, 2},
		{Result{Kind: Hit, List: []string{"a,b"}}, 1},
		{Result{Kind: Hit}, 0},
	} {
		if got := len(tc.r.Items()); got != tc.want {
			t.Errorf("%+v: %d items", tc.r, got)
		}
	}

	if !(Result{Kind: Hit}).Empty() || (Result{Kind: Miss}).Empty() {
		t.Fatal("Empty")
	}
}

// TestLimiterShared: limiters of two configurations count the same lookups, each
// against its own bound, and a slot either frees serves whoever waits.
func TestLimiterShared(t *testing.T) {
	slots := &Slots{}
	old, lowered := NewSharedLimiter(slots, 2, 1, time.Second), NewSharedLimiter(slots, 1, 1, time.Second)

	for range 2 {
		if !old.acquire(t.Context()) {
			t.Fatal("no free slot")
		}
	}

	got := make(chan bool)
	go func() { got <- lowered.acquire(t.Context()) }()

	time.Sleep(20 * time.Millisecond)
	old.release() // one is still in use, as many as the lowered bound allows

	select {
	case <-got:
		t.Fatal("beyond the lowered bound")
	case <-time.After(50 * time.Millisecond):
	}

	old.release()

	if !<-got {
		t.Error("the waiting one got nothing")
	}

	lowered.release()

	if slots.used != 0 || slots.waiting != 0 {
		t.Errorf("left: %d used, %d waiting", slots.used, slots.waiting)
	}
}
