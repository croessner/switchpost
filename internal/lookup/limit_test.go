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
