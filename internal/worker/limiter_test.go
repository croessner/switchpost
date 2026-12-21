package worker

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newTestLimiter(t *testing.T, capacity, waiting int, wait time.Duration) (*Limiter, *clock.Manual) {
	t.Helper()

	c := clock.NewManual(epoch)

	l, err := NewLimiter(LimiterConfig{Name: "test", Capacity: capacity, MaxWaiting: waiting, MaxWait: wait, Clock: c})
	if err != nil {
		t.Fatal(err)
	}

	return l, c
}

type acquireResult struct {
	slot *Slot
	err  error
}

func acquireAsync(ctx context.Context, l *Limiter) <-chan acquireResult {
	ch := make(chan acquireResult, 1)

	go func() {
		s, err := l.Acquire(ctx)
		ch <- acquireResult{s, err}
	}()

	return ch
}

// waitForWaiters blocks until the limiter reports n waiting callers.
func waitForWaiters(t *testing.T, l *Limiter, n int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for l.Stats().Waiting != n {
		if time.Now().After(deadline) {
			t.Fatalf("waiting = %d, want %d", l.Stats().Waiting, n)
		}

		runtime.Gosched()
	}
}

func mustAcquire(t *testing.T, l *Limiter) *Slot {
	t.Helper()

	s, err := l.TryAcquire()
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func TestNewLimiterRejectsInvalidConfig(t *testing.T) {
	for name, cfg := range map[string]LimiterConfig{
		"no name":            {Capacity: 1},
		"zero capacity":      {Name: "x"},
		"negative waiting":   {Name: "x", Capacity: 1, MaxWaiting: -1},
		"waiting no timeout": {Name: "x", Capacity: 1, MaxWaiting: 1},
	} {
		if _, err := NewLimiter(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTryAcquireSaturatesAndReleaseIsExactlyOnce(t *testing.T) {
	l, _ := newTestLimiter(t, 2, 0, 0)
	a, b := mustAcquire(t, l), mustAcquire(t, l)

	if _, err := l.TryAcquire(); !errors.Is(err, ErrSaturated) {
		t.Fatalf("third TryAcquire: %v", err)
	}

	a.Release()
	a.Release()
	a.Release()

	if st := l.Stats(); st.Active != 1 || st.Released != 1 {
		t.Fatalf("after repeated release: %+v", st)
	}

	b.Release()

	if st := l.Stats(); st.Active != 0 || st.Admitted != 2 || st.Released != 2 || st.Saturated != 1 {
		t.Fatalf("final stats: %+v", st)
	}
}

func TestAcquireWithoutWaitingListRefusesImmediately(t *testing.T) {
	l, _ := newTestLimiter(t, 1, 0, 0)
	mustAcquire(t, l)

	if _, err := l.Acquire(context.Background()); !errors.Is(err, ErrSaturated) {
		t.Fatalf("Acquire: %v", err)
	}
}

func TestWaiterIsAdmittedOnRelease(t *testing.T) {
	l, c := newTestLimiter(t, 1, 1, time.Second)
	held := mustAcquire(t, l)
	res := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)
	c.Advance(300 * time.Millisecond)
	held.Release()

	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}

	st := l.Stats()
	if st.Active != 1 || st.Waiting != 0 || st.WaitTime != 300*time.Millisecond {
		t.Fatalf("stats: %+v", st)
	}

	r.slot.Release()
}

func TestWaitingListFullIsSaturated(t *testing.T) {
	l, c := newTestLimiter(t, 1, 1, time.Second)
	mustAcquire(t, l)

	res := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)

	if _, err := l.Acquire(context.Background()); !errors.Is(err, ErrSaturated) {
		t.Fatalf("second waiter: %v", err)
	}

	c.Advance(time.Second)

	if r := <-res; !errors.Is(r.err, ErrWaitTimeout) {
		t.Fatalf("first waiter: %v", r.err)
	}
}

func TestWaitTimeoutLeavesNoWaiterAndNoSlot(t *testing.T) {
	l, c := newTestLimiter(t, 1, 2, time.Second)
	held := mustAcquire(t, l)
	res := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)
	c.Advance(time.Second - time.Nanosecond)

	select {
	case r := <-res:
		t.Fatalf("returned before the wait period: %v", r.err)
	case <-time.After(20 * time.Millisecond):
	}

	c.Advance(time.Nanosecond)

	if r := <-res; !errors.Is(r.err, ErrWaitTimeout) || r.slot != nil {
		t.Fatalf("result: %+v", r)
	}

	st := l.Stats()
	if st.Waiting != 0 || st.Active != 1 || st.TimedOut != 1 {
		t.Fatalf("stats: %+v", st)
	}

	held.Release()

	if l.Stats().Active != 0 {
		t.Fatal("slot leaked")
	}
}

func TestCancelWhileWaiting(t *testing.T) {
	l, c := newTestLimiter(t, 1, 1, time.Hour)
	held := mustAcquire(t, l)
	ctx, cancel := context.WithCancel(context.Background())
	res := acquireAsync(ctx, l)

	waitTimers(t, c, 1)
	cancel()

	if r := <-res; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("result: %v", r.err)
	}

	held.Release()

	if st := l.Stats(); st.Active != 0 || st.Waiting != 0 || st.Cancelled != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestAcquireWithEndedContext(t *testing.T) {
	l, _ := newTestLimiter(t, 1, 0, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := l.Acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Acquire: %v", err)
	}

	if l.Stats().Active != 0 {
		t.Fatal("slot taken with an ended context")
	}
}

func TestWaitersAreFIFO(t *testing.T) {
	l, c := newTestLimiter(t, 1, 3, time.Hour)
	held := mustAcquire(t, l)

	var results []<-chan acquireResult

	for i := range 3 {
		results = append(results, acquireAsync(context.Background(), l))

		waitTimers(t, c, i+1)
	}

	held.Release()

	for i, ch := range results {
		r := <-ch
		if r.err != nil {
			t.Fatalf("waiter %d: %v", i, r.err)
		}

		for j := i + 1; j < len(results); j++ {
			select {
			case <-results[j]:
				t.Fatalf("waiter %d admitted before waiter %d released", j, i)
			default:
			}
		}

		r.slot.Release()
	}
}

func TestResizeDownKeepsActiveAndDelaysWaiters(t *testing.T) {
	l, c := newTestLimiter(t, 2, 1, time.Hour)
	a, b := mustAcquire(t, l), mustAcquire(t, l)

	if err := l.Resize(1); err != nil {
		t.Fatal(err)
	}

	if err := l.Resize(0); err == nil {
		t.Fatal("Resize(0) accepted")
	}

	res := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)
	a.Release()

	select {
	case <-res:
		t.Fatal("waiter admitted above the reduced capacity")
	case <-time.After(20 * time.Millisecond):
	}

	b.Release()

	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}

	if st := l.Stats(); st.Active != 1 || st.Capacity != 1 {
		t.Fatalf("stats: %+v", st)
	}

	r.slot.Release()
}

func TestResizeUpAdmitsWaiters(t *testing.T) {
	l, c := newTestLimiter(t, 1, 1, time.Hour)
	held := mustAcquire(t, l)
	res := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)

	if err := l.Resize(2); err != nil {
		t.Fatal(err)
	}

	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}

	r.slot.Release()
	held.Release()
}

func TestStopAnswersWaitersAndDrainsActive(t *testing.T) {
	l, c := newTestLimiter(t, 1, 2, time.Hour)
	held := mustAcquire(t, l)

	if err := l.Drain(context.Background()); err == nil {
		t.Fatal("Drain before Stop succeeded")
	}

	w1 := acquireAsync(context.Background(), l)

	waitTimers(t, c, 1)

	w2 := acquireAsync(context.Background(), l)
	waitForWaiters(t, l, 2)

	l.Stop()
	l.Stop()

	for _, ch := range []<-chan acquireResult{w1, w2} {
		if r := <-ch; !errors.Is(r.err, ErrStopped) {
			t.Fatalf("waiter: %v", r.err)
		}
	}

	if _, err := l.TryAcquire(); !errors.Is(err, ErrStopped) {
		t.Fatalf("TryAcquire after Stop: %v", err)
	}

	if _, err := l.Acquire(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("Acquire after Stop: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	if err := l.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain with an active slot: %v", err)
	}

	held.Release()

	if err := l.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}

	if st := l.Stats(); st.Refused != 4 || st.Active != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestStopWithoutActiveDrainsImmediately(t *testing.T) {
	l, _ := newTestLimiter(t, 1, 0, 0)
	l.Stop()

	if err := l.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrentChurn exercises acquisition, release, cancellation and
// timeouts concurrently (run with -race). Occupancy and the waiting list
// must return to zero and every admitted slot must be released once.
func TestConcurrentChurn(t *testing.T) {
	l, err := NewLimiter(LimiterConfig{Name: "churn", Capacity: 3, MaxWaiting: 4, MaxWait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	for i := range 64 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%5)*100*time.Microsecond)
			defer cancel()

			s, err := l.Acquire(ctx)
			if err != nil {
				return
			}

			if i%7 == 0 {
				go s.Release()
			}

			s.Release()
		})
	}

	wg.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for l.Stats().Active != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	st := l.Stats()
	if st.Active != 0 || st.Waiting != 0 || st.Admitted != st.Released {
		t.Fatalf("stats after churn: %+v", st)
	}

	if got := st.Admitted + st.Saturated + st.TimedOut + st.Cancelled; got != 64 {
		t.Fatalf("outcomes = %d, want 64: %+v", got, st)
	}
}
