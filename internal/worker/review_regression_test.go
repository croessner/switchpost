package worker

import (
	"context"
	"errors"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

// Regression tests for the first code review of this package.

func TestSuperviseReportsUnsafeStateDuringCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	log := newFailureLog()

	err := Supervise(ctx, supervisorConfig(clock.NewManual(epoch), log), func(context.Context) error {
		cancel()

		return ErrUnsafeState
	})

	if !errors.Is(err, ErrUnsafeState) || log.len() != 1 {
		t.Fatalf("err=%v failures=%d", err, log.len())
	}
}

func TestSuperviseReportsPanicDuringCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	log := newFailureLog()

	err := Supervise(ctx, supervisorConfig(clock.NewManual(epoch), log), func(context.Context) error {
		cancel()
		panic("while unwinding")
	})

	var pe *PanicError
	if !errors.As(err, &pe) || !errors.Is(err, context.Canceled) || log.len() != 1 {
		t.Fatalf("err=%v failures=%d", err, log.len())
	}
}

func TestSuperviseOwnerStopsAfterPanic(t *testing.T) {
	log := &failureLog{decision: StopUnsafe}
	runs := 0

	err := Supervise(context.Background(), supervisorConfig(clock.NewManual(epoch), log), func(context.Context) error {
		runs++

		panic("holding shared state")
	})

	var pe *PanicError
	if !errors.Is(err, ErrUnsafeState) || !errors.As(err, &pe) || runs != 1 {
		t.Fatalf("err=%v runs=%d", err, runs)
	}
}

func TestSuperviseUnknownDecisionStops(t *testing.T) {
	for _, d := range []Decision{Decision(99), Decision(-1), StopUnsafe} {
		log := newFailureLog()
		log.decision = d
		runs := 0

		err := Supervise(context.Background(), supervisorConfig(clock.NewManual(epoch), log), func(context.Context) error {
			runs++

			return errors.New("fail")
		})
		if !errors.Is(err, ErrUnsafeState) || runs != 1 {
			t.Fatalf("decision %d: err=%v runs=%d", d, err, runs)
		}
	}
}

func TestSupervisePanickingHandlerStops(t *testing.T) {
	cfg := supervisorConfig(clock.NewManual(epoch), newFailureLog())
	cfg.OnFailure = func(error, int) Decision { panic("handler bug") }

	err := Supervise(context.Background(), cfg, func(context.Context) error { return errors.New("fail") })
	if !errors.Is(err, ErrUnsafeState) {
		t.Fatalf("err=%v", err)
	}
}

func TestSuperviseGoexitIsAFailure(t *testing.T) {
	c := clock.NewManual(epoch)
	log := newFailureLog()
	runs := 0
	done := make(chan error, 1)

	go func() {
		done <- Supervise(context.Background(), supervisorConfig(c, log), func(context.Context) error {
			runs++
			if runs == 1 {
				runtime.Goexit()
			}

			return nil
		})
	}()

	waitTimers(t, c, 1)
	c.Advance(time.Second)

	if err := recv(t, done); err != nil || !errors.Is(log.errs[0], ErrGoexit) {
		t.Fatalf("err=%v failures=%v", err, log.errs)
	}
}

func TestGoReportsGoexit(t *testing.T) {
	done := make(chan error, 2)

	Go("c", "p", func() error {
		runtime.Goexit()

		return nil
	}, func(err error) { done <- err })

	if err := recv(t, done); !errors.Is(err, ErrGoexit) {
		t.Fatalf("err=%v", err)
	}

	select {
	case err := <-done:
		t.Fatalf("done called twice: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestSuperviseBackoffDoesNotOverflow(t *testing.T) {
	c := clock.NewManual(epoch)
	cfg := supervisorConfig(c, newFailureLog())
	cfg.InitialBackoff = math.MaxInt64/2 + 1
	cfg.MaxBackoff = math.MaxInt64

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- Supervise(ctx, cfg, func(context.Context) error { return errors.New("fail") }) }()

	waitTimers(t, c, 1)
	c.Advance(cfg.InitialBackoff)
	waitTimers(t, c, 1)

	// The second delay must be capped, not negative: nothing fires now.
	c.Advance(0)

	if c.Waiters() != 1 {
		t.Fatal("second backoff fired immediately")
	}

	cancel()

	if err := recv(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestDoReleasesOnPanicAndGoexit(t *testing.T) {
	l, _ := newTestLimiter(t, 1, 0, 0)

	err := l.Do(context.Background(), "c", "p", func(context.Context) error { panic("x") })

	var pe *PanicError
	if !errors.As(err, &pe) || pe.ValueType != "string" {
		t.Fatalf("err=%v", err)
	}

	finished := make(chan struct{})

	go func() {
		defer close(finished)

		_ = l.Do(context.Background(), "c", "p", func(context.Context) error {
			runtime.Goexit()

			return nil
		})
	}()

	recv(t, finished)

	if st := l.Stats(); st.Active != 0 || st.Admitted != 2 || st.Released != 2 {
		t.Fatalf("stats: %+v", st)
	}

	want := errors.New("plain")
	if err := l.Do(context.Background(), "c", "p", func(context.Context) error { return want }); !errors.Is(err, want) {
		t.Fatalf("err=%v", err)
	}

	mustAcquire(t, l)

	if err := l.Do(context.Background(), "c", "p", func(context.Context) error { return nil }); !errors.Is(err, ErrSaturated) {
		t.Fatalf("Do while saturated: %v", err)
	}
}

// TestGrantCancelStopStress races cancellation, release and Stop against
// two waiters. Adapted from the reviewer's probe.
func TestGrantCancelStopStress(t *testing.T) {
	for i := range 3000 {
		l, err := NewLimiter(LimiterConfig{Name: "s", Capacity: 1, MaxWaiting: 2, MaxWait: time.Hour})
		if err != nil {
			t.Fatal(err)
		}

		held := mustAcquire(t, l)
		ctx, cancel := context.WithCancel(context.Background())
		res := make(chan *Slot, 2)

		for range 2 {
			go func() {
				s, err := l.Acquire(ctx)
				if (s == nil) == (err == nil) {
					panic("slot/error mismatch")
				}

				res <- s
			}()
		}

		waitForWaiters(t, l, 2)

		var wg sync.WaitGroup

		wg.Go(cancel)
		wg.Go(held.Release)
		wg.Go(func() {
			if i%2 == 0 {
				l.Stop()
			}
		})
		wg.Wait()

		for range 2 {
			if s := recv(t, res); s != nil {
				s.Release()
			}
		}

		l.Stop()

		dctx, dcancel := context.WithTimeout(context.Background(), testDeadline)
		if err := l.Drain(dctx); err != nil {
			t.Fatalf("iteration %d: drain: %v %+v", i, err, l.Stats())
		}

		dcancel()

		st := l.Stats()
		if st.Active != 0 || st.Waiting != 0 || st.Admitted != st.Released ||
			st.Admitted+st.Cancelled+st.Refused+st.Saturated+st.TimedOut != 3 {
			t.Fatalf("iteration %d: %+v", i, st)
		}
	}
}
