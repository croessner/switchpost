package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

type failureLog struct {
	mu       sync.Mutex
	errs     []error
	restarts []int
	decision Decision
}

func newFailureLog() *failureLog { return &failureLog{decision: Restart} }

func (f *failureLog) record(err error, restarts int) Decision {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.errs = append(f.errs, err)
	f.restarts = append(f.restarts, restarts)

	return f.decision
}

func (f *failureLog) len() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.errs)
}

func supervisorConfig(c clock.Clock, log *failureLog) SupervisorConfig {
	return SupervisorConfig{
		Component:      "test",
		InitialBackoff: time.Second,
		MaxBackoff:     4 * time.Second,
		OnFailure:      log.record,
		Clock:          c,
	}
}

func TestSuperviseValidatesConfig(t *testing.T) {
	ok := supervisorConfig(nil, newFailureLog())
	for name, mutate := range map[string]func(*SupervisorConfig){
		"no component": func(c *SupervisorConfig) { c.Component = "" },
		"no backoff":   func(c *SupervisorConfig) { c.InitialBackoff = 0 },
		"max below":    func(c *SupervisorConfig) { c.MaxBackoff = time.Millisecond },
		"no handler":   func(c *SupervisorConfig) { c.OnFailure = nil },
	} {
		cfg := ok
		mutate(&cfg)

		if err := Supervise(context.Background(), cfg, func(context.Context) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSuperviseRestartsWithBackoffWithoutReplay feeds three jobs. The worker
// panics on the first job. After the restart it must continue with the next
// job: the interrupted job is never executed twice.
func TestSuperviseRestartsWithBackoffWithoutReplay(t *testing.T) {
	c := clock.NewManual(epoch)
	log := newFailureLog()
	jobs := make(chan int, 3)

	for i := 1; i <= 3; i++ {
		jobs <- i
	}

	close(jobs)

	var (
		mu       sync.Mutex
		executed []int
	)

	worker := func(context.Context) error {
		for j := range jobs {
			mu.Lock()

			executed = append(executed, j)
			mu.Unlock()

			if j == 1 {
				panic("job 1 fails")
			}

			if j == 2 {
				return errors.New("job 2 fails")
			}
		}

		return nil
	}

	done := make(chan error, 1)

	go func() { done <- Supervise(context.Background(), supervisorConfig(c, log), worker) }()

	waitTimers(t, c, 1)

	if log.len() != 1 {
		t.Fatalf("failures before first backoff: %d", log.len())
	}

	c.Advance(time.Second - time.Nanosecond)

	if c.Waiters() != 1 {
		t.Fatal("restarted before the backoff expired")
	}

	c.Advance(time.Nanosecond)
	waitTimers(t, c, 1)
	// Second backoff doubles.
	c.Advance(time.Second)

	if c.Waiters() != 1 {
		t.Fatal("second backoff did not double")
	}

	c.Advance(time.Second)

	if err := recv(t, done); err != nil {
		t.Fatalf("Supervise: %v", err)
	}

	if fmt.Sprint(executed) != "[1 2 3]" {
		t.Fatalf("executed = %v", executed)
	}

	var pe *PanicError
	if !errors.As(log.errs[0], &pe) || log.restarts[0] != 0 || log.restarts[1] != 1 {
		t.Fatalf("failures: %v %v", log.errs, log.restarts)
	}
}

func TestSuperviseStopsOnUnsafeState(t *testing.T) {
	log := newFailureLog()
	calls := 0

	err := Supervise(context.Background(), supervisorConfig(clock.NewManual(epoch), log), func(context.Context) error {
		calls++

		return errors.Join(ErrUnsafeState, errors.New("index corrupted"))
	})

	if !errors.Is(err, ErrUnsafeState) || calls != 1 || log.len() != 1 {
		t.Fatalf("err=%v calls=%d failures=%d", err, calls, log.len())
	}
}

func TestSuperviseCancelDuringBackoff(t *testing.T) {
	c := clock.NewManual(epoch)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- Supervise(ctx, supervisorConfig(c, newFailureLog()), func(context.Context) error {
			return errors.New("fail")
		})
	}()

	waitTimers(t, c, 1)
	cancel()

	if err := recv(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Supervise: %v", err)
	}

	if c.Waiters() != 0 {
		t.Fatal("backoff timer not stopped")
	}
}

func TestSuperviseCancelledWorkerIsNotAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	log := newFailureLog()

	err := Supervise(ctx, supervisorConfig(clock.NewManual(epoch), log), func(ctx context.Context) error {
		cancel()

		return ctx.Err()
	})

	if !errors.Is(err, context.Canceled) || log.len() != 0 {
		t.Fatalf("err=%v failures=%d", err, log.len())
	}
}

func TestSuperviseResetsBackoffAfterStableRun(t *testing.T) {
	c := clock.NewManual(epoch)
	log := newFailureLog()
	runs := 0
	done := make(chan error, 1)

	go func() {
		done <- Supervise(context.Background(), supervisorConfig(c, log), func(context.Context) error {
			runs++

			switch runs {
			case 1, 2:
				return errors.New("fast failure")
			case 3:
				c.Advance(4 * time.Second) // runs as long as MaxBackoff
				return errors.New("late failure")
			default:
				return nil
			}
		})
	}()

	waitTimers(t, c, 1)
	c.Advance(time.Second) // first backoff
	waitTimers(t, c, 1)
	c.Advance(2 * time.Second) // doubled
	waitTimers(t, c, 1)
	// After a stable run the delay is back at InitialBackoff.
	c.Advance(time.Second)

	if err := recv(t, done); err != nil {
		t.Fatalf("Supervise: %v (runs=%d)", err, runs)
	}
}
