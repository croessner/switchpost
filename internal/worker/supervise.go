package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

// Decision is the owner's answer to a worker failure.
type Decision int

const (
	// StopUnsafe ends supervision with ErrUnsafeState: shared state may be
	// inconsistent and the owner must stop admission and exit. The zero
	// value and any unknown value are treated as StopUnsafe.
	StopUnsafe Decision = iota
	// Restart replaces the worker after backoff. Choose it only when the
	// failure is demonstrably isolated.
	Restart
)

// SupervisorConfig configures Supervise.
type SupervisorConfig struct {
	// Component names the worker in diagnostics.
	Component string
	// InitialBackoff is the delay before the first restart (> 0).
	InitialBackoff time.Duration
	// MaxBackoff caps the doubling delay (>= InitialBackoff). A worker that
	// ran at least MaxBackoff before failing restarts after InitialBackoff.
	MaxBackoff time.Duration
	// OnFailure receives every failure (a returned error, a *PanicError or
	// ErrGoexit) and decides whether the worker may be restarted.
	// ErrUnsafeState is reported too but always stops, whatever the
	// decision. A panic in OnFailure is treated as StopUnsafe. OnFailure
	// must not call runtime.Goexit: that would end the supervising
	// goroutine. Required.
	OnFailure func(err error, restarts int) Decision
	// Clock drives backoff. Defaults to the system clock.
	Clock clock.Clock
}

// Supervise runs worker until ctx ends, worker returns nil, the worker fails
// with ErrUnsafeState, or OnFailure decides StopUnsafe. Each run happens in
// its own goroutine with a recovery boundary. A failure is reported and the
// worker restarted after a bounded, doubling backoff.
//
// A panic, a Goexit or ErrUnsafeState is reported even while ctx is ending;
// only a plain error or nil under an ended context counts as cancellation.
//
// Supervise returns only after the current run has ended; a worker must
// honour ctx, and enforcing a shutdown deadline is the owner's job.
//
// Supervise never replays work: worker is restarted from the beginning and
// must take its next job from its owner. A job that was in progress when the
// worker failed belongs to the owner, which must treat a possible handoff as
// uncertain.
func Supervise(ctx context.Context, cfg SupervisorConfig, worker func(ctx context.Context) error) error {
	if err := cfg.validate(); err != nil {
		return err
	}

	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}

	delay := cfg.InitialBackoff

	for restarts := 0; ; restarts++ {
		started := cfg.Clock.Now()
		err := runOnce(ctx, cfg.Component, worker)

		if stop, result := cfg.decide(ctx, err, restarts); stop {
			return result
		}

		if cfg.Clock.Now().Sub(started) >= cfg.MaxBackoff {
			delay = cfg.InitialBackoff
		}

		timer := cfg.Clock.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()

			return ctx.Err()
		case <-timer.C():
		}

		if delay > cfg.MaxBackoff/2 {
			delay = cfg.MaxBackoff
		} else {
			delay *= 2
		}
	}
}

// decide classifies one run's outcome. It reports whether supervision ends
// and with which result.
func (cfg SupervisorConfig) decide(ctx context.Context, err error, restarts int) (bool, error) {
	var pe *PanicError

	abnormal := errors.As(err, &pe) || errors.Is(err, ErrGoexit) || errors.Is(err, ErrUnsafeState)

	if !abnormal && ctx.Err() != nil {
		return true, ctx.Err()
	}

	if err == nil {
		return true, nil
	}

	decision := StopUnsafe
	if herr := Protect(cfg.Component, "failure-handler", func() error {
		decision = cfg.OnFailure(err, restarts)

		return nil
	}); herr != nil {
		decision = StopUnsafe
		err = errors.Join(err, herr)
	}

	switch {
	case errors.Is(err, ErrUnsafeState):
		return true, err
	case decision != Restart:
		return true, errors.Join(ErrUnsafeState, err)
	case ctx.Err() != nil:
		return true, errors.Join(err, ctx.Err())
	}

	return false, nil
}

func runOnce(ctx context.Context, component string, worker func(ctx context.Context) error) error {
	done := make(chan error, 1)

	Go(component, "worker", func() error { return worker(ctx) }, func(err error) { done <- err })

	return <-done
}

func (cfg SupervisorConfig) validate() error {
	switch {
	case cfg.Component == "":
		return errors.New("worker: supervisor component is required")
	case cfg.InitialBackoff <= 0:
		return fmt.Errorf("worker: supervisor %q: initial backoff must be positive", cfg.Component)
	case cfg.MaxBackoff < cfg.InitialBackoff:
		return fmt.Errorf("worker: supervisor %q: maximum backoff below initial backoff", cfg.Component)
	case cfg.OnFailure == nil:
		return fmt.Errorf("worker: supervisor %q: failure handler is required", cfg.Component)
	}

	return nil
}
