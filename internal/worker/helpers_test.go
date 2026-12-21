package worker

import (
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
)

const testDeadline = 5 * time.Second

// waitTimers fails the test instead of hanging if n timers are not pending
// in time.
func waitTimers(t *testing.T, c *clock.Manual, n int) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		c.BlockUntil(n)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(testDeadline):
		t.Fatalf("timed out waiting for %d pending timers (have %d)", n, c.Waiters())
	}
}

// recv fails the test instead of hanging if ch delivers nothing in time.
func recv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(testDeadline):
		t.Fatal("timed out waiting for a result")
	}

	var zero T

	return zero
}
