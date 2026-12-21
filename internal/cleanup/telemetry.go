package cleanup

import (
	"time"

	"github.com/croessner/switchpost/internal/metrics"
)

// Message outcomes for telemetry: released to the queue, not released
// (refused, aborted or cancelled), or unresolved (no durable answer by
// receive's deadline).
const (
	outcomeReleased    = "released"
	outcomeNotReleased = "not_released"
	outcomeUnresolved  = "unresolved"
)

// Telemetry holds the cleanup families (docs/telemetry.md "Cleanup and
// signatures"; M4.5 WP-4b). A nil Telemetry records nothing.
type Telemetry struct {
	seconds  *metrics.Histogram
	messages *metrics.Counter
}

func newTelemetry(reg *metrics.Registry) *Telemetry {
	if reg == nil {
		return nil
	}

	return &Telemetry{
		seconds: reg.Histogram("switchpost_cleanup_seconds", "Time from a message's begin frame to its outcome, by outcome.",
			[]float64{0.01, 0.05, 0.25, 1, 5, 30, 120}, "outcome"),
		messages: reg.Counter("switchpost_cleanup_messages_total", "Messages cleanup handled, by outcome.", "outcome"),
	}
}

func (t *Telemetry) message(outcome string, elapsed time.Duration) {
	if t == nil {
		return
	}

	t.seconds.Observe(elapsed.Seconds(), outcome)
	t.messages.Inc(outcome)
}
