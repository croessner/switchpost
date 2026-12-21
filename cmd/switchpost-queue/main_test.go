package main

import (
	"testing"

	"github.com/croessner/switchpost/internal/metrics"
)

// TestQueueMetrics: the queue role counts into the
// shared registry when a scrape listener serves it or OTLP exports it.
func TestQueueMetrics(t *testing.T) {
	reg := metrics.New(0)

	if queueMetrics("", false, reg) != nil || queueMetrics("127.0.0.1:9466", false, reg) != reg || queueMetrics("", true, reg) != reg {
		t.Fatal("wrong registry")
	}
}
