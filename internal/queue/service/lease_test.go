package service

import (
	"testing"

	"github.com/croessner/switchpost/internal/queue"
)

// TestWireLeaseSender: outbound MAIL FROM is the canonical sender when
// the job has one; From stays the report target (M3.2 WP-6).
func TestWireLeaseSender(t *testing.T) {
	j := queue.Job{Env: queue.Envelope{From: "kim@legacy.test", Recipients: []queue.Recipient{{Effective: "a@example.test"}}}}
	c := queue.Candidate{QID: "q1", Route: "mailbox"}
	l := queue.Lease{Rcpts: []int{0}}

	if w := wireLease(j, c, l); w.From != "kim@legacy.test" {
		t.Fatalf("without canonical: %q", w.From)
	}

	j.Env.Sender = "kim@example.test"
	if w := wireLease(j, c, l); w.From != "kim@example.test" || len(w.Recipients) != 1 {
		t.Fatalf("canonical: %+v", w)
	}
}
