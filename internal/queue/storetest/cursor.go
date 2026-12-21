package storetest

import (
	"errors"

	"github.com/croessner/switchpost/internal/queue"
)

// The 3:1 cursor advances with each successful lease only, and survives a
// reopen (ARCHITECTURE "Delivery slots").
func testCursor(f *fixture) {
	t := f.t

	cursor := func() int64 {
		t.Helper()

		c, err := f.s.Cursor(f.ctx)
		if err != nil {
			t.Fatal(err)
		}

		return c
	}

	for range 3 {
		f.publish(envelope(1, "a"), body)
	}

	before := cursor()

	var cands []queue.Candidate

	for range 3 {
		c, _ := f.lease()
		cands = append(cands, c)
	}

	if got := cursor(); got != before+3 {
		t.Fatalf("cursor after three leases: %d, want %d", got, before+3)
	}

	// A lease that loses (its recipients are already leased) does not step.
	if _, err := f.s.Lease(f.ctx, cands[0]); !errors.Is(err, queue.ErrNotDue) {
		t.Fatalf("second lease of a candidate: %v", err)
	}

	if got := cursor(); got != before+3 {
		t.Fatalf("a lost lease stepped the cursor: %d", got)
	}

	f.reopen()

	if got := cursor(); got != before+3 {
		t.Fatalf("cursor after a reopen: %d, want %d", got, before+3)
	}
}
