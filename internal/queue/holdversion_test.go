package queue

import (
	"slices"
	"testing"
	"time"
)

// Every field a hold decision reads changes HoldVersion (M4.5 WP-2).
func TestHoldVersionFields(t *testing.T) {
	at := time.Unix(1700000000, 0)
	base := []RecipientInfo{{State: StateDeferred, Due: at, Expires: at.Add(time.Hour)}}
	v := HoldVersion(base)

	for name, change := range map[string]func(*RecipientInfo){
		"state":     func(r *RecipientInfo) { r.State = StateActive },
		"due":       func(r *RecipientInfo) { r.Due = at.Add(time.Second) },
		"expires":   func(r *RecipientInfo) { r.Expires = at },
		"locks":     func(r *RecipientInfo) { r.Locks = []string{"operator"} },
		"paused_at": func(r *RecipientInfo) { r.PausedAt = at },
		"remaining": func(r *RecipientInfo) { r.Remaining = time.Minute },
	} {
		next := slices.Clone(base)
		change(&next[0])

		if HoldVersion(next) == v {
			t.Errorf("a change of %s keeps the version", name)
		}
	}

	// Locks nil and empty, and a time zone, are the same state.
	same := slices.Clone(base)
	same[0].Locks = []string{}
	same[0].Due = at.In(time.FixedZone("x", 3600))

	if HoldVersion(same) != v {
		t.Error("an equal state has another version")
	}
}

// TestEventIDAndBound (M4.5 WP-2c): an evidence ID names the attempt and
// the recipient, or the lifetime end; each recipient keeps its newest
// MaxEvents events, the others are untouched.
func TestEventIDAndBound(t *testing.T) {
	if id := (Event{Recipient: 3, Attempt: 42}).ID(); id != "A42R3" {
		t.Fatalf("attempt ID %q", id)
	}

	if id := (Event{Recipient: 3}).ID(); id != "L3" {
		t.Fatalf("lifetime ID %q", id)
	}

	var ev []Event

	for i := range MaxEvents + 5 {
		ev = AppendEvent(ev, Event{Recipient: 0, Attempt: int64(i + 1)})
	}

	if len(ev) != MaxEvents || ev[0].Attempt != 6 || ev[len(ev)-1].Attempt != MaxEvents+5 {
		t.Fatalf("bounded events: %d, first %+v, last %+v", len(ev), ev[0], ev[len(ev)-1])
	}
}
