package storetest

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testInventory (M4.5 WP-4c): the inventory counts open recipients by
// state with held ones apart, jobs with open recipients, the oldest due
// recipient, and held jobs with their content and the oldest pause; a
// delivered job and a deferral not yet due are left out.
func testInventory(f *fixture) {
	t := f.t

	inv, err := f.s.Inventory(f.ctx, f.now())
	if err != nil || inv.Messages != 0 || len(inv.Recipients) != 0 || !inv.OldestDue.IsZero() || !inv.OldestHeld.IsZero() {
		t.Fatalf("empty store: %+v %v", inv, err)
	}

	_, a := f.publish(envelope(3, "r"), body)
	_, b := f.publish(envelope(1, "r"), body)
	_, c := f.publish(envelope(1, "r"), body)

	f.advance(time.Minute)

	la := f.leaseOf(a, "r", 0, 1)
	f.report(la, 1, queue.OutcomeDeferred)
	f.report(f.leaseOf(c, "r", 0), 0, queue.OutcomeDelivered)

	f.hold(b, nil, lockA)

	paused := f.now()

	f.advance(time.Minute)

	inv, err = f.s.Inventory(f.ctx, f.now())
	if err != nil {
		t.Fatal(err)
	}

	want := map[queue.State]int64{queue.StateActive: 1, queue.StateDeferred: 1, queue.StateReady: 1, queue.StateHeld: 1}
	for st, n := range want {
		if inv.Recipients[st] != n {
			t.Errorf("%s: %d, want %d (%v)", st, inv.Recipients[st], n, inv.Recipients)
		}
	}

	if len(inv.Recipients) != len(want) {
		t.Errorf("states %v", inv.Recipients)
	}

	if due := f.job(a).Rcpts[2].Due; inv.Messages != 2 || !inv.OldestDue.Equal(due) {
		t.Errorf("messages %d, oldest due %v, want 2 and %v", inv.Messages, inv.OldestDue, due)
	}

	if inv.HeldMessages != 1 || inv.HeldBytes != int64(len(body)) || !inv.OldestHeld.Equal(paused) {
		t.Errorf("held %d messages, %d bytes since %v (paused %v)", inv.HeldMessages, inv.HeldBytes, inv.OldestHeld, paused)
	}
}
