package clock

import (
	"testing"
	"time"
)

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func fired(t Timer) bool {
	select {
	case <-t.C():
		return true
	default:
		return false
	}
}

func TestManualFiresAtDeadlineNotBefore(t *testing.T) {
	m := NewManual(epoch)
	tm := m.NewTimer(10 * time.Second)

	m.Advance(10*time.Second - time.Nanosecond)

	if fired(tm) {
		t.Fatal("timer fired before its deadline")
	}

	m.Advance(time.Nanosecond)

	if !fired(tm) {
		t.Fatal("timer did not fire at its deadline")
	}

	if got := m.Now(); !got.Equal(epoch.Add(10 * time.Second)) {
		t.Fatalf("Now = %v", got)
	}

	if m.Waiters() != 0 {
		t.Fatalf("Waiters = %d after firing", m.Waiters())
	}
}

func TestManualStop(t *testing.T) {
	m := NewManual(epoch)
	tm := m.NewTimer(time.Second)

	if !tm.Stop() {
		t.Fatal("Stop on a pending timer returned false")
	}

	if tm.Stop() {
		t.Fatal("second Stop returned true")
	}

	m.Advance(time.Hour)

	if fired(tm) {
		t.Fatal("stopped timer fired")
	}
}

func TestManualNonPositiveFiresImmediately(t *testing.T) {
	m := NewManual(epoch)

	if !fired(m.NewTimer(0)) {
		t.Fatal("zero timer did not fire")
	}

	if m.NewTimer(-time.Second).Stop() {
		t.Fatal("Stop on a fired timer returned true")
	}
}

func TestManualBlockUntil(t *testing.T) {
	m := NewManual(epoch)
	done := make(chan struct{})

	go func() {
		m.BlockUntil(1)
		close(done)
	}()

	select {
	case <-done:
		t.Fatal("BlockUntil returned without a pending timer")
	case <-time.After(20 * time.Millisecond):
	}

	m.NewTimer(time.Second)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("BlockUntil did not return")
	}
}

func TestSystemClock(t *testing.T) {
	var c Clock = System{}

	tm := c.NewTimer(time.Millisecond)
	select {
	case <-tm.C():
	case <-time.After(5 * time.Second):
		t.Fatal("system timer did not fire")
	}

	if !c.NewTimer(time.Hour).Stop() {
		t.Fatal("Stop on a pending system timer returned false")
	}

	if c.Now().IsZero() {
		t.Fatal("zero time")
	}
}

func TestManualFiresInDeadlineOrder(t *testing.T) {
	m := NewManual(epoch)
	late := m.NewTimer(2 * time.Second)
	early := m.NewTimer(time.Second)

	m.Advance(3 * time.Second)

	a, b := <-early.C(), <-late.C()
	if !a.Equal(b) || m.Waiters() != 0 {
		t.Fatalf("fired at %v and %v, waiters %d", a, b, m.Waiters())
	}
}
