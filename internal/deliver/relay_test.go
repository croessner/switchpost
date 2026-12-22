package deliver

import (
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestRelayGate: the limits hold per destination and in total, a waiting
// handoff takes a freed slot, and a full waiting list refuses at once.
func TestRelayGate(t *testing.T) {
	g := newRelayGate(config.Instance{GRPCMaxActive: 3, GRPCMaxPerEgress: 2, GRPCMaxWaiting: 1, GRPCWait: config.Duration(5 * time.Second)})

	take := func(host string) func() {
		t.Helper()

		free, ok := g.acquire(t.Context(), host)
		if !ok {
			t.Fatalf("%s: no slot", host)
		}

		return free
	}

	a := take("a")
	take("a")

	got := make(chan bool, 1)

	go func() {
		_, ok := g.acquire(t.Context(), "a")
		got <- ok
	}()

	for {
		g.mu.Lock()
		n := g.queued
		g.mu.Unlock()

		if n == 1 {
			break
		}

		time.Sleep(time.Millisecond)
	}

	// Another destination has room; the waiting list has none.
	b := take("b")

	if _, ok := g.acquire(t.Context(), "a"); ok {
		t.Error("a slot beyond the waiting list")
	}

	b()
	b()
	a()

	if !<-got {
		t.Error("the waiting handoff got no slot")
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.active != 2 || g.hosts["a"] != 2 || g.hosts["b"] != 0 || g.queued != 0 {
		t.Errorf("active %d, hosts %v, waiting %d", g.active, g.hosts, g.queued)
	}
}
