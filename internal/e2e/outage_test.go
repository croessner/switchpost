//go:build e2e && unix

package e2e

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// metricsHas waits until the queue's metrics file shows every line.
func (e *env) metricsHas(t *testing.T, lines ...string) {
	t.Helper()

	var b []byte

	for range 300 {
		b, _ = os.ReadFile(filepath.Join(e.dir, "metrics", "queue.prom"))

		ok := true

		for _, l := range lines {
			if !bytes.Contains(b, []byte(l)) {
				ok = false
			}
		}

		if ok {
			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("metrics lack %q:\n%s", lines, b)
}

// A route whose endpoint refuses connections is paused after three
// failures while an unrelated route keeps delivering; once the endpoint
// answers, one probe reopens it and the waiting mail goes out once each
// (ARCHITECTURE "Target outage control", milestone M2.4).
func TestPausedEndpoint(t *testing.T) {
	e := start(t)
	c := e.dialWhenReady()

	for range 3 {
		expect(t, send(t, c, "sender@example.org", []string{"a@down.example.test"}, message), "250 2.0.0")
	}

	e.metricsHas(t, `switchpost_queue_target_pauses_total{route="down"} 1`)

	// The unrelated route delivers during the pause, and a fourth message
	// for the paused route waits without an attempt.
	expect(t, send(t, c, "sender@example.org", []string{"far@relay.example.test"}, message), "250 2.0.0")
	e.relay.wait(t, 1)
	expect(t, send(t, c, "sender@example.org", []string{"b@down.example.test"}, message), "250 2.0.0")

	time.Sleep(time.Second)

	if n := len(e.logLines("queue", "recipient outcome")); n != 4 {
		t.Fatalf("outcomes during the pause: %d, want 3 failures and 1 relay", n)
	}

	// The endpoint comes back. After the pause (15s) the fourth message,
	// new and due, is the probe; it reopens the route and the deferred
	// three follow at their first retry (1m).
	down := &peer{note: func(l string) { e.note("down", l) }}
	down.listen(t, "tcp", e.down)

	got := down.waitFor(t, 4, 2*time.Minute)

	e.metricsHas(t, `switchpost_queue_target_probes_total{route="down",result="success"} 1`,
		`switchpost_queue_target_pauses_total{route="down"} 1`)

	if got[0].to[0] != "b@down.example.test" {
		t.Fatalf("first delivery after the pause: %v", got[0].to)
	}

	time.Sleep(2 * time.Second)

	if n := down.count(); n != 4 || len(got) != 4 {
		t.Fatalf("deliveries to the recovered endpoint: %d", n)
	}
}

// waitFor is wait with a longer limit.
func (p *peer) waitFor(t *testing.T, n int, d time.Duration) []delivery {
	t.Helper()

	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if p.count() >= n {
			p.mu.Lock()
			defer p.mu.Unlock()

			return append([]delivery(nil), p.messages...)
		}
	}

	t.Fatalf("peer received fewer than %d messages in %s", n, d)

	return nil
}

// Admission and dispatch saturate independently (milestone M2.4): with
// every delivery slot held by a peer that keeps its final replies,
// acceptance goes on; with receive at its connection limit, delivery
// drains. Both recover.
func TestSaturationIndependent(t *testing.T) {
	e := start(t)
	release := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.hold = release
	e.relay.mu.Unlock()

	c := e.dialWhenReady()

	// Dispatch saturated: smtp.max_parallel is 4 and six messages wait.
	for range 6 {
		expect(t, send(t, c, "sender@example.org", []string{"far@relay.example.test"}, message), "250 2.0.0")
	}

	eventually(t, "four deliveries in flight", func() bool { return e.relay.count() >= 4 })

	for range 10 {
		begin := time.Now()

		expect(t, send(t, c, "sender@example.org", []string{"user@example.test"}, message), "250 2.0.0")

		if d := time.Since(begin); d > 5*time.Second {
			t.Fatalf("acceptance waited %s on saturated delivery", d)
		}
	}

	// Admission saturated: receive at smtpd.max_connections (40) refuses
	// the next client while delivery drains once the peer replies.
	conns := []*client{c}
	for len(conns) < 40 {
		conns = append(conns, e.dial())
	}

	extra, err := net.Dial("tcp", e.smtp)
	if err != nil {
		t.Fatal(err)
	}

	defer extra.Close()

	_ = extra.SetDeadline(time.Now().Add(10 * time.Second))

	line, _ := bufio.NewReader(extra).ReadString('\n')
	if !strings.HasPrefix(line, "421 ") {
		t.Fatalf("over the connection limit: %q", line)
	}

	close(release)
	e.relay.waitFor(t, 6, time.Minute)
	e.lmtp.waitFor(t, 10, time.Minute)

	for _, cl := range conns {
		cl.write("QUIT")
	}

	// Admission recovers below the limit.
	eventually(t, "a new client admitted", func() bool {
		cn, err := net.Dial("tcp", e.smtp)
		if err != nil {
			return false
		}

		defer cn.Close()

		_ = cn.SetDeadline(time.Now().Add(5 * time.Second))
		l, _ := bufio.NewReader(cn).ReadString('\n')

		return strings.HasPrefix(l, "220 ")
	})
}
