//go:build e2e && unix

package e2e

import (
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// sendTo offers one synthetic message to rcpt and returns the reply to
// its end of data.
func (e *env) sendTo(t *testing.T, rcpt, subject string) string {
	t.Helper()

	c := e.dial()
	defer func() { _ = c.c.Close() }()

	expect(t, c.cmd("EHLO client.example.test"), "250")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<"+rcpt+">"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	return c.cmd("Subject: " + subject + "\r\n\r\nsynthetic body\r\n.")
}

// hup sends SIGHUP to role and waits for the n-th log line want.
func (e *env) hup(t *testing.T, role, want string, n int) {
	t.Helper()

	if err := e.procs[role].Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}

	waitFor(t, want, func() bool { return len(e.logLines(role, want)) >= n })
}

func (e *env) writeConfig(t *testing.T, cfg string) {
	t.Helper()

	// In one step: a role may still read the file for an earlier SIGHUP.
	next := e.config + ".next"
	if err := os.WriteFile(next, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Rename(next, e.config); err != nil {
		t.Fatal(err)
	}
}

// TestCleanupReload (M3.6 WP-1, ARCHITECTURE "Confirmed reload
// contract"): SIGHUP gives cleanup a new before_queue list for the next
// message; a candidate that does not load, or that changes a restart-class
// value, is refused and the active generation keeps serving.
func TestCleanupReload(t *testing.T) {
	e := start(t)

	send := func(subject string) string { return e.sendTo(t, "user@example.test", subject) }

	expect(t, send("before"), "250 ")

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	write := func(cfg string) { e.writeConfig(t, cfg) }
	hup := func(want string, n int) { e.hup(t, "cleanup", want, n) }

	staging := "    cleanup.staging:\n"
	rule := "    cleanup.before_queue_rules:\n      - cleanup.action: reject\n" + staging

	write(strings.Replace(string(orig), staging, rule, 1))
	hup("reload activated", 1)

	expect(t, send("after"), "550 ")

	// A file that does not parse keeps generation 2.
	write("core: [")
	hup("reload refused, keeping the active generation", 1)
	expect(t, send("broken"), "550 ")

	// A restart-class value is refused with its path.
	write(strings.Replace(string(orig), staging, "    cleanup.max_parallel: 3\n"+staging, 1))
	hup("reload refused, keeping the active generation", 2)

	if r := e.logLines("cleanup", "reload refused, keeping the active generation"); !strings.Contains(r[1]["error"].(string), "cleanup.max_parallel") {
		t.Fatalf("refusal: %v", r[1])
	}

	expect(t, send("restart"), "550 ")

	// Back to the original list: the next message passes again.
	write(string(orig))
	hup("reload activated", 2)
	expect(t, send("restored"), "250 ")
}

// TestDeliverReload (M3.6 WP-1): SIGHUP moves deliver's next attempt to a
// changed fixed next hop; a route change the queue also holds is refused
// and the active generation keeps delivering.
func TestDeliverReload(t *testing.T) {
	e := start(t)

	expect(t, e.sendTo(t, "far@relay.example.test", "one"), "250 ")
	e.relay.wait(t, 1)

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	hop := regexp.MustCompile(`(?m)^  (relay|mx):\n    routing.transport: smtp\n    smtp.next_hop: "([^"]+)"`)
	hops := map[string]string{}

	for _, m := range hop.FindAllStringSubmatch(string(orig), -1) {
		hops[m[1]] = m[2]
	}

	if hops["relay"] == "" || hops["mx"] == "" {
		t.Fatalf("routes %v", hops)
	}

	relay := "  relay:\n    routing.transport: smtp\n    smtp.next_hop: \"" + hops["relay"] + "\""
	moved := strings.Replace(string(orig), relay, "  relay:\n    routing.transport: smtp\n    smtp.next_hop: \""+hops["mx"]+"\"", 1)

	e.writeConfig(t, moved)
	e.hup(t, "deliver", "reload activated", 1)

	expect(t, e.sendTo(t, "far@relay.example.test", "two"), "250 ")

	if d := e.mx.wait(t, 1); len(d[0].to) != 1 || d[0].to[0] != "far@relay.example.test" {
		t.Fatalf("moved route delivered %+v", d)
	}

	// final delivery is shared with the queue: refused, the moved hop stays.
	e.writeConfig(t, strings.Replace(moved, "  relay:\n    routing.transport: smtp\n", "  relay:\n    routing.transport: smtp\n    smtp.final_delivery: true\n", 1))
	e.hup(t, "deliver", "reload refused, keeping the active generation", 1)

	if r := e.logLines("deliver", "reload refused, keeping the active generation"); !strings.Contains(r[0]["error"].(string), "routing.routes.relay") {
		t.Fatalf("refusal: %v", r[0])
	}

	expect(t, e.sendTo(t, "far@relay.example.test", "three"), "250 ")
	e.mx.wait(t, 2)

	if n := e.relay.count(); n != 1 {
		t.Fatalf("old hop received %d", n)
	}

	// The queue reloads too (M4.5 WP-1). It refuses the final delivery
	// change, which shapes its leases, and accepts the moved next hop,
	// which it does not hold, so a reload sent to every role keeps it
	// serving.
	e.hup(t, "queue", "reload refused, keeping the active generation", 1)

	if r := e.logLines("queue", "reload refused, keeping the active generation"); !strings.Contains(r[0]["error"].(string), "routing.routes (final delivery)") {
		t.Fatalf("queue refusal: %v", r[0])
	}

	e.writeConfig(t, moved)
	e.hup(t, "queue", "reload activated", 1)
	expect(t, e.sendTo(t, "far@relay.example.test", "four"), "250 ")
	e.mx.wait(t, 3)
}

// TestQueueReload (M4.5 WP-1): SIGHUP gives the queue manager a new report
// template for the next report; a file that does not load, or a change
// the role builds only at start, is refused with its path and the active
// values stay.
func TestQueueReload(t *testing.T) {
	e := start(t)

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "550 5.1.1 no such user" }
	e.relay.mu.Unlock()

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	host := `    core.hostname: "mx.example.test"` + "\n"
	templated := strings.Replace(string(orig), host, host+"    dsn.template_ref: kunde\n", 1) +
		"dsn.templates:\n  kunde:\n    dsn.failure:\n      dsn.subject: \"Zustellung fehlgeschlagen\"\n      dsn.body: \"Abgelehnt ({status_code}).\"\n"

	e.writeConfig(t, templated)
	e.hup(t, "queue", "reload activated", 1)

	reply := send(t, e.dial(), "sender@example.test", []string{"gone@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")

	if d := e.lmtp.wait(t, 1)[0]; !strings.Contains(d.data, "Subject: Zustellung fehlgeschlagen\r\n") {
		t.Fatalf("report after reload:\n%s", d.data)
	}

	e.writeConfig(t, "core: [")
	e.hup(t, "queue", "reload refused, keeping the active generation", 1)

	// The retry policy is built at start: refused with its name.
	e.writeConfig(t, strings.Replace(templated, "    queue.retry:\n", "    queue.retry:\n      queue.max_attempts: 7\n", 1))
	e.hup(t, "queue", "reload refused, keeping the active generation", 2)

	if r := e.logLines("queue", "reload refused, keeping the active generation"); !strings.Contains(r[1]["error"].(string), "queue.retry") {
		t.Fatalf("refusal: %v", r[1])
	}

	reply = send(t, e.dial(), "sender@example.test", []string{"gone2@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")

	if d := e.lmtp.wait(t, 2)[1]; !strings.Contains(d.data, "Subject: Zustellung fehlgeschlagen\r\n") {
		t.Fatalf("report after refusals:\n%s", d.data)
	}
}
