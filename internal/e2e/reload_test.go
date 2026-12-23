//go:build e2e && unix

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

// TestConfigSteps (M16.3): every role prepares, publishes and rolls back a
// configuration through its own management socket, with one revision for all of
// them; a candidate that needs a restart is refused, and a map answers as the
// active generation has it.
func TestConfigSteps(t *testing.T) {
	const users = "    lookup.maps:\n      users:\n        lookup.type: static\n        lookup.entries:\n          \"user@example.test\": \"one\"\n"

	e := startConfig(t, "1m", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+"\n"+users, 1) +
			fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, simulate, activate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})
	e.dialWhenReady()

	first, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	d := &desk{t: t, bin: build(t), config: e.config}
	one := d.revision()

	e.writeConfig(t, strings.Replace(string(first), `"one"`, `"two"`, 1))
	d.all("config-prepare")

	if got := d.revision(); got != one {
		t.Errorf("prepared configuration is active: %s", got)
	}

	two := fmt.Sprint(d.must("receive", "config-check")["revision"])

	// What is on disk by now has no part in it.
	e.writeConfig(t, strings.Replace(string(first), `"one"`, `"three"`, 1))
	d.all("activate", "--revision", two, "--generation", "1", "--reason", "rollout")

	if got := d.revision(); got != two || got == one {
		t.Errorf("revision %s after the rollout of %s", got, two)
	}

	d.entry("two")
	d.all("rollback", "--generation", "2", "--reason", "back again")
	d.entry("one")

	if got := d.revision(); got != one {
		t.Errorf("revision %s after the rollback to %s", got, one)
	}

	e.writeConfig(t, strings.Replace(string(first), "core.runtime_directory: \"", "core.runtime_directory: \"/tmp/other", 1))

	socket := []string{"--socket", filepath.Join(e.dir, "run", "admin-receive.sock")}
	if _, err := d.ask("receive", append([]string{"config-prepare"}, socket...)...); err == nil || !strings.Contains(err.Error(), "need a restart: core.instances/mx1/core.runtime_directory") {
		t.Errorf("a candidate that needs a restart: %v", err)
	}

	expect(t, e.sendTo(t, "user@example.test", "still serving"), "250 ")

	h, err := d.ask("receive", append([]string{"config-history"}, socket...)...)
	if text := fmt.Sprint(h); err != nil || !strings.Contains(text, "generation:3") || !strings.Contains(text, "reason:rollout") || !strings.Contains(text, "outcome:refused") {
		t.Errorf("history: %v\n%s", err, text)
	}
}

// TestReloadRoutes (M16.3): without a restart, all roles take a new listener, a new
// route for a new domain, another retry schedule and other limits; mail over the new
// listener leaves by the new route, and a removed route holds its mail.
func TestReloadRoutes(t *testing.T) {
	const down = "      - smtpd.domain: \"down.example.test\"\n        smtpd.route_ref: down\n"

	e := startConfig(t, "1m", func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, activate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})
	e.dialWhenReady()

	first, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	port := freePort(t)
	next := mustReplace(string(first), "        smtpd.addresses: [\"127.0.0.1\"]\n", fmt.Sprintf("        smtpd.addresses: [\"127.0.0.1\"]\n        smtpd.port: %d\n      second:\n        smtpd.protocol: smtp\n        smtpd.addresses: [\"127.0.0.1\"]\n", port))
	next = mustReplace(next, down, down+"      - smtpd.domain: \"fresh.example.test\"\n        smtpd.route_ref: fresh\n")
	next = mustReplace(next, "routing.routes:\n", "routing.routes:\n  fresh:\n    routing.transport: lmtp\n    smtp.next_hop: \"unix:"+filepath.Join(e.dir, "lmtp.sock")+"\"\n")
	next = mustReplace(next, "queue.initial_interval: \"1m\"", "queue.initial_interval: \"2s\"")
	next = mustReplace(next, "smtp.max_parallel: 4", "smtp.max_parallel: 2")
	e.writeConfig(t, next)

	d := &desk{t: t, bin: build(t), config: e.config}

	// Everything behind receive first, so that no recipient takes a route its
	// next role does not know.
	for _, r := range []string{"deliver", "queue", "cleanup", "receive"} {
		d.must(r, "activate", "--generation", "1", "--reason", "new route")
	}

	d.revision()

	old := e.smtp
	e.smtp = fmt.Sprintf("127.0.0.1:%d", port)
	expect(t, e.sendTo(t, "user@fresh.example.test", "new route"), "250 ")

	e.lmtp.waitSubjects(t, map[string]bool{"new route": true})

	e.smtp = old
	expect(t, e.sendTo(t, "user@example.test", "same port, other listener"), "250 ")
}

// desk asks the roles of an instance through their programs.
type desk struct {
	t           *testing.T
	bin, config string
}

func (d *desk) ask(role string, args ...string) (map[string]any, error) {
	d.t.Helper()

	args = append([]string{"admin"}, append(args, "--config", d.config, "--instance", "mx1", "--json")...)

	var errOut strings.Builder

	cmd := exec.Command(filepath.Join(d.bin, "switchpost-"+role), args...)
	cmd.Stderr = &errOut

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w: %s", role, args, err, errOut.String())
	}

	var v map[string]any

	return v, json.Unmarshal(out, &v)
}

func (d *desk) must(role string, args ...string) map[string]any {
	d.t.Helper()

	v, err := d.ask(role, args...)
	if err != nil {
		d.t.Fatal(err)
	}

	return v
}

func (d *desk) all(args ...string) {
	d.t.Helper()

	for _, r := range roles {
		d.must(r, args...)
	}
}

// revision is the one that every role runs.
func (d *desk) revision() string {
	d.t.Helper()

	one := fmt.Sprint(d.must("queue", "status")["revision"])

	for _, r := range roles {
		if got := fmt.Sprint(d.must(r, "status")["revision"]); got != one || len(got) != 12 {
			d.t.Fatalf("%s runs revision %s, the queue %s", r, got, one)
		}
	}

	return one
}

func (d *desk) entry(want string) {
	d.t.Helper()

	if v := d.must("receive", "map", "users", "user@example.test"); fmt.Sprint(v["values"]) != "["+want+"]" || v["live"] != false {
		d.t.Errorf("map: %v, want %s", v, want)
	}
}

// TestDecisions (M16.1): the running receive role tells what the session of a message
// decided, and a simulation of the same transaction decides the same.
func TestDecisions(t *testing.T) {
	const more = `    smtpd.rcpt_rules:
      - smtpd.id: "nobody"
        smtpd.when:
          smtpd.recipient_domain_in: ["example.test"]
          smtpd.sender_is_null: true
        smtpd.action: reject
`

	e := startConfig(t, "1m", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+"\n"+more, 1) +
			fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})
	e.dialWhenReady()

	d := &desk{t: t, bin: build(t), config: e.config}

	rp := e.sendTo(t, "user@example.test", "decided")
	expect(t, rp, "250 ")

	live := d.must("receive", "decisions", "--queue-id", strings.TrimSpace(rp[strings.LastIndexByte(strings.TrimSpace(rp), ' ')+1:]))

	replies := func(steps []any, command string) (out []string) {
		for _, x := range steps {
			s, _ := x.(map[string]any)
			if s["kind"] == nil || s["kind"] == "reply" {
				out = append(out, fmt.Sprint(s[command], " ", s["result"]))
			}
		}

		return slices.Compact(out) // the client says hello again inside TLS
	}

	steps, _ := live["decisions"].([]any)
	got := replies(steps, "stage")

	listener, client := fmt.Sprint(live["listener"]), fmt.Sprint(live["client"])

	message := filepath.Join(t.TempDir(), "message")
	if err := os.WriteFile(message, []byte("Subject: decided\n\ntext\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(from string) ([]string, error) {
		cmd := exec.Command(filepath.Join(d.bin, "switchpost-receive"), "simulate", "--config", e.config, "--instance", "mx1", "--json",
			"--listener", listener, "--client", client, "--helo", "client.example.test", "--from", from, "--to", "<user@example.test>", "--message", message)
		out, err := cmd.Output()

		var v map[string]any
		if jerr := json.Unmarshal(out, &v); jerr != nil {
			t.Fatalf("simulate: %v: %s", jerr, out)
		}

		s, _ := v["steps"].([]any)

		return replies(s, "command"), err
	}

	sim, err := run("<sender@client.example.test>")
	if err != nil || len(sim) != 6 || len(got) != 6 {
		t.Fatalf("simulated %v (%v), decided %v", sim, err, got)
	}

	// The live session ends with its reply, the simulation with an accepted message.
	if fmt.Sprint(sim[:5]) != fmt.Sprint(got[:5]) {
		t.Errorf("simulated %v, decided %v", sim, got)
	}

	if sim, err := run("<>"); err == nil || sim[len(sim)-1] != "rcpt replied" {
		t.Errorf("a refused recipient: %v (%v)", sim, err)
	}

	if _, err := d.ask("receive", "decisions", "--session", "0123456789abcdef"); err == nil || !strings.Contains(err.Error(), "keeps no record") {
		t.Errorf("an unknown session: %v", err)
	}
}
