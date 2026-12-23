//go:build e2e && unix

package e2e

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// secondInstance writes a configuration for a second instance on the same
// store (the same spool or PostgreSQL namespace) with its own runtime
// directory, listener port, staging directory and metrics file.
func (e *env) secondInstance(t *testing.T) string {
	t.Helper()

	b, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	_, port, _ := net.SplitHostPort(e.smtp)
	cfg := strings.NewReplacer(
		e.dir+"/run\"", e.dir+"/run2\"",
		e.dir+"/staging\"", e.dir+"/staging2\"",
		"queue.prom", "queue2.prom",
		"smtpd.port: "+port, fmt.Sprintf("smtpd.port: %d", freePort(t)),
	).Replace(string(b))

	path := filepath.Join(e.dir, "switchpost2.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// No two queue processes own one store at once, also when the first is
// frozen rather than dead (M2.2 W5). File store: a second
// queue on the same spool is refused while the first is stopped.
// PostgreSQL: once the frozen owner's sessions are gone a second instance
// takes over with a new epoch; the old process, resumed, stops instead of
// writing, its receive accepts nothing, and the message queued before the
// takeover is delivered once by the new owner.
func TestNoTwoActiveOwners(t *testing.T) {
	e := start(t)
	bin := build(t)
	second := e.secondInstance(t)
	e.alt = map[string]string{"queue2": second, "deliver2": second}

	e.kill("deliver")

	queued(t, e, []string{"user@example.test"}, message)
	e.signal("queue", syscall.SIGSTOP)

	if e.store.pg == nil {
		secondSpoolOwnerRefused(t, e, bin)

		return
	}

	c := e.store.conn(t, context.Background())
	defer c.Close(context.Background())

	begin := time.Now()

	if _, err := c.Exec(context.Background(), "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'switchpost-queue'"); err != nil {
		t.Fatal(err)
	}

	e.run(bin, "queue2")

	path := filepath.Join(e.dir, "run2", "queue-deliver.sock")

	waitFor(t, "the new owner's socket", func() bool {
		conn, err := net.Dial("unix", path)
		if err == nil {
			_ = conn.Close()
		}

		return err == nil
	})

	took := time.Since(begin).Round(100 * time.Millisecond)
	t.Logf("new owner serving after %s", took)
	e.note("ledger", fmt.Sprintf("new owner serving %s after the frozen owner's sessions ended", took))

	e.signal("queue", syscall.SIGCONT)
	e.died("queue")

	cl := e.dial()
	expect(t, cl.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, cl.cmd("RCPT TO:<user@example.test>"), "250 ")

	if got := cl.cmd("DATA"); strings.HasPrefix(got, "354") {
		if got = cl.cmd("Subject: after takeover\r\n\r\nsynthetic\r\n."); strings.HasPrefix(got, "250") {
			t.Fatalf("old instance accepted mail after the takeover: %q", got)
		}
	}

	e.run(bin, "deliver2")
	e.lmtp.wait(t, 1)
	time.Sleep(3 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("deliveries after the takeover: %d", n)
	}

	e.note("ledger", "old owner stopped after resuming; queued message delivered once by the new owner")
}

// secondSpoolOwnerRefused is the file store's half of TestNoTwoActiveOwners.
func secondSpoolOwnerRefused(t *testing.T, e *env, bin string) {
	t.Helper()

	e.run(bin, "queue2")

	done := make(chan error, 1)

	go func() { done <- e.procs["queue2"].Wait() }()

	select {
	case err := <-done:
		delete(e.procs, "queue2")

		if err == nil || !e.logHas("queue2", "store is locked by another process") {
			t.Fatalf("second queue: %v, not refused for the lock", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("second queue started on a spool owned by a stopped queue")
	}

	e.note("ledger", "second queue on the same spool refused while the first is stopped")
	e.signal("queue", syscall.SIGCONT)
	e.restart("deliver")
	e.lmtp.wait(t, 1)
}

// TestSharedManagers (M15.2): two instances with a queue manager each serve one
// PostgreSQL queue. Both accept and deliver; one manager is killed and the other
// frozen for a while under load, and nothing accepted is lost. A recipient is sent
// again only where a manager died between its handoff and the recorded result.
func TestSharedManagers(t *testing.T) {
	if os.Getenv("SWITCHPOST_PG_SOCKET") == "" {
		t.Skip("several managers need the PostgreSQL store: contrib/pgtest/run.sh")
	}

	e := startConfig(t, "1s", func(cfg, _ string) string {
		cfg = strings.Replace(cfg, "    queue.store:\n", "    queue.lease:\n      queue.duration: 15s\n      queue.renew_interval: 5s\n    queue.store:\n      queue.shared: true\n", 1)

		return cfg
	})
	bin := build(t)
	second := e.secondInstance(t)
	e.alt = map[string]string{}

	for _, r := range []string{"queue2", "cleanup2", "deliver2", "receive2"} {
		e.alt[r] = second
	}

	hosts := []string{e.smtp, e.runSecond(t, bin, second)}
	accepted := map[string]bool{}

	for i := range 60 {
		switch i {
		case 15:
			e.kill("queue")
		case 25:
			e.restart("queue")
		case 35:
			e.signal("queue2", syscall.SIGSTOP)
		case 45:
			e.signal("queue2", syscall.SIGCONT)
		}

		// A frozen manager's own receiver would only wait.
		if host := hosts[i%2]; i < 35 || i >= 45 || host == hosts[0] {
			if subject := fmt.Sprintf("shared-%02d", i); submit(t, host, subject) {
				accepted[subject] = true
			}
		}
	}

	if len(accepted) < 35 {
		t.Fatalf("only %d messages accepted", len(accepted))
	}

	e.lmtp.waitSubjects(t, accepted)

	// Four deliveries at a time per instance may lose their manager.
	n, twice := e.lmtp.subjects()
	if twice > 8 {
		t.Errorf("%d messages sent again", twice)
	}

	e.note("ledger", fmt.Sprintf("shared managers: %d accepted, %d delivered, %d sent again after a manager died", len(accepted), len(n), twice))
	t.Logf("%d accepted, %d delivered, %d again", len(accepted), len(n), twice)
}

func dials(path string) bool {
	c, err := net.Dial("unix", path)
	if err == nil {
		_ = c.Close()
	}

	return err == nil
}

// runSecond starts the second instance's roles and returns its SMTP address.
func (e *env) runSecond(t *testing.T, bin, second string) string {
	t.Helper()

	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}

	_, port, _ := strings.Cut(string(b), "smtpd.port: ")
	port, _, _ = strings.Cut(port, "\n")

	e.run(bin, "queue2")
	waitFor(t, "the second manager", func() bool { return dials(filepath.Join(e.dir, "run2", "queue-deliver.sock")) })

	for _, r := range []string{"cleanup2", "deliver2", "receive2"} {
		e.run(bin, r)
	}

	host := "127.0.0.1:" + port

	waitFor(t, "the second receiver", func() bool {
		c, err := net.Dial("tcp", host)
		if err == nil {
			_ = c.Close()
		}

		return err == nil
	})

	return host
}

// submit sends one message and reports whether it was accepted; a receiver whose
// manager is gone may refuse or close at any step.
func submit(t *testing.T, host, subject string) bool {
	t.Helper()

	conn, err := net.Dial("tcp", host)
	if err != nil {
		return false
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	c := &client{t: t, c: conn, r: bufio.NewReader(conn)}

	try := func(l string) string {
		_, _ = conn.Write([]byte(l + "\r\n"))

		return c.reply()
	}

	_ = c.reply()

	for _, l := range []string{"EHLO client.example.test", "MAIL FROM:<sender@example.org>", "RCPT TO:<user@example.test>", "DATA"} {
		if r := try(l); r == "" || r[0] > '3' {
			return false
		}
	}

	return strings.HasPrefix(try("Subject: "+subject+"\r\n\r\nsynthetic\r\n."), "250 ")
}

// subjects counts the messages a peer took by their subject, and those it took
// more than once.
func (p *peer) subjects() (map[string]int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	n, twice := map[string]int{}, 0

	for _, d := range p.messages {
		_, s, _ := strings.Cut(d.data, "Subject: ")
		s, _, _ = strings.Cut(s, "\r\n")

		if n[s]++; n[s] > 1 {
			twice++
		}
	}

	return n, twice
}

// waitSubjects waits until the peer took every message of want.
func (p *peer) waitSubjects(t *testing.T, want map[string]bool) {
	t.Helper()

	for end := time.Now().Add(90 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		missing := 0

		n, _ := p.subjects()
		for s := range want {
			if n[s] == 0 {
				missing++
			}
		}

		if missing == 0 {
			break
		}

		if time.Now().After(end) {
			t.Fatalf("%d of %d accepted messages were not delivered", missing, len(want))
		}
	}
}
