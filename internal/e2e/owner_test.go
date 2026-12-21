//go:build e2e && unix

package e2e

import (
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
