//go:build e2e && unix

package e2e

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestDiskFull (release gate 6, ARCHITECTURE "saturate ... disk and
// verify independent delivery capacity"): tenant A keeps its staging
// and spool on a small file system of its own (SWITCHPOST_E2E_FULL_FS,
// a tmpfs in contrib/e2e/run.sh), which is filled up. A then accepts
// nothing for good: every reply is temporary. Tenant B on the same host
// keeps accepting and delivering. Once space returns, A accepts again
// and its message queued before delivers once.
func TestDiskFull(t *testing.T) {
	fs := os.Getenv("SWITCHPOST_E2E_FULL_FS")
	if fs == "" {
		t.Skip("SWITCHPOST_E2E_FULL_FS names a small file system of its own; contrib/e2e/run.sh provides one")
	}

	small := func(cfg, dir string) string {
		cfg = strings.Replace(cfg, dir+"/spool", fs+"/spool", 1)

		return strings.Replace(cfg, dir+"/staging", fs+"/staging", 1)
	}

	a := startConfig(t, "1s", small)
	b := startConfig(t, "1s", nil)

	var refuse atomic.Bool

	refuse.Store(true)

	a.relay.mu.Lock()
	a.relay.rcpt = func(string) string {
		if refuse.Load() {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	a.relay.mu.Unlock()

	expect(t, send(t, a.dial(), "sender@example.test", []string{"ben@example.org"}, "Subject: before\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	filler := filepath.Join(fs, "filler")

	fill(t, filler)

	for i := range 3 {
		c := a.dial()

		reply := c.cmd("MAIL FROM:<sender@example.test>")
		if strings.HasPrefix(reply, "250") {
			reply = c.cmd("RCPT TO:<ben@example.org>")
		}

		if strings.HasPrefix(reply, "250") {
			reply = c.cmd("DATA")
		}

		if strings.HasPrefix(reply, "354") {
			reply = c.cmd("Subject: full " + string(rune('a'+i)) + "\r\n\r\nsynthetic body\r\n.")
		}

		if !strings.HasPrefix(reply, "4") {
			t.Fatalf("tenant A with a full disk answered %q", reply)
		}

		t.Logf("tenant A with a full disk: %q", reply)
	}

	expect(t, send(t, b.dial(), "sender@example.test", []string{"ben@example.org"}, "Subject: tenant B\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	if got := b.relay.wait(t, 1); !strings.Contains(got[0].data, "tenant B") {
		t.Fatalf("tenant B delivery: %s", got[0].data)
	}

	if err := os.Remove(filler); err != nil {
		t.Fatal(err)
	}

	refuse.Store(false)

	eventually(t, "tenant A accepts again", func() bool {
		return a.accepts("Subject: after\r\n\r\nsynthetic body\r\n")
	})

	got := a.relay.waitFor(t, 2, time.Minute)
	if !strings.Contains(got[0].data+got[1].data, "before") {
		t.Fatalf("tenant A lost its queued message: %d deliveries", len(got))
	}

	time.Sleep(3 * time.Second)

	if n := a.relay.count(); n != 2 {
		t.Fatalf("tenant A deliveries: %d", n)
	}
}

// fill writes path until its file system is full.
func fill(t *testing.T, path string) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	chunk := make([]byte, 64<<10)

	for {
		if _, err := f.Write(chunk); err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				// Small writes may still fit; fill those too.
				for _, err := f.Write(chunk[:512]); err == nil; _, err = f.Write(chunk[:512]) {
				}

				return
			}

			t.Fatal(err)
		}
	}
}

// trySend runs one transaction and returns the first reply that is not
// positive, or the final one.
func trySend(c *client, content string) string {
	for _, cmd := range []string{"MAIL FROM:<sender@example.test>", "RCPT TO:<ben@example.org>", "DATA"} {
		if r := c.cmd(cmd); !strings.HasPrefix(r, "250") && !strings.HasPrefix(r, "354") {
			return r
		}
	}

	return c.cmd(content + ".")
}

// accepts reports whether the instance greets and takes a message: while its
// resources come back, a connection may still end without a greeting.
func (e *env) accepts(content string) bool {
	probe, err := net.DialTimeout("tcp", e.smtp, 2*time.Second)
	if err != nil {
		return false
	}

	_ = probe.SetDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(probe).ReadString('\n')
	_ = probe.Close()

	if !strings.HasPrefix(line, "220 ") {
		return false
	}

	c := e.dial()
	defer c.write("QUIT")

	return strings.HasPrefix(trySend(c, content), "250 ")
}

// TestFDExhaustion (release gate 6): tenant A's receive runs out of file
// descriptors under a connection flood (a low open file limit). It
// keeps running and answers nothing positive it cannot keep; A's
// deliver, a process of its own, still delivers A's queued message, and
// tenant B accepts and delivers. Once the flood ends, A accepts again.
func TestFDExhaustion(t *testing.T) {
	a := startConfig(t, "1s", nil)
	b := startConfig(t, "1s", nil)

	var refuse atomic.Bool

	refuse.Store(true)

	a.relay.mu.Lock()
	a.relay.rcpt = func(string) string {
		if refuse.Load() {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	a.relay.mu.Unlock()

	expect(t, send(t, a.dial(), "sender@example.test", []string{"ben@example.org"}, "Subject: before\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	// Restart A's receive with a low open file limit.
	if _, err := a.stop("receive"); err != nil {
		t.Fatal(err)
	}

	a.nofile = map[string]int{"receive": fdLimit}
	a.restart("receive")

	eventually(t, "tenant A's receive is ready again", func() bool { return len(a.logLines("receive", "receive role ready")) == 2 })

	var flood []net.Conn

	defer func() {
		for _, c := range flood {
			_ = c.Close()
		}
	}()

	for range 2 * fdLimit {
		c, err := net.DialTimeout("tcp", a.smtp, 2*time.Second)
		if err != nil {
			break
		}

		flood = append(flood, c)
	}

	eventually(t, "tenant A's receive runs out of descriptors", func() bool {
		return len(a.logLines("receive", "accept failed")) > 0
	})

	refuse.Store(false)

	if got := a.relay.waitFor(t, 1, time.Minute); !strings.Contains(got[0].data, "before") {
		t.Fatalf("tenant A's queued message: %s", got[0].data)
	}

	expect(t, send(t, b.dial(), "sender@example.test", []string{"ben@example.org"}, "Subject: tenant B\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	if got := b.relay.wait(t, 1); !strings.Contains(got[0].data, "tenant B") {
		t.Fatalf("tenant B delivery: %s", got[0].data)
	}

	if a.procs["receive"].ProcessState != nil {
		t.Fatal("tenant A's receive ended")
	}

	for _, c := range flood {
		_ = c.Close()
	}

	flood = nil

	eventually(t, "tenant A accepts again", func() bool {
		return a.accepts("Subject: after\r\n\r\nsynthetic body\r\n")
	})

	if got := a.relay.waitFor(t, 2, time.Minute); len(got) != 2 {
		t.Fatalf("tenant A deliveries: %d", len(got))
	}
}

// fdLimit is the open file limit of the flooded receive: enough to start
// and serve, fewer than its connection limit.
const fdLimit = 32

// TestCPUSaturation (release gate 6): busy processes take every CPU of
// the host while both tenants accept and deliver; each message reaches
// its relay within the bound, so a tenant spinning its CPUs does not
// stop another's delivery. Without CPU quotas (systemd CPUQuota per
// role) the bound is the scheduler's fairness, which this measures.
func TestCPUSaturation(t *testing.T) {
	a := startConfig(t, "1s", nil)
	b := startConfig(t, "1s", nil)

	for range 2 * runtime.NumCPU() {
		hog := exec.Command("/bin/sh", "-c", "while :; do :; done")
		if err := hog.Start(); err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = hog.Process.Kill(); _ = hog.Wait() })
	}

	const n, bound = 10, 30 * time.Second

	var worst time.Duration

	for i := range n {
		for _, e := range []*env{a, b} {
			start := time.Now()

			expect(t, send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, fmt.Sprintf("Subject: busy %d\r\n\r\nsynthetic body\r\n", i)), "250 2.0.0 Queued as ")
			e.relay.waitFor(t, i+1, bound)

			worst = max(worst, time.Since(start))
		}
	}

	t.Logf("slowest acceptance and delivery with every CPU busy: %v", worst)

	if worst > bound {
		t.Fatalf("slowest delivery %v", worst)
	}
}
