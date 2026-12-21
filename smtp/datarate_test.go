package smtp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// rateSession runs a session over a pipe with a minimum content rate and
// sends the content through write, returning the reply to the content
// and the server's error.
func rateSession(t *testing.T, h Handler, write func(c net.Conn), mutate ...func(*ServerConfig)) (string, error) {
	t.Helper()

	server, client := net.Pipe()
	defer client.Close()

	done := make(chan error, 1)

	go func() {
		cfg := testConfig()
		cfg.Now = time.Now
		cfg.MinDataRate, cfg.ProgressGrace = 100, 300*time.Millisecond

		for _, m := range mutate {
			m(&cfg)
		}

		done <- cfg.Serve(context.Background(), server, h)

		_ = server.Close()
	}()

	r := NewReader(client, 0)
	read := func() Reply {
		rp, err := r.ReadReply(ReplyOptions{})
		if err != nil {
			return Reply{}
		}

		return rp
	}

	if rp := read(); rp.Code != 220 {
		t.Fatalf("greeting %+v", rp)
	}

	for _, l := range []string{"EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA"} {
		if _, err := io.WriteString(client, l+"\r\n"); err != nil {
			t.Fatal(err)
		}

		if l == "EHLO c.test" {
			for rp := read(); rp.Code == 250 && len(rp.Lines) == 0; rp = read() {
			}

			continue
		}

		read()
	}

	go write(client)

	rp := read()

	_ = client.Close()

	return fmt.Sprintf("%d %s", rp.Code, strings.Join(rp.Lines, " ")), <-done
}

// TestMinDataRate: content slower than the minimum rate over the time
// the server waits for it is closed with 421 4.4.2 after the grace,
// although every single read makes progress; a fast sender passes, and
// a handler that pauses between reads is not counted against the client.
func TestMinDataRate(t *testing.T) {
	drip := func(c net.Conn) {
		for range 40 {
			if _, err := io.WriteString(c, "x"); err != nil {
				return
			}

			time.Sleep(50 * time.Millisecond)
		}
	}

	reply, err := rateSession(t, &recHandler{}, drip)
	if !errors.Is(err, ErrSlowData) || !strings.HasPrefix(reply, "421 4.4.2") {
		t.Fatalf("slow sender: %v %q", err, reply)
	}

	fast := func(c net.Conn) { _, _ = io.WriteString(c, strings.Repeat("line of content\r\n", 50)+".\r\n") }

	if reply, err := rateSession(t, &recHandler{}, fast); err != nil || !strings.HasPrefix(reply, "250") {
		t.Fatalf("fast sender: %v %q", err, reply)
	}

	// The handler reads one octet, then works for a second, twice: the
	// client sent everything at once and is not slow.
	pausing := &recHandler{data: func(r io.Reader) DataResult {
		b := make([]byte, 1)
		for range 2 {
			_, _ = r.Read(b)

			time.Sleep(time.Second)
		}

		_, _ = io.Copy(io.Discard, r)

		return DataResult{Replies: []Reply{{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"ok"}}}}
	}}

	if reply, err := rateSession(t, pausing, fast); err != nil || !strings.HasPrefix(reply, "250") {
		t.Fatalf("pausing handler: %v %q", err, reply)
	}
}

// TestSlowDataSessionEnd: when the session ends before the rate's
// allowance, the end is a session timeout, not slow content.
func TestSlowDataSessionEnd(t *testing.T) {
	drip := func(c net.Conn) {
		for range 60 {
			if _, err := io.WriteString(c, "x"); err != nil {
				return
			}

			time.Sleep(50 * time.Millisecond)
		}
	}

	_, err := rateSession(t, &recHandler{}, drip, func(c *ServerConfig) {
		c.ProgressGrace, c.SessionTimeout = 10*time.Second, time.Second
	})
	if err == nil || errors.Is(err, ErrSlowData) {
		t.Fatalf("session end reported as %v", err)
	}
}
