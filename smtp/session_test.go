package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// linePeer is an independent peer on loopback for any number of
// connections: answer gives the reply to a command, "" closes.
type linePeer struct {
	answer func(conn, n int, line string) string

	mu    sync.Mutex
	lines [][]string // the commands per connection
	conns []net.Conn
}

func (p *linePeer) serve(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for k := 0; ; k++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			p.mu.Lock()
			p.lines, p.conns = append(p.lines, nil), append(p.conns, c)
			p.mu.Unlock()

			go p.talk(c, k)
		}
	}()

	return ln.Addr().String()
}

func (p *linePeer) talk(c net.Conn, k int) {
	defer func() { _ = c.Close() }()

	_, _ = c.Write([]byte("220 peer.test\r\n"))
	r := bufio.NewReader(c)

	for n := 0; ; n++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}

		line = strings.TrimRight(line, "\r\n")

		p.mu.Lock()
		p.lines[k] = append(p.lines[k], line)
		p.mu.Unlock()

		out := p.answer(k, n, line)
		if out == "" {
			return
		}

		_, _ = c.Write([]byte(out))

		if strings.HasPrefix(out, "354") {
			skipContent(r)

			_, _ = c.Write([]byte("250 2.0.0 queued\r\n"))
		}
	}
}

func (p *linePeer) seen(k int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.lines[k])
}

// polite answers every command as a plain server does.
func polite(_, _ int, line string) string {
	switch {
	case strings.HasPrefix(line, "EHLO"):
		return "250-peer.test\r\n250 LIMITS MAILMAX=3\r\n"
	case line == "DATA":
		return "354 go\r\n"
	case line == "QUIT":
		return "221 bye\r\n"
	}

	return "250 ok\r\n"
}

func openSession(t *testing.T, addr string) *Session {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	return ClientConfig{LocalName: "out.example.test", ResetTimeout: 2 * time.Second}.NewSession(c)
}

// TestSessionReuse (M11.2): one connection carries transactions up to the
// peer's MAILMAX, refused ones included, with one greeting and hello and an
// RSET before each further one; QUIT ends it.
func TestSessionReuse(t *testing.T) {
	p := &linePeer{answer: func(k, n int, line string) string {
		if line == "MAIL FROM:<bad@x.test>" {
			return "550 no\r\n"
		}

		return polite(k, n, line)
	}}

	s := openSession(t, p.serve(t))
	if s.Reusable() || s.Reset(t.Context()) == nil {
		t.Error("a new session is not open yet")
	}

	hellos := 0
	hooks := Hooks{Hello: func([]string, bool) error {
		hellos++

		return nil
	}}

	for i, from := range []string{"a@x.test", "bad@x.test", "c@x.test"} {
		if i > 0 {
			if err := s.Reset(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		res := s.Send(t.Context(), envelope(from, "b@y.test"), strings.NewReader("x\r\n"), hooks)
		if want := map[bool]string{true: "permanent@mail", false: "accepted@final"}[i == 1]; outcomes(res) != want {
			t.Fatalf("%s: %s %v", from, outcomes(res), res.Err)
		}

		if s.Reusable() != (i < 2) || s.Mails() != i+1 {
			t.Fatalf("after %d: reusable %v, %d mails", i+1, s.Reusable(), s.Mails())
		}
	}

	if err := s.Reset(t.Context()); !errors.Is(err, ErrStaleSession) {
		t.Errorf("beyond MAILMAX: %v", err)
	}

	s.Quit(t.Context())

	want := "EHLO out.example.test|MAIL FROM:<a@x.test>|RCPT TO:<b@y.test>|DATA|RSET|MAIL FROM:<bad@x.test>|RSET|MAIL FROM:<c@x.test>|RCPT TO:<b@y.test>|DATA|QUIT"
	if got := strings.Join(p.seen(0), "|"); got != want || hellos != 3 {
		t.Errorf("%d hello hooks, commands %s", hellos, got)
	}
}

// TestSessionStale: a connection that ended, spoke unasked, announced its
// end or fails RSET takes no further transaction, and none was begun on it.
func TestSessionStale(t *testing.T) {
	for name, tc := range map[string]struct {
		answer   func(k, n int, line string) string
		between  func(net.Conn)
		reusable bool
	}{
		"closed":      {polite, func(c net.Conn) { _ = c.Close() }, true},
		"stray reply": {polite, func(c net.Conn) { _, _ = c.Write([]byte("250 again\r\n")) }, true},
		"two replies to RSET": {func(k, n int, line string) string {
			if line == "RSET" {
				return "250 ok\r\n250 again\r\n"
			}

			return polite(k, n, line)
		}, nil, true},
		"RSET refused": {func(k, n int, line string) string {
			if line == "RSET" {
				return "502 no\r\n"
			}

			return polite(k, n, line)
		}, nil, true},
		"421 at RCPT": {func(k, n int, line string) string {
			if strings.HasPrefix(line, "RCPT") {
				return "421 busy\r\n"
			}

			return polite(k, n, line)
		}, nil, false},
		"DATA lost": {func(k, n int, line string) string {
			if line == "DATA" {
				return ""
			}

			return polite(k, n, line)
		}, nil, false},
	} {
		p := &linePeer{answer: tc.answer}
		s := openSession(t, p.serve(t))
		s.Send(t.Context(), envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), Hooks{})

		if s.Reusable() != tc.reusable {
			t.Errorf("%s: reusable %v", name, s.Reusable())
		}

		if tc.between != nil {
			tc.between(p.conns[0])
			time.Sleep(50 * time.Millisecond)
		}

		if err := s.Reset(t.Context()); !errors.Is(err, ErrStaleSession) || s.Reusable() {
			t.Errorf("%s: %v, reusable %v", name, err, s.Reusable())
		}

		if n := strings.Count(strings.Join(p.seen(0), "|"), "MAIL"); n != 1 {
			t.Errorf("%s: %d MAIL commands", name, n)
		}
	}

	// A cancelled transaction leaves nothing to reuse.
	ctx, cancel := context.WithCancel(t.Context())
	p := &linePeer{answer: polite}
	s := openSession(t, p.serve(t))
	s.Send(ctx, envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), Hooks{BeforeFinalDot: func([]int) error {
		cancel()

		return nil
	}})

	if s.Reusable() {
		t.Error("reusable after a cancellation")
	}
}

// TestSessionReuseTLS: the quiet check before RSET leaves a TLS session
// intact, and every transaction reports its state.
func TestSessionReuseTLS(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}
	p := &tlsScript{offer: true, startReply: "220 go ahead\r\n", cfg: server}

	c, err := net.Dial("tcp", p.serve(t))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = c.Close() }()

	s := ClientConfig{LocalName: "out.example.test", TLS: &ClientTLS{Config: verify, Required: true}}.NewSession(c)

	for i := range 3 {
		if i > 0 {
			if err := s.Reset(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		if res := s.Send(t.Context(), envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), Hooks{}); outcomes(res) != "accepted@final" || res.TLS == nil {
			t.Fatalf("%d: %s %v", i, outcomes(res), res.Err)
		}
	}

	if n := strings.Count(p.seen(), "STARTTLS"); n != 1 {
		t.Errorf("%d STARTTLS commands", n)
	}
}
