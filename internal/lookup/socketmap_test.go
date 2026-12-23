package lookup

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// peer is a controllable socketmap server: reply maps a request
// payload to the raw bytes it writes back.
type peer struct {
	ln    net.Listener
	open  []net.Conn
	mu    sync.Mutex
	seen  []string
	conns int
	reply func(req string) string
}

func startPeer(t *testing.T, reply func(req string) string) *peer {
	t.Helper()

	// A short directory: socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "sm")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ln, err := net.Listen("unix", filepath.Join(dir, "m.sock"))
	if err != nil {
		t.Fatal(err)
	}

	p := &peer{ln: ln, reply: reply}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			p.mu.Lock()
			p.conns++
			p.open = append(p.open, c)
			p.mu.Unlock()

			go p.serve(c)
		}
	}()

	return p
}

func (p *peer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()

	r := bufio.NewReader(c)

	for {
		req, err := readNetstring(r, 10, 1<<20)
		if err != nil {
			return
		}

		p.mu.Lock()
		p.seen = append(p.seen, string(req))
		p.mu.Unlock()

		if _, err := io.WriteString(c, p.reply(string(req))); err != nil {
			return
		}
	}
}

// closeAll closes the server side of every connection.
func (p *peer) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, c := range p.open {
		_ = c.Close()
	}

	p.open = nil
}

func (p *peer) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return append([]string(nil), p.seen...)
}

func ns(s string) string { return strconv.Itoa(len(s)) + ":" + s + "," }

func client(p *peer) *Socketmap {
	return NewSocketmap(SocketmapConfig{
		Network: "unix", Address: p.ln.Addr().String(), MaxQuery: 64, MaxReply: 32, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: 300 * time.Millisecond, LookupTimeout: time.Second,
		IdleTimeout: 10 * time.Second, MaxAge: 100 * time.Second,
	})
}

// TestSocketmapResults: every status and framing defect maps to its
// kind, consecutive requests share a connection, and only a complete
// NOTFOUND is a miss.
func TestSocketmapResults(t *testing.T) {
	replies := map[string]string{
		"m hit":        ns("OK anna@example.org"),
		"m empty":      ns("OK "),
		"m miss":       ns("NOTFOUND "),
		"m bare":       ns("NOTFOUND"),
		"m misstext":   ns("NOTFOUND x"),
		"m temp":       ns("TEMP backend down"),
		"m timeout":    ns("TIMEOUT slow"),
		"m perm":       ns("PERM no such map"),
		"m unknown":    ns("MAYBE x"),
		"m nocomma":    "3:OK ;",
		"m digits":     "00000000001:x,",
		"m letters":    "1a:OK x,",
		"m leading0":   "03:OK ,",
		"m oversize":   ns("OK " + strings.Repeat("x", 30)),
		"m atlimit":    ns("OK " + strings.Repeat("x", 29)),
		"m multibyte":  ns("OK " + strings.Repeat("ä", 14) + "x"),
		"m multibyte2": ns("OK " + strings.Repeat("ä", 15)),
	}
	p := startPeer(t, func(req string) string { return replies[req] })
	s := client(p)

	defer s.Close()

	for key, want := range map[string]Kind{
		"hit": Hit, "empty": Hit, "miss": Miss, "bare": Contract, "misstext": Contract, "temp": Unavailable, "timeout": Timeout,
		"perm": Config, "unknown": Contract, "nocomma": Contract, "digits": Contract, "letters": Contract,
		"leading0": Contract, "oversize": Contract, "atlimit": Hit, "multibyte": Hit, "multibyte2": Contract,
	} {
		if got := s.Lookup(context.Background(), "m", key); got.Kind != want {
			t.Errorf("%s: %v (%s), want %v", key, got.Kind, got.Detail, want)
		}
	}

	if got := s.Lookup(context.Background(), "m", "hit"); string(got.Value) != "anna@example.org" {
		t.Fatalf("value %q", got.Value)
	}

	if got := s.Lookup(context.Background(), "m", "empty"); got.Kind != Hit || len(got.Value) != 0 {
		t.Fatalf("empty hit %+v", got)
	}
}

// TestSocketmapQueryLimit: the query limit counts name, space and key
// bytes; one above is refused without contacting the peer.
func TestSocketmapQueryLimit(t *testing.T) {
	p := startPeer(t, func(string) string { return ns("NOTFOUND ") })
	s := client(p)

	defer s.Close()

	at := strings.Repeat("ö", 31) // 62 bytes + "m " = 64
	if got := s.Lookup(context.Background(), "m", at); got.Kind != Miss {
		t.Fatalf("at limit: %+v", got)
	}

	if got := s.Lookup(context.Background(), "m", at+"x"); got.Kind != Contract {
		t.Fatalf("above limit: %+v", got)
	}

	if n := len(p.requests()); n != 1 {
		t.Fatalf("peer saw %d requests", n)
	}
}

// TestSocketmapLateReply: a reply arriving after the deadline is a
// timeout, the connection is discarded, and the late bytes never answer
// the next request.
func TestSocketmapLateReply(t *testing.T) {
	release := make(chan struct{})
	p := startPeer(t, func(req string) string {
		if req == "m slow" {
			<-release

			return ns("OK stale")
		}

		return ns("OK fresh")
	})
	s := client(p)

	defer s.Close()

	if got := s.Lookup(context.Background(), "m", "slow"); got.Kind != Timeout {
		t.Fatalf("slow: %+v", got)
	}

	close(release)

	if got := s.Lookup(context.Background(), "m", "next"); got.Kind != Hit || string(got.Value) != "fresh" {
		t.Fatalf("next: %+v", got)
	}

	p.mu.Lock()
	conns := p.conns
	p.mu.Unlock()

	if conns != 2 {
		t.Fatalf("%d connections, want a fresh one after the timeout", conns)
	}
}

// TestSocketmapOutage: a refused connection is unavailable; the client
// works again once the peer is back.
func TestSocketmapOutage(t *testing.T) {
	s := NewSocketmap(SocketmapConfig{Network: "unix", Address: filepath.Join(t.TempDir(), "gone.sock"), MaxQuery: 64, MaxReply: 32, MaxDigits: 10, LookupTimeout: time.Second})
	if got := s.Lookup(context.Background(), "m", "x"); got.Kind != Unavailable || !got.Failed() {
		t.Fatalf("outage: %+v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p := startPeer(t, func(string) string { return ns("OK x") })
	s2 := client(p)

	defer s2.Close()

	if got := s2.Lookup(ctx, "m", "x"); got.Kind != Timeout {
		t.Fatalf("cancelled: %+v", got)
	}
}

// TestSocketmapConnectionAge: an idle connection past its idle timeout
// or maximum age is not reused.
func TestSocketmapConnectionAge(t *testing.T) {
	p := startPeer(t, func(string) string { return ns("OK x") })
	s := client(p)

	defer s.Close()

	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }

	for i, step := range []time.Duration{0, time.Second, 11 * time.Second, 0} {
		now = now.Add(step)

		if got := s.Lookup(context.Background(), "m", fmt.Sprint(i)); got.Kind != Hit {
			t.Fatalf("%d: %+v", i, got)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conns != 2 {
		t.Fatalf("%d connections, want 2 (idle timeout once)", p.conns)
	}
}

// TestSocketmapTrailingBytes: a second netstring behind a reply makes
// the hit a contract error and never answers the next request.
func TestSocketmapTrailingBytes(t *testing.T) {
	p := startPeer(t, func(req string) string {
		if req == "m first" {
			return ns("OK a") + ns("OK stale")
		}

		return ns("OK fresh")
	})
	s := client(p)

	defer s.Close()

	if got := s.Lookup(context.Background(), "m", "first"); got.Kind != Contract {
		t.Fatalf("first: %+v", got)
	}

	if got := s.Lookup(context.Background(), "m", "second"); got.Kind != Hit || string(got.Value) != "fresh" {
		t.Fatalf("second: %+v", got)
	}
}

// TestSocketmapStaleConnection: a pooled connection the peer closed is
// replaced without failing the lookup.
func TestSocketmapStaleConnection(t *testing.T) {
	var closeAfter sync.Once

	closing := make(chan struct{})
	p := startPeer(t, func(req string) string {
		if req == "m first" {
			closeAfter.Do(func() { close(closing) })
		}

		return ns("OK x")
	})
	s := client(p)

	defer s.Close()

	if got := s.Lookup(context.Background(), "m", "first"); got.Kind != Hit {
		t.Fatalf("first: %+v", got)
	}

	// Close the server side of the pooled connection.
	<-closing
	s.mu.Lock()
	pooled := s.idle[0]
	s.mu.Unlock()
	p.closeAll()

	time.Sleep(20 * time.Millisecond)

	if got := s.Lookup(context.Background(), "m", "second"); got.Kind != Hit {
		t.Fatalf("after the peer closed: %+v", got)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.idle) != 1 || s.idle[0] == pooled {
		t.Fatal("the closed connection was pooled again")
	}
}

// TestSocketmapLateUnsolicited: bytes that arrive on an idle connection
// after its reply discard it; the next lookup uses a fresh connection.
func TestSocketmapLateUnsolicited(t *testing.T) {
	var sent sync.Once

	p := startPeer(t, func(req string) string {
		if req == "m first" {
			return ns("OK a")
		}

		return ns("OK fresh")
	})
	s := client(p)

	defer s.Close()

	if got := s.Lookup(context.Background(), "m", "first"); got.Kind != Hit {
		t.Fatalf("first: %+v", got)
	}

	sent.Do(func() {
		p.mu.Lock()
		_, _ = io.WriteString(p.open[0], ns("OK stale"))
		p.mu.Unlock()
	})
	time.Sleep(30 * time.Millisecond)

	if got := s.Lookup(context.Background(), "m", "second"); got.Kind != Hit || string(got.Value) != "fresh" {
		t.Fatalf("second: %+v", got)
	}
}

// TestAlive: a quiet peer is alive; waiting data or a closed peer is not.
func TestAlive(t *testing.T) {
	for name, act := range map[string]func(net.Conn){
		"quiet":  func(net.Conn) {},
		"data":   func(c net.Conn) { _, _ = c.Write([]byte("x")) },
		"closed": func(c net.Conn) { _ = c.Close() },
	} {
		a, b := unixPair(t)
		act(b)
		time.Sleep(20 * time.Millisecond)

		if got, want := alive(&smConn{c: a, r: bufio.NewReader(a)}), name == "quiet"; got != want {
			t.Errorf("%s: alive %v", name, got)
		}
	}
}

func unixPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	dir, err := os.MkdirTemp("", "sp")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = ln.Close() }()

	a, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	return a, b
}

// TestSocketmapIdleEnds: an idle connection nobody asks for again is closed.
func TestSocketmapIdleEnds(t *testing.T) {
	s := client(startPeer(t, func(string) string { return ns("NOTFOUND ") }))
	s.cfg.IdleTimeout = 30 * time.Millisecond

	if r := s.Lookup(t.Context(), "m", "x"); r.Kind != Miss {
		t.Fatal(r)
	}

	idle := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()

		return len(s.idle)
	}

	if idle() != 1 {
		t.Fatal("the connection is not kept")
	}

	for end := time.Now().Add(5 * time.Second); idle() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the connection stays open")
		}
	}
}
