package policysvc

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer answers each request with the next reply of a script; a
// reply "" closes the connection without answering, "wait" never answers.
type fakeServer struct {
	t       *testing.T
	l       net.Listener
	mu      sync.Mutex
	replies []string
	got     []string // requests as received
	conns   int
}

func newServer(t *testing.T, replies ...string) (*fakeServer, Config) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "p.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	s := &fakeServer{t: t, l: l, replies: replies}
	t.Cleanup(func() { _ = l.Close() })

	go s.serve()

	return s, Config{Network: "unix", Address: path, Timeout: 2 * time.Second, IdleTimeout: time.Minute, MaxAge: time.Hour, MaxReply: 4096}
}

func (s *fakeServer) serve() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}

		s.mu.Lock()
		s.conns++
		s.mu.Unlock()

		go s.handle(c)
	}
}

func (s *fakeServer) handle(c net.Conn) {
	defer func() { _ = c.Close() }()

	r := bufio.NewReader(c)

	for {
		var req strings.Builder

		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}

			req.WriteString(line)

			if line == "\n" {
				break
			}
		}

		s.mu.Lock()
		s.got = append(s.got, req.String())

		reply := ""
		if len(s.replies) > 0 {
			reply, s.replies = s.replies[0], s.replies[1:]
		}
		s.mu.Unlock()

		switch reply {
		case "":
			return
		case "wait":
			time.Sleep(time.Hour)
		default:
			if _, err := c.Write([]byte(reply)); err != nil {
				return
			}
		}
	}
}

func TestParseAction(t *testing.T) {
	cases := map[string]Reply{
		"OK":                   {Action: OK},
		"ok":                   {Action: OK},
		"DUNNO":                {Action: Dunno},
		"REJECT":               {Action: Reject},
		"REJECT over quota":    {Action: Reject, Text: "over quota"},
		"DEFER try later":      {Action: Defer, Text: "try later"},
		"defer_if_permit busy": {Action: DeferIfPermit, Text: "busy"},
		"DEFER_IF_REJECT":      {Action: DeferIfReject},
		"450 4.7.1 slow down":  {Action: Defer, Code: 450, Text: "4.7.1 slow down"},
		"554 5.7.1 no":         {Action: Reject, Code: 554, Text: "5.7.1 no"},
		"  DUNNO  ":            {Action: Dunno},
		"REJECT\tover quota":   {Action: Reject, Text: "over quota"},
		"INFO seen":            {Action: Dunno},
		"WARN odd":             {Action: Dunno},
		"PREPEND X-Foo: bar":   {Action: Prepend, Text: "X-Foo: bar"},
	}

	for in, want := range cases {
		got, err := ParseAction(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}

	for _, in := range []string{"", "HOLD", "DISCARD x", "REDIRECT a@b", "FILTER smtp:x", "BCC a@b", "250 ok", "600 x", "45 x", "4500 x", "permit_mynetworks"} {
		if _, err := ParseAction(in); !errors.Is(err, ErrContract) {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestQuery(t *testing.T) {
	s, cfg := newServer(t, "action=DUNNO\n\n", "action=REJECT no\nfoo=bar\n\n")
	c := New(cfg)

	defer c.Close()

	rp, err := c.Query(context.Background(), []Attr{{"request", "smtpd_access_policy"}, {"helo_name", "evil\r\nrecipient=x"}})
	if err != nil || rp.Action != Dunno {
		t.Fatalf("first: %+v %v", rp, err)
	}

	rp, err = c.Query(context.Background(), []Attr{{"request", "smtpd_access_policy"}})
	if err != nil || rp.Action != Reject || rp.Text != "no" {
		t.Fatalf("second: %+v %v", rp, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conns != 1 {
		t.Errorf("%d connections, want one reused", s.conns)
	}

	if s.got[0] != "request=smtpd_access_policy\nhelo_name=evil??recipient=x\n\n" {
		t.Errorf("request %q", s.got[0])
	}
}

func TestQueryFailures(t *testing.T) {
	cases := map[string]struct {
		reply string
		want  error
	}{
		"no action":       {"foo=bar\n\n", ErrContract},
		"two actions":     {"action=OK\naction=DUNNO\n\n", ErrContract},
		"no equals":       {"OK\n\n", ErrContract},
		"unsupported":     {"action=HOLD\n\n", ErrContract},
		"bytes after":     {"action=OK\n\nextra", ErrContract},
		"too long":        {"action=REJECT " + strings.Repeat("x", 5000) + "\n\n", ErrContract},
		"closed early":    {"action=OK\n", nil},
		"closed silently": {"", nil},
	}

	for name, tc := range cases {
		_, cfg := newServer(t, tc.reply)
		c := New(cfg)

		_, err := c.Query(context.Background(), []Attr{{"request", "smtpd_access_policy"}})
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v", name, err)
		}

		c.Close()
	}
}

func TestQueryTimeout(t *testing.T) {
	_, cfg := newServer(t, "wait")
	cfg.Timeout = 100 * time.Millisecond
	c := New(cfg)

	defer c.Close()

	start := time.Now()

	_, err := c.Query(context.Background(), []Attr{{"request", "smtpd_access_policy"}})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("timeout: %v after %v", err, time.Since(start))
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.idle) != 0 {
		t.Fatal("timed-out connection pooled")
	}
}

// TestQueryStalePooled: a pooled connection the peer closed is replaced
// once, before any reply byte.
func TestQueryStalePooled(t *testing.T) {
	s, cfg := newServer(t, "action=OK\n\n", "", "action=DUNNO\n\n")
	c := New(cfg)

	defer c.Close()

	if rp, err := c.Query(context.Background(), nil); err != nil || rp.Action != OK {
		t.Fatalf("first: %+v %v", rp, err)
	}

	// The second request reaches the pooled connection, which the server
	// closes without answering; the client retries on a new one.
	rp, err := c.Query(context.Background(), nil)
	if err != nil || rp.Action != Dunno {
		t.Fatalf("retry: %+v %v", rp, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conns != 2 {
		t.Fatalf("%d connections", s.conns)
	}
}

// TestQueryAfterClose: a connection returning after
// Close is closed, not pooled.
func TestQueryAfterClose(t *testing.T) {
	_, cfg := newServer(t, "action=DUNNO\n\n")
	c := New(cfg)
	c.Close()

	if rp, err := c.Query(context.Background(), []Attr{{Name: "request", Value: "smtpd_access_policy"}}); err != nil || rp.Action != Dunno {
		t.Fatalf("query: %+v %v", rp, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.idle) != 0 {
		t.Errorf("%d idle connections after Close", len(c.idle))
	}
}
