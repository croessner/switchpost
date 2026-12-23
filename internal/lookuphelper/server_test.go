package lookuphelper

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/lookup"
)

type fakeMap map[string]Answer

func (f fakeMap) Lookup(_ context.Context, key string) Answer {
	if a, ok := f[key]; ok {
		return a
	}

	return Answer{Outcome: NotFound}
}

// serve starts a server on a Unix socket in a temporary directory.
func serve(t *testing.T, lim Limits) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "maps.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	t.Cleanup(func() { cancel(); _ = l.Close() })

	srv := &Server{Limits: lim, Log: slog.New(slog.DiscardHandler), Maps: map[string]Provider{
		"users": fakeMap{
			"anna@example.test":    {Outcome: Found, Value: []byte("ok")},
			"empty@example.test":   {Outcome: Found, Value: []byte{}},
			"big@example.test":     {Outcome: Found, Value: []byte(strings.Repeat("v", 60))},
			"reply39@example.test": {Outcome: Found, Value: []byte(strings.Repeat("r", 36))},
			"reply40@example.test": {Outcome: Found, Value: []byte(strings.Repeat("r", 37))},
			"reply41@example.test": {Outcome: Found, Value: []byte(strings.Repeat("r", 38))},
			"temp@example.test":    {Outcome: Temporary, Reason: "database unavailable"},
			"slow@example.test":    {Outcome: TimedOut, Reason: "query deadline"},
			"perm@example.test":    {Outcome: Permanent, Reason: "query refused"},
		},
	}}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go srv.Serve(ctx, c)
		}
	}()

	return path
}

var testLimits = Limits{MaxQuery: 64, MaxReply: 40, MaxDigits: 3, IdleTimeout: 2 * time.Second, MaxConnections: 2}

// TestHelperWithClient drives the helper with SwitchPost's own Socketmap
// client: hit, empty hit, genuine miss, each failure class, an unknown
// map and a reply over the server's limit, on one pooled connection.
func TestHelperWithClient(t *testing.T) {
	path := serve(t, testLimits)

	c := lookup.NewSocketmap(lookup.SocketmapConfig{
		Network: "unix", Address: path, MaxQuery: 64, MaxReply: 1000, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: time.Second, LookupTimeout: 2 * time.Second,
		IdleTimeout: time.Minute, MaxAge: time.Minute,
	})
	t.Cleanup(c.Close)

	for _, tc := range []struct {
		m, key string
		kind   lookup.Kind
		value  string
	}{
		{"users", "anna@example.test", lookup.Hit, "ok"},
		{"users", "empty@example.test", lookup.Hit, ""},
		{"users", "nobody@example.test", lookup.Miss, ""},
		{"users", "temp@example.test", lookup.Unavailable, ""},
		{"users", "slow@example.test", lookup.Timeout, ""},
		{"users", "perm@example.test", lookup.Config, ""},
		{"users", "big@example.test", lookup.Config, ""},
		{"groups", "anna@example.test", lookup.Config, ""},
		{"users", "anna@example.test", lookup.Hit, "ok"},
	} {
		r := c.Lookup(context.Background(), tc.m, tc.key)
		if r.Kind != tc.kind || string(r.Value) != tc.value {
			t.Errorf("%s %s: %v %q, want %v %q", tc.m, tc.key, r.Kind, r.Value, tc.kind, tc.value)
		}
	}
}

// raw sends bytes and returns what the server answers before it closes
// or the deadline.
func raw(t *testing.T, path, req string) string {
	t.Helper()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	_ = c.SetDeadline(time.Now().Add(time.Second))

	// A server that refuses the connection may close it before the request is out.
	if _, err := io.WriteString(c, req); err != nil && !errors.Is(err, syscall.EPIPE) {
		t.Fatal(err)
	}

	b, _ := io.ReadAll(bufio.NewReader(c))

	return string(b)
}

// TestHelperFraming: a request that breaks the netstring framing or the
// limits ends the connection without an answer; well-formed requests
// before it are answered; the key is checked as UTF-8.
func TestHelperFraming(t *testing.T) {
	path := serve(t, testLimits)

	for name, tc := range map[string]struct{ req, want string }{
		"two requests then EOF": {"23:users anna@example.test,25:users nobody@example.test,", "5:OK ok,9:NOTFOUND ,"},
		"missing comma":         {"23:users anna@example.test;", ""},
		"leading zero":          {"023:users anna@example.test,", ""},
		"not a digit":           {"2x:users,", ""},
		"too many digits":       {"0023:users anna@example.test,", ""},
		"over the limit":        {"65:" + strings.Repeat("a", 65) + ",", ""},
		"at the limit":          {"64:users " + strings.Repeat("a", 58) + ",", "9:NOTFOUND ,"},
		"one below the limit":   {"63:users " + strings.Repeat("a", 57) + ",", "9:NOTFOUND ,"},
		"multi-byte at limit":   {"64:users " + strings.Repeat("ü", 29) + ",", "9:NOTFOUND ,"},
		"multi-byte one above":  {"65:users " + strings.Repeat("ü", 29) + "a,", ""},
		"reply at the limit":    {"26:users reply40@example.test,", "40:OK " + strings.Repeat("r", 37) + ","},
		"reply one below":       {"26:users reply39@example.test,", "39:OK " + strings.Repeat("r", 36) + ","},
		"reply one above":       {"26:users reply41@example.test,", "25:PERM reply over the limit,"},
		"no map name":           {"5:users,", "31:PERM request without a map name,"},
		"key not UTF-8":         {"8:users \xff\xfe,", "21:PERM key is not UTF-8,"},
		"answered then broken":  {"23:users anna@example.test,x", "5:OK ok,"},
	} {
		if got := raw(t, path, tc.req); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// TestHelperConnectionLimit: a connection beyond lookup.max_connections
// is closed at once; the others keep working.
func TestHelperConnectionLimit(t *testing.T) {
	path := serve(t, testLimits)

	var open []net.Conn

	for range testLimits.MaxConnections {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}

		open = append(open, c)

		t.Cleanup(func() { _ = c.Close() })
	}

	// Each held connection answers once, so both are inside the server.
	for _, c := range open {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c, "23:users anna@example.test,")

		buf := make([]byte, 8)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "5:OK ok," {
			t.Fatalf("held connection: %q %v", buf, err)
		}
	}

	if got := raw(t, path, "23:users anna@example.test,"); got != "" {
		t.Fatalf("connection over the limit answered %q", got)
	}
}

// slowMap answers after a delay.
type slowMap struct{ delay time.Duration }

func (m slowMap) Lookup(ctx context.Context, key string) Answer {
	select {
	case <-time.After(m.delay):
	case <-ctx.Done():
	}

	return Answer{Outcome: Found, Value: []byte("late-" + key)}
}

// TestHelperLateReply: a provider slower than the client's read timeout
// fails that lookup as a timeout; the late reply never answers the next
// request on the same client (ARCHITECTURE "Required Docker tests for
// both Socketmap servers").
func TestHelperLateReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "maps.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	t.Cleanup(func() { cancel(); _ = l.Close() })

	srv := &Server{Limits: testLimits, Log: slog.New(slog.DiscardHandler), Maps: map[string]Provider{
		"slow": slowMap{delay: 400 * time.Millisecond}, "fast": slowMap{},
	}}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go srv.Serve(ctx, c)
		}
	}()

	c := lookup.NewSocketmap(lookup.SocketmapConfig{
		Network: "unix", Address: path, MaxQuery: 64, MaxReply: 1000, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: 150 * time.Millisecond, LookupTimeout: time.Second,
		IdleTimeout: time.Minute, MaxAge: time.Minute,
	})
	t.Cleanup(c.Close)

	if r := c.Lookup(context.Background(), "slow", "a"); r.Kind != lookup.Timeout {
		t.Fatalf("slow: %v %q", r.Kind, r.Value)
	}

	time.Sleep(500 * time.Millisecond)

	for _, k := range []string{"b", "c"} {
		if r := c.Lookup(context.Background(), "fast", k); r.Kind != lookup.Hit || string(r.Value) != "late-"+k {
			t.Fatalf("after the late reply, %s: %v %q", k, r.Kind, r.Value)
		}
	}
}

// TestAcceptShutdown: Accept on an ipc listener serves a lookup and,
// when the context ends with a connection open, closes it and returns.
func TestAcceptShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "maps.sock")

	l, err := ipc.Listen(ipc.ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{Limits: testLimits, Log: slog.New(slog.DiscardHandler), Maps: map[string]Provider{"fast": slowMap{}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- Accept(ctx, l, srv, srv.Log) }()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "6:fast a,")

	buf := make([]byte, 12)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "9:OK late-a," {
		t.Fatalf("lookup: %q %v", buf, err)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return with a connection open")
	}

	if n, err := c.Read(buf); err == nil {
		t.Fatalf("connection still open after shutdown: %q", buf[:n])
	}
}

// TestHelperSmallReplyLimit: a failure reply is cut to
// the reply limit, so a client with the same limit still reads its
// status.
func TestHelperSmallReplyLimit(t *testing.T) {
	lim := testLimits
	lim.MaxReply = 16

	path := serve(t, lim)

	for req, want := range map[string]string{
		"23:users temp@example.test,": "16:TEMP database un,",
		"23:users perm@example.test,": "16:PERM query refus,",
		"23:users anna@example.test,": "5:OK ok,",
	} {
		if got := raw(t, path, req); got != want {
			t.Errorf("%s: %q, want %q", req, got, want)
		}
	}
}

// TestHelperRefusalLog: refusals at the connection limit
// are logged once per hundred.
func TestHelperRefusalLog(t *testing.T) {
	var b strings.Builder

	srv := &Server{Limits: Limits{MaxConnections: 0}, Log: slog.New(slog.NewTextHandler(&b, nil))}

	for range 150 {
		a, z := net.Pipe()

		srv.Serve(context.Background(), a)

		_ = z.Close()
	}

	if n := strings.Count(b.String(), "connection refused"); n != 2 {
		t.Fatalf("%d refusal logs, want 2: %s", n, b.String())
	}
}
