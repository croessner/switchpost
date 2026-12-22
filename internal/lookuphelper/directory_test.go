package lookuphelper

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// redisPeer answers each command, joined by spaces, from replies; an empty
// answer closes the connection and "hang" keeps it silent.
func redisPeer(t *testing.T, replies map[string]string) (string, *atomic.Int32) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "redis.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	conns := &atomic.Int32{}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			conns.Add(1)

			go func() {
				defer c.Close()

				r := &redisConn{Conn: c, r: bufio.NewReader(c)}

				for {
					v := &values{maxRows: 10, maxBytes: 1000}

					_, n, err := r.header(v)
					for range n {
						if err == nil {
							_, _, err = r.header(v)
						}
					}

					answer := replies[strings.Join(v.list, " ")]
					if err != nil || answer == "" {
						return
					}

					if answer != "hang" {
						_, _ = c.Write([]byte(answer))
					}
				}
			}()
		}
	}()

	return path, conns
}

// TestRedisMap (M10.5): replies that break the protocol, exceed a limit or
// name an error, and an exchange that outlives its time.
func TestRedisMap(t *testing.T) {
	path, conns := redisPeer(t, map[string]string{
		"AUTH u p": "+OK\r\n", "SELECT 2": "+OK\r\n",
		"GET ok": "$2\r\nok\r\n", "GET none": "$-1\r\n", "GET empty": "$0\r\n\r\n", "GET number": ":7\r\n",
		"GET long": "$11\r\n12345678901\r\n", "GET huge": "$99999999999999999999\r\n", "GET negative": "$-2\r\n", "GET cut": "$5\r\nok\r\n",
		"GET kind": "!2\r\nok\r\n", "GET line": strings.Repeat("x", 5000) + "\r\n", "GET nested": "*1\r\n*1\r\n$1\r\na\r\n",
		"GET rows": "*4\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n", "GET nulls": "*2\r\n$-1\r\n$1\r\nb\r\n", "GET many": "*2000000000\r\n",
		"GET type": "-WRONGTYPE secret@example.test\r\n", "GET busy": "-LOADING Redis is loading\r\n", "GET odd": "-secret@example.test x\r\n", "GET slow": "hang",
	})

	db := OpenRedis(RedisConfig{Endpoint: path, Username: "u", Password: "p", Database: 2, ConnectTimeout: time.Second, IdleTimeout: time.Minute, PoolSize: 1})
	defer db.Close()

	m := RedisMap{DB: db, Command: "GET {key}", Timeout: 300 * time.Millisecond, MaxRows: 3, MaxBytes: 10}

	for key, want := range map[string]Answer{
		"ok": {Outcome: Found, Value: []byte("ok")}, "none": {Outcome: NotFound}, "empty": {Outcome: Found}, "number": {Outcome: Found, Value: []byte("7")},
		"long": tooLong, "huge": {Outcome: Temporary}, "negative": {Outcome: Temporary}, "cut": {Outcome: TimedOut}, "kind": {Outcome: Temporary}, "line": {Outcome: Temporary}, "nested": {Outcome: Temporary},
		"rows": tooManyRows, "nulls": {Outcome: Found, Value: []byte("b")}, "many": {Outcome: TimedOut}, "type": {Outcome: Permanent}, "busy": {Outcome: Temporary}, "odd": {Outcome: Permanent},
		"slow": {Outcome: TimedOut}, "gone": {Outcome: Temporary},
	} {
		got := m.Lookup(t.Context(), key)
		if got.Outcome != want.Outcome || string(got.Value) != string(want.Value) {
			t.Errorf("%s: %+v, want %+v", key, got, want)
		}

		if strings.Contains(got.Reason, "secret") {
			t.Errorf("%s: the reason quotes the reply: %q", key, got.Reason)
		}
	}

	// A sound connection is kept.
	m.Lookup(t.Context(), "ok")

	before := conns.Load()

	for range 5 {
		m.Lookup(t.Context(), "ok")
	}

	if conns.Load() != before {
		t.Error("each lookup opened a connection")
	}
}

type fakeConn struct{ closed bool }

func (c *fakeConn) Close() error {
	c.closed = true

	return nil
}

// TestPool: an idle connection past its time is closed, the size holds, and
// a full pool answers the deadline.
func TestPool(t *testing.T) {
	dials := 0
	p := newPool(1, 50*time.Millisecond, func(context.Context) (*fakeConn, error) {
		dials++

		return &fakeConn{}, nil
	})

	var first *fakeConn

	hold := func(c *fakeConn) (bool, bool, error) {
		first = c

		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()

		if err := p.use(ctx, func(*fakeConn) (bool, bool, error) { return true, false, nil }); err != errNoSlot { //nolint:errorlint // the sentinel itself
			t.Errorf("second user: %v", err)
		}

		return true, false, nil
	}

	if err := p.use(t.Context(), hold); err != nil {
		t.Fatal(err)
	}

	time.Sleep(60 * time.Millisecond)

	if err := p.use(t.Context(), func(c *fakeConn) (bool, bool, error) { return c != first, false, nil }); err != nil || dials != 2 || !first.closed {
		t.Errorf("idle connection reused: %v, %d dials", err, dials)
	}

	p.Close()
}

// TestSubstitute: the parts of an address, escaped in place, and a key that
// holds a placeholder.
func TestSubstitute(t *testing.T) {
	bracket := func(s string) string { return "[" + s + "]" }

	for _, tc := range []struct{ text, key, want string }{
		{"(mail={key})", "a@b", "(mail=[a@b])"}, {"{local} at {domain}", "x@y@z", "[x@y] at [z]"},
		{"{key}", "{local}", "[{local}]"}, {"{local}", "nobody", ""}, {"{domain}", "@b", ""}, {"{domain}", "a@", ""},
	} {
		if got, ok := substitute(tc.text, tc.key, bracket); got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s with %s: %q %t", tc.text, tc.key, got, ok)
		}
	}
}

// TestDirectoriesOpen: maps of one profile share a pool, a broken filter or
// password file stops the start, and an unreachable server does not.
func TestDirectoriesOpen(t *testing.T) {
	d := newDirectories(config.Config{
		LDAP:  map[string]config.LDAPProfile{"l": {Endpoints: []string{"127.0.0.1:1"}, TLSMode: "none", Bind: "anonymous", ConnectTimeout: config.Duration(time.Second), PoolSize: 1}},
		MySQL: map[string]config.MySQLProfile{"m": {Endpoint: "127.0.0.1:1", Database: "d", Username: "u", Password: config.SecretFile("/nonexistent"), PoolSize: 1}, "ok": {Endpoint: "/nonexistent.sock", Database: "d", Username: "u", ConnectTimeout: config.Duration(time.Second), PoolSize: 1}},
	})
	defer d.close()

	open := func(p config.LookupProvider) (Provider, error) {
		p.Timeout, p.MaxRows = config.Duration(2*time.Second), 5

		return d.provider(t.Context(), p, 100)
	}

	a, err := open(config.LookupProvider{Type: "ldap", ProfileRef: "l", BaseDN: "dc=test", Query: "(mail={key})", Attributes: []string{"cn"}})
	if err != nil {
		t.Fatal(err)
	}

	b, err := open(config.LookupProvider{Type: "ldap", ProfileRef: "l", BaseDN: "dc=test", Query: "(cn={key})", Attributes: []string{"cn"}})
	if err != nil || a.(LDAPMap).DB != b.(LDAPMap).DB {
		t.Errorf("two maps of a profile: %v", err)
	}

	if _, err := open(config.LookupProvider{Type: "ldap", ProfileRef: "l", Query: "(&(mail={key})"}); err == nil {
		t.Error("a broken filter opened")
	}

	if _, err := open(config.LookupProvider{Type: "mysql", ProfileRef: "m", Query: "SELECT ?"}); err == nil || strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("missing password file: %v", err)
	}

	c, err := open(config.LookupProvider{Type: "mysql", ProfileRef: "ok", Query: "SELECT ?"})
	if err != nil {
		t.Fatal(err)
	}

	for name, m := range map[string]Provider{"ldap": a, "mysql": c} {
		if got := m.Lookup(t.Context(), "a@b"); got.Outcome != Temporary {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
