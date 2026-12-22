package lookuphelper

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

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
		"GET rows": "*4\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n", "GET element": "*2\r\n-ERR x\r\n$1\r\nb\r\n", "GET nulls": "*2\r\n$-1\r\n$1\r\nb\r\n", "GET many": "*2000000000\r\n",
		"GET type": "-WRONGTYPE secret@example.test\r\n", "GET busy": "-LOADING Redis is loading\r\n", "GET odd": "-secret@example.test x\r\n", "GET slow": "hang",
	})

	db := OpenRedis(RedisConfig{Endpoint: path, Username: "u", Password: "p", Database: 2, ConnectTimeout: time.Second, IdleTimeout: time.Minute, PoolSize: 1})
	defer db.Close()

	m := RedisMap{DB: db, Command: "GET {key}", Timeout: 300 * time.Millisecond, MaxRows: 3, MaxBytes: 10}

	for key, want := range map[string]Answer{
		"ok": {Outcome: Found, Value: []byte("ok")}, "none": {Outcome: NotFound}, "empty": {Outcome: Found}, "number": {Outcome: Found, Value: []byte("7")},
		"long": tooLong, "huge": {Outcome: Temporary}, "negative": {Outcome: Temporary}, "cut": {Outcome: TimedOut}, "kind": {Outcome: Temporary}, "line": {Outcome: Temporary}, "nested": {Outcome: Temporary},
		"rows": tooManyRows, "element": {Outcome: Temporary}, "nulls": {Outcome: Found, Value: []byte("b")}, "many": {Outcome: TimedOut}, "type": {Outcome: Permanent}, "busy": {Outcome: Temporary}, "odd": {Outcome: Permanent},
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

type fakeConn struct{ closed atomic.Bool }

func (c *fakeConn) Close() error {
	c.closed.Store(true)

	return nil
}

func (c *fakeConn) isClosed() bool { return c.closed.Load() }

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

	// Nobody needs it any more: it closes without another use.
	for deadline := time.Now().Add(5 * time.Second); !first.isClosed(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an idle connection stays open")
		}
	}

	if err := p.use(t.Context(), func(c *fakeConn) (bool, bool, error) { return c != first, false, nil }); err != nil || dials != 2 || !first.isClosed() {
		t.Errorf("idle connection reused: %v, %d dials", err, dials)
	}

	p.Close()

	if p.size() != 0 {
		t.Error("idle connections survive the close")
	}

	// Many users never hold more connections than the pool's size.
	var open, most atomic.Int32

	busy := newPool(3, time.Millisecond, func(context.Context) (*countedConn, error) {
		if n := open.Add(1); n > most.Load() {
			most.Store(n)
		}

		return &countedConn{open: &open}, nil
	})

	var wg sync.WaitGroup

	for range 20 {
		wg.Go(func() {
			for range 50 {
				_ = busy.use(t.Context(), func(*countedConn) (bool, bool, error) {
					time.Sleep(100 * time.Microsecond)

					return true, false, nil
				})
			}
		})
	}

	wg.Wait()
	busy.Close()

	if most.Load() > 3 || open.Load() != 0 {
		t.Errorf("%d connections at once, %d left", most.Load(), open.Load())
	}
}

type countedConn struct{ open *atomic.Int32 }

func (c *countedConn) Close() error {
	c.open.Add(-1)

	return nil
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

// ldapPeer speaks just enough LDAP: it accepts any bind and then answers a
// search as told: "hang" stays silent, "close" ends the connection, "entry"
// sends one entry without a result.
func ldapPeer(t *testing.T, mode *atomic.Value) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go func() {
				defer c.Close()

				for {
					p, err := ber.ReadPacket(c)
					if err != nil {
						return
					}

					id := p.Children[0].Value.(int64)
					reply := func(op *ber.Packet) {
						m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
						m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
						m.AppendChild(op)
						_, _ = c.Write(m.Bytes())
					}
					result := func(tag ber.Tag) *ber.Packet {
						r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
						r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
						r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
						r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))

						return r
					}

					switch op := p.Children[1].Tag; {
					case op == ldap.ApplicationBindRequest:
						reply(result(ldap.ApplicationBindResponse))
					case op != ldap.ApplicationSearchRequest:
					case mode.Load() == "close":
						return
					case mode.Load() == "miss":
						reply(result(ldap.ApplicationSearchResultDone))
					case mode.Load() == "many":
						for range 9 {
							e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
							e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "cn=a", ""))
							e.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, ""))
							reply(e)
						}

						reply(result(ldap.ApplicationSearchResultDone))
					case mode.Load() == "entry":
						e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
						e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "cn=a", ""))
						e.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, ""))
						reply(e)
					}
				}
			}()
		}
	}()

	return l.Addr().String()
}

// TestLDAPInterrupted: a search that times out, one cut after an entry and a
// connection the server closed while it was idle are errors or a new try,
// never a genuine miss or a partial hit.
func TestLDAPInterrupted(t *testing.T) {
	var mode atomic.Value

	mode.Store("miss")

	db := OpenLDAP(LDAPConfig{Endpoints: []string{ldapPeer(t, &mode)}, ConnectTimeout: time.Second, IdleTimeout: time.Minute, PoolSize: 1})
	defer db.Close()

	m := LDAPMap{DB: db, BaseDN: "dc=test", Filter: "(mail={key})", Attributes: []string{"cn"}, Timeout: 300 * time.Millisecond, MaxRows: 5, MaxBytes: 100}

	for _, tc := range []struct {
		mode string
		want Outcome
	}{{"miss", NotFound}, {"hang", TimedOut}, {"entry", TimedOut}, {"many", Permanent}, {"miss", NotFound}, {"close", Temporary}, {"miss", NotFound}} {
		mode.Store(tc.mode)

		if got := m.Lookup(t.Context(), "a@b.test"); got.Outcome != tc.want {
			t.Errorf("%s: %+v, want %v", tc.mode, got, tc.want)
		}
	}

	// The pooled connection ends unnoticed; the next lookup opens another.
	_ = db.free[0].c.Close()

	if got := m.Lookup(t.Context(), "a@b.test"); got.Outcome != NotFound {
		t.Errorf("after a closed idle connection: %+v", got)
	}

	if db.size() != 1 || db.free[0].c.IsClosing() {
		t.Error("a closed connection went back to the pool")
	}
}
