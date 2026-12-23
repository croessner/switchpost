package hooks

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/croessner/switchpost/internal/mailobj"
)

// scanner is a test scanner: discovery, registration and hook endpoint.
type scanner struct {
	t   *testing.T
	srv *httptest.Server
	mux *http.ServeMux

	mu       sync.Mutex
	regs     int
	deleted  []string
	requests []*http.Request
	bodies   []map[string]any
	// confirm rewrites the registration answer; hook answers a request.
	confirm func(reg map[string]any)
	hook    func(w http.ResponseWriter, n int)
	expires string
	version string
	// offered are the serializations of the discovery document, maxSize its
	// maxMessageSize; h3 serves HTTP/3 instead.
	offered []string
	maxSize any
	proto   []string
}

func newScanner(t *testing.T) *scanner {
	s := &scanner{t: t, version: "1.0", offered: []string{"application/json"}}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /.well-known/mta-hooks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": s.version, "registration": "/v1/registrations", "serialization": s.offered, "maxMessageSize": s.maxSize})
	})
	mux.HandleFunc("POST /v1/registrations", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-token" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		var req map[string]any

		_ = json.NewDecoder(r.Body).Decode(&req)

		s.mu.Lock()
		s.regs++
		id := fmt.Sprintf("reg-%d", s.regs)
		s.mu.Unlock()

		resp := map[string]any{"id": id, "hookEndpoint": "/v1/hooks/" + id, "serialization": req["serialization"], "subscriptions": req["subscriptions"]}
		if s.expires != "" {
			resp["expiresAt"] = s.expires
		}

		if s.confirm != nil {
			s.confirm(resp)
		}

		w.Header().Set("Location", "/v1/registrations/"+id)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("DELETE /v1/registrations/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.deleted = append(s.deleted, r.PathValue("id"))
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/hooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any

		if raw, _ := io.ReadAll(r.Body); r.Header.Get("Content-Type") == CBOR {
			v, err := UnmarshalCBOR(raw)
			if err != nil {
				t.Error(err)
			}

			body, _ = v.(map[string]any)
		} else {
			_ = json.Unmarshal(raw, &body)
		}

		s.mu.Lock()
		s.proto = append(s.proto, r.Proto)
		s.requests = append(s.requests, r)
		s.bodies = append(s.bodies, body)
		n := len(s.requests)
		s.mu.Unlock()

		if s.hook == nil {
			w.WriteHeader(http.StatusNoContent)

			return
		}

		s.hook(w, n)
	})

	s.srv = httptest.NewTLSServer(mux)
	s.mux = mux
	t.Cleanup(s.srv.Close)

	return s
}

func (s *scanner) client(t *testing.T, mod func(*Config)) *Client {
	t.Helper()

	c := Config{
		Label: "spam", Name: "mx.example.test", Discovery: s.srv.URL + "/.well-known/mta-hooks",
		TLS: s.srv.Client().Transport.(*http.Transport).TLSClientConfig, Bearer: "synthetic-token",
		Timeout: 2 * time.Second, MaxReply: 1 << 16, Retries: 2, RetryBase: 10 * time.Millisecond,
		Subscriptions: []Subscription{{
			Stages: []string{"data"}, Properties: ptrs("/envelope"), OnFailure: "continue",
			Grants: []Grant{grant("/action", []string{"accept", "reject"}, nil, false), grant("/response", nil, nil, false)},
		}},
	}
	if mod != nil {
		mod(&c)
	}

	cl, err := New(c)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { cl.Close(context.Background()) })

	return cl
}

func state() map[string]any {
	return map[string]any{
		"stage": "data", "action": "accept", "decidedBy": "mta", "timestamp": "2026-12-19T12:00:00Z", "timeoutMs": json.Number("2000"),
		"response": map[string]any{"code": json.Number("250"), "message": "OK"},
		"envelope": map[string]any{"from": map[string]any{"address": "a@example.org"}},
		"session":  map[string]any{"id": "s1"},
	}
}

func invoke(c *Client) (Patch, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	p, _, err := c.Invoke(ctx, Invocation{State: state(), Context: "s1"})

	return p, err
}

func cause(err error) string {
	var he *Error
	if errors.As(err, &he) {
		return he.Cause
	}

	return fmt.Sprint(err)
}

func TestClientInvoke(t *testing.T) {
	s := newScanner(t)
	s.hook = func(w http.ResponseWriter, _ int) {
		w.Header().Set("Content-Type", "application/json-patch+json")
		_, _ = io.WriteString(w, `[{"op":"replace","path":"/action","value":"reject"}]`)
	}
	c := s.client(t, nil)

	p, err := invoke(c)
	if err != nil || len(p) != 1 || p[0].Op != "replace" {
		t.Fatalf("patch %v, %v", p, err)
	}

	r, body := s.requests[0], s.bodies[0]
	if r.Header.Get("MTA-Hooks-Registration") != "reg-1" || r.Header.Get("MTA-Hooks-Context") != "s1" || r.Header.Get("Authorization") != "Bearer synthetic-token" {
		t.Errorf("headers %v", r.Header)
	}

	if !regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`).MatchString(r.Header.Get("MTA-Hooks-Request-Id")) {
		t.Errorf("request id %q", r.Header.Get("MTA-Hooks-Request-Id"))
	}

	// The session is not in the properties; the always-sent members are.
	if _, ok := body["session"]; ok {
		t.Error("session sent without a property")
	}

	for _, k := range []string{"stage", "action", "decidedBy", "response", "timestamp", "timeoutMs", "envelope"} {
		if _, ok := body[k]; !ok {
			t.Errorf("%s missing", k)
		}
	}

	if ms, _ := body["timeoutMs"].(float64); ms <= 0 || ms > 2000 {
		t.Errorf("timeoutMs %v", body["timeoutMs"])
	}
}

func TestClientFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		hook  func(w http.ResponseWriter, n int)
		mod   func(*Config)
		cause string
		calls int
	}{
		"no changes": {hook: func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusNoContent) }, calls: 1},
		"retry 5xx": {hook: func(w http.ResponseWriter, n int) {
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)

				return
			}

			w.WriteHeader(http.StatusNoContent)
		}, calls: 3},
		"retries exhausted": {hook: func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusBadGateway) }, cause: CauseUnavailable, calls: 3},
		"422 not retried":   {hook: func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusUnprocessableEntity) }, cause: CauseRefused, calls: 1},
		"401":               {hook: func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusUnauthorized) }, cause: CauseCredentials, calls: 1},
		"redirect":          {hook: func(w http.ResponseWriter, _ int) { w.Header().Set("Location", "/x"); w.WriteHeader(http.StatusFound) }, cause: CauseRefused, calls: 1},
		"too large": {hook: func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Type", "application/json-patch+json")
			_, _ = io.WriteString(w, "["+strings.Repeat(" ", 5000)+"]")
		}, mod: func(c *Config) { c.MaxReply = 4096 }, cause: CauseTooLarge, calls: 1},
		"bad patch": {hook: func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Type", "application/json-patch+json")
			_, _ = io.WriteString(w, `[{"op":"frobnicate","path":"/a"}]`)
		}, cause: CauseInvalidPatch, calls: 1},
		"wrong media type": {hook: func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `[]`)
		}, cause: CauseContract, calls: 1},
		"timeout": {hook: func(w http.ResponseWriter, _ int) {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		},
			mod: func(c *Config) { c.Retries = 0 }, cause: CauseTimeout, calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanner(t)
			s.hook = tc.hook
			c := s.client(t, tc.mod)

			var (
				p   Patch
				err error
			)

			if name == "timeout" {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				_, _ = c.Subscriptions(context.Background()) // register outside the short deadline
				p, _, err = c.Invoke(ctx, Invocation{State: state()})

				cancel()
			} else {
				p, err = invoke(c)
			}

			if tc.cause == "" && (err != nil || p != nil) {
				t.Fatalf("%v %v", p, err)
			}

			if tc.cause != "" && cause(err) != tc.cause {
				t.Fatalf("cause %q, want %q", cause(err), tc.cause)
			}

			s.mu.Lock()
			defer s.mu.Unlock()

			if len(s.requests) != tc.calls {
				t.Errorf("%d calls, want %d", len(s.requests), tc.calls)
			}

			// §5.1: every retry of an invocation keeps its identifier.
			for _, r := range s.requests {
				if r.Header.Get("MTA-Hooks-Request-Id") != s.requests[0].Header.Get("MTA-Hooks-Request-Id") {
					t.Error("request id changed between retries")
				}
			}
		})
	}
}

func TestClientRegistrationLifecycle(t *testing.T) {
	s := newScanner(t)
	s.hook = func(w http.ResponseWriter, n int) {
		if n == 1 {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		w.WriteHeader(http.StatusNoContent)
	}

	c := s.client(t, nil)
	if _, err := invoke(c); err != nil {
		t.Fatal(err)
	}

	// A 404 registers again and repeats the invocation once.
	if s.regs != 2 || s.requests[1].Header.Get("MTA-Hooks-Registration") != "reg-2" {
		t.Fatalf("registrations %d", s.regs)
	}

	// Renewal before expiry: a registration due within RenewBefore is
	// replaced and the old one deleted.
	s2 := newScanner(t)
	s2.expires = time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)

	var clock atomic.Int64 // seconds added to the wall clock

	c2 := s2.client(t, func(c *Config) {
		c.RenewBefore = 5 * time.Minute
		c.Now = func() time.Time { return time.Now().Add(time.Duration(clock.Load()) * time.Second) }
	})

	if _, err := invoke(c2); err != nil {
		t.Fatal(err)
	}

	clock.Store(6 * 60) // inside RenewBefore

	if _, err := invoke(c2); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)

	for {
		s2.mu.Lock()
		n, del := s2.regs, append([]string(nil), s2.deleted...)
		s2.mu.Unlock()

		if n == 2 && len(del) == 1 && del[0] == "reg-1" {
			break
		}

		if time.Now().After(deadline) {
			t.Fatalf("renewal: %d registrations, deleted %v", n, del)
		}

		time.Sleep(10 * time.Millisecond)
	}

	c2.Close(context.Background())

	if s2.deleted[len(s2.deleted)-1] != "reg-2" {
		t.Errorf("close deleted %v", s2.deleted)
	}

	if _, err := invoke(c2); err == nil {
		t.Error("invoked after close")
	}
}

// TestClientRegistrationBackoff: a failed registration is not repeated
// by every call, and a lifetime too short to use is refused.
func TestClientRegistrationBackoff(t *testing.T) {
	s := newScanner(t)
	s.expires = time.Now().Add(time.Second).UTC().Format(time.RFC3339)
	c := s.client(t, nil)

	for range 3 {
		if _, err := invoke(c); cause(err) != CauseContract && cause(err) != CauseUnavailable {
			t.Fatalf("short lifetime: %v", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.regs != 1 {
		t.Errorf("%d registrations for three calls", s.regs)
	}
}

// TestClientRegistrationCallerDeadline: a caller whose own deadline ends
// the registration does not start the back-off for the next caller.
func TestClientRegistrationCallerDeadline(t *testing.T) {
	s := newScanner(t)
	c := s.client(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, _, err := c.Invoke(ctx, Invocation{State: state(), Context: "s1"}); err == nil {
		t.Fatal("cancelled caller succeeded")
	}

	if _, err := invoke(c); err != nil {
		t.Fatalf("next caller: %v", err)
	}
}

// TestOriginOf: origins compare without case and default port (RFC 6454 §4).
func TestOriginOf(t *testing.T) {
	for in, want := range map[string]string{
		"https://Hooks.Example.test:443/x": "https://hooks.example.test",
		"https://hooks.example.test:8443":  "https://hooks.example.test:8443",
		"http://[::1]:80/":                 "http://[::1]",
		"http://[::1]:8080":                "http://[::1]:8080",
	} {
		u, err := url.Parse(in)
		if err != nil || originOf(u) != want {
			t.Errorf("%s: %q", in, originOf(u))
		}
	}
}

// TestClientTimeout: the registered timeout bounds an invocation below a
// longer caller deadline, and the request's timeoutMs never exceeds it
// (§5.2, §7.2).
func TestClientTimeout(t *testing.T) {
	s := newScanner(t)
	s.hook = func(w http.ResponseWriter, _ int) {
		time.Sleep(time.Second)
		w.WriteHeader(http.StatusNoContent)
	}
	c := s.client(t, func(c *Config) { c.Timeout = 200 * time.Millisecond; c.Retries = 0 })

	start := time.Now()
	_, err := invoke(c)

	if cause(err) != CauseTimeout || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("slow scanner: %v after %v", err, time.Since(start))
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ms, _ := s.bodies[0]["timeoutMs"].(float64)
	if ms <= 0 || ms > 200 {
		t.Errorf("timeoutMs %v", s.bodies[0]["timeoutMs"])
	}
}

func TestClientRateLimit(t *testing.T) {
	s := newScanner(t)
	s.hook = func(w http.ResponseWriter, _ int) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}
	now := time.Now()
	c := s.client(t, func(c *Config) { c.Now = func() time.Time { return now } })

	if _, err := invoke(c); cause(err) != CauseRateLimited {
		t.Fatalf("first: %v", err)
	}

	// During the pause no request reaches the scanner.
	now = now.Add(59 * time.Second)

	if _, err := invoke(c); cause(err) != CauseRateLimited || len(s.requests) != 1 {
		t.Fatalf("paused: %v, %d requests", err, len(s.requests))
	}

	now = now.Add(2 * time.Second)

	if _, _ = invoke(c); len(s.requests) != 2 {
		t.Fatalf("after the pause: %d requests", len(s.requests))
	}
}

func TestClientConfirmation(t *testing.T) {
	for name, tc := range map[string]struct {
		confirm func(map[string]any)
		mod     func(*Config)
		ok      bool
		grants  int
	}{
		"echo":          {ok: true, grants: 2},
		"grant removed": {confirm: func(r map[string]any) { sub(r)["grants"] = sub(r)["grants"].([]any)[:1] }, ok: true, grants: 1},
		"restriction dropped": {
			mod: func(c *Config) {
				c.Subscriptions[0].Grants = append(c.Subscriptions[0].Grants, grant("/response/delayMs", nil, u64(0), false))
			},
			confirm: func(r map[string]any) { sub(r)["grants"] = sub(r)["grants"].([]any)[:2] },
		},
		"broad dropped": {
			mod: func(c *Config) {
				c.Subscriptions[0].Grants = append(c.Subscriptions[0].Grants, grant("/response/delayMs", nil, u64(0), false))
			},
			confirm: func(r map[string]any) { g := sub(r)["grants"].([]any); sub(r)["grants"] = []any{g[0], g[2]} },
			ok:      true, grants: 2,
		},
		"grant widened": {confirm: func(r map[string]any) { sub(r)["grants"].([]any)[0].(map[string]any)["values"] = nil }},
		"grant added": {confirm: func(r map[string]any) {
			sub(r)["grants"] = append(sub(r)["grants"].([]any), map[string]any{"path": "/envelope"})
		}},
		"stage removed":        {confirm: func(r map[string]any) { sub(r)["stages"] = []any{} }},
		"failure changed":      {confirm: func(r map[string]any) { sub(r)["onFailure"] = "tempfail" }},
		"subscription dropped": {confirm: func(r map[string]any) { r["subscriptions"] = []any{} }},
		"other origin":         {confirm: func(r map[string]any) { r["hookEndpoint"] = "https://scanner.example.test/hooks" }},
		"origin allowed": {confirm: func(r map[string]any) { r["hookEndpoint"] = "https://scanner.example.test/hooks" },
			mod: func(c *Config) { c.Origins = []string{"https://scanner.example.test"} }, ok: true, grants: 2},
		"bad id":      {confirm: func(r map[string]any) { r["id"] = "reg 1" }},
		"filter kept": {mod: func(c *Config) { c.Subscriptions[0].Filter = Filter{Cond: &Condition{AuthLogin: ptrStr("an*")}} }, ok: true, grants: 2},
		"filter changed": {
			mod:     func(c *Config) { c.Subscriptions[0].Filter = Filter{Cond: &Condition{AuthLogin: ptrStr("an*")}} },
			confirm: func(r map[string]any) { sub(r)["filter"] = map[string]any{"authLogin": "*"} },
		},
		"cbor": {confirm: func(r map[string]any) { r["serialization"] = "application/cbor" }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanner(t)
			s.confirm = tc.confirm
			c := s.client(t, tc.mod)

			subs, err := c.Subscriptions(context.Background())
			if tc.ok != (err == nil) {
				t.Fatalf("%v", err)
			}

			if err == nil && len(subs[0].Grants) != tc.grants {
				t.Errorf("%d grants", len(subs[0].Grants))
			}

			if err != nil && cause(err) != CauseContract {
				t.Errorf("cause %s", cause(err))
			}
		})
	}

	s := newScanner(t)
	s.version = "2.0"

	if _, err := s.client(t, nil).Subscriptions(context.Background()); cause(err) != CauseContract {
		t.Errorf("version 2.0: %v", err)
	}

	for _, u := range []string{"http://scanner.example.test/r", "ftp://x/"} {
		if _, err := New(Config{Label: "x", Registration: u, Loopback: true, Subscriptions: []Subscription{{}}}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}

	if _, err := New(Config{Label: "x", Registration: "http://127.0.0.1:1/r", Loopback: true, Subscriptions: []Subscription{{}}}); err != nil {
		t.Errorf("loopback refused: %v", err)
	}

	if _, err := New(Config{Label: "x", Registration: "http://127.0.0.1:1/r", Subscriptions: []Subscription{{}}}); err == nil {
		t.Error("loopback without permission accepted")
	}

	if _, err := New(Config{Label: "mta", Registration: "https://x/", Subscriptions: []Subscription{{}}}); err == nil {
		t.Error("label mta accepted")
	}
}

func ptrStr(s string) *string { return &s }

func sub(r map[string]any) map[string]any {
	return r["subscriptions"].([]any)[0].(map[string]any)
}

// TestClientCBOR: requests and patches in CBOR, asked for or taken from the
// discovery document, with byte strings for Bytes values (§2.2, §6.1).
func TestClientCBOR(t *testing.T) {
	for _, tc := range []struct {
		want    string
		offered []string
		media   string
	}{
		{CBOR, []string{JSON, CBOR}, CBOR}, {Auto, []string{JSON, CBOR}, CBOR}, {Auto, []string{JSON}, JSON}, {Auto, nil, JSON}, {CBOR, []string{JSON}, ""},
	} {
		s := newScanner(t)
		s.offered = tc.offered
		s.hook = func(w http.ResponseWriter, _ int) {
			patch := []any{map[string]any{"op": "replace", "path": "/rawMessage", "value": []byte("A: b\r\n\r\nnew\r\n")}}

			var b []byte
			if tc.media == CBOR {
				b, _ = MarshalCBOR(patch)
			} else {
				b, _ = json.Marshal(patch)
			}

			w.Header().Set("Content-Type", tc.media)
			_, _ = w.Write(b)
		}

		c := s.client(t, func(c *Config) {
			c.Serialization = tc.want
			c.Subscriptions[0].Properties = ptrs("/rawMessage")
			c.Subscriptions[0].Grants = []Grant{grant("/rawMessage", nil, nil, false)}
		})

		st := state()
		st["rawMessage"] = []byte("A: b\r\n\r\nold\r\n")

		p, sub, err := c.Invoke(context.Background(), Invocation{State: st})
		if tc.media == "" {
			if cause(err) != CauseContract {
				t.Errorf("not offered: %v", err)
			}

			continue
		}

		if err != nil {
			t.Fatal(tc, err)
		}

		var got = s.bodies[0]["rawMessage"]
		if !Equal(st["rawMessage"], got) || s.requests[0].Header.Get("Content-Type") != tc.media {
			t.Errorf("%s: sent %v as %s", tc.media, got, s.requests[0].Header.Get("Content-Type"))
		}

		res, err := sub.Check(StageData, st, p, Limits{Actions: map[string]bool{"accept": true}})
		if err != nil {
			t.Fatal(tc, err)
		}

		if b, _ := res.(map[string]any)["rawMessage"].([]byte); string(b) != "A: b\r\n\r\nnew\r\n" {
			t.Errorf("%s: %v", tc.media, res)
		}
	}
}

// TestBytesValues: a Bytes value is base64 in JSON and a byte string in CBOR,
// never the other form, and test compares octets (§1.3, §2.2).
func TestBytesValues(t *testing.T) {
	st := state()
	st["message"] = map[string]any{"headers": []any{}, "bodyStructure": map[string]any{"partId": "1", "blob": []byte("abc"), "subParts": nil}}

	at := ptrs("/message/bodyStructure/blob")[0]
	sub := Subscription{Properties: ptrs("/message"), Grants: []Grant{grant("/message", nil, nil, false)}}
	lim := Limits{Actions: map[string]bool{"accept": true}}

	for _, tc := range []struct {
		cbor bool
		op   Op
		ok   bool
	}{
		{false, Op{Op: "replace", Path: at, Value: "eHl6"}, true}, {false, Op{Op: "test", Path: at, Value: "YWJj"}, true}, {false, Op{Op: "test", Path: at, Value: "YWJk"}, false},
		{false, Op{Op: "replace", Path: at, Value: "no base64"}, false}, {false, Op{Op: "replace", Path: at, Value: json.Number("1")}, false},
		{true, Op{Op: "replace", Path: at, Value: []byte("xyz")}, true}, {true, Op{Op: "test", Path: at, Value: []byte("abc")}, true}, {true, Op{Op: "replace", Path: at, Value: "eHl6"}, false},
	} {
		sub.cbor = tc.cbor

		if _, err := sub.Check(StageData, st, Patch{tc.op}, lim); (err == nil) != tc.ok {
			t.Errorf("cbor %t %s %v: %v", tc.cbor, tc.op.Op, tc.op.Value, err)
		}
	}
}

// TestClientHTTP3: with HTTP/3 every request takes it, discovery included, and
// a scanner without it is unavailable (§7.1).
func TestClientHTTP3(t *testing.T) {
	s := newScanner(t)

	c := s.client(t, func(c *Config) { c.HTTP3, c.Timeout, c.Retries = true, 500*time.Millisecond, 0 })
	if _, err := invoke(c); err == nil {
		t.Fatal("a scanner without HTTP/3 answered")
	}

	pc, err := net.ListenPacket("udp", s.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	h3 := &http3.Server{Handler: s.mux, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: s.srv.TLS.Certificates, MinVersion: tls.VersionTLS13})}

	go func() { _ = h3.Serve(pc) }()

	t.Cleanup(func() { _ = h3.Close(); _ = pc.Close() })

	c = s.client(t, func(c *Config) { c.HTTP3 = true })
	if _, err := invoke(c); err != nil {
		t.Fatal(err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.Join(s.proto, ",") != "HTTP/3.0" {
		t.Errorf("protocols %v", s.proto)
	}
}

// TestClientLimitAndPause: a message above the scanner's maxMessageSize is not
// sent (§3), and repeated failures, invalid patches included, pause it (§7.3).
func TestClientLimitAndPause(t *testing.T) {
	s := newScanner(t)
	s.maxSize = 100

	fails := true
	s.hook = func(w http.ResponseWriter, _ int) {
		if fails {
			w.WriteHeader(http.StatusBadRequest)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	}

	now := time.Now()
	c := s.client(t, func(c *Config) {
		c.Now = func() time.Time { return now }
		c.MaxFailures, c.FailurePause = 3, time.Minute
	})

	call := func(size int64) string {
		_, _, err := c.Invoke(context.Background(), Invocation{State: state(), Size: size})

		return cause(err)
	}

	// Registers with the first call, which learns the limit.
	if got := call(100); got != CauseRefused {
		t.Fatal(got)
	}

	for range 5 {
		if got := call(101); got != CauseTooLarge {
			t.Fatal(got)
		}
	}

	if got := call(1); got != CauseRefused {
		t.Fatal(got)
	}

	fails = false

	if got := call(1); got != "<nil>" {
		t.Fatal(got)
	}

	c.Checked(errors.New("invalid patch")) // the third failure in a row

	if got := call(1); got != CausePaused || len(s.requests) != 3 {
		t.Fatalf("%s after %d requests", got, len(s.requests))
	}

	now = now.Add(61 * time.Second)

	if got := call(1); got != "<nil>" {
		t.Fatal(got)
	}

	c.Checked(nil)

	for range 2 {
		c.Checked(errors.New("invalid patch"))
	}

	if got := call(1); got != "<nil>" {
		t.Fatalf("paused after two failures: %s", got)
	}
}

// TestMessageFilter: the Email conditions look into the message, are false
// without one, and stand in the registration by the names of RFC 8621.
func TestMessageFilter(t *testing.T) {
	m := mailobj.Parse([]byte("From: =?utf-8?q?J=C3=B6rg?= <j@example.org>\r\nSubject: Rechnung 42\r\nX-Tag: Blue Moon\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/html\r\n\r\n<b>Bitte</b>\r\nzahlen\r\n--b\r\nContent-Type: application/zip\r\nContent-Disposition: attachment\r\n\r\nPK\r\n--b--\r\n"))
	yes, size := true, uint64(m.Size())
	bigger := size + 1

	for i, tc := range []struct {
		c    Condition
		want bool
		json string
	}{
		{Condition{Subject: ptrStr("rechnung")}, true, `{"subject":"rechnung"}`},
		{Condition{From: ptrStr("JÖRG")}, true, `{"from":"JÖRG"}`},
		{Condition{To: ptrStr("j@example.org")}, false, `{"to":"j@example.org"}`},
		{Condition{Body: ptrStr("bitte zahlen")}, true, `{"body":"bitte zahlen"}`},
		{Condition{Text: ptrStr("jörg")}, true, `{"text":"jörg"}`},
		{Condition{Text: ptrStr("blue")}, false, `{"text":"blue"}`},
		{Condition{HasAttachment: &yes}, true, `{"hasAttachment":true}`},
		{Condition{Header: []string{"x-tag"}}, true, `{"header":["x-tag"]}`},
		{Condition{Header: []string{"X-Tag", "moon"}}, true, `{"header":["X-Tag","moon"]}`},
		{Condition{Header: []string{"X-Other"}}, false, `{"header":["X-Other"]}`},
		{Condition{MinSize: &size, MaxSize: &bigger}, true, ""},
		{Condition{MaxSize: &size}, false, ""},
	} {
		f := Filter{Cond: &tc.c}
		if f.Match(Facts{Message: m}) != tc.want || f.Match(Facts{}) || !f.NeedsMessage() || !(Filter{Operator: "NOT", Conditions: []Filter{f}}).NeedsMessage() {
			t.Errorf("condition %d", i)
		}

		if b, _ := json.Marshal(f); tc.json != "" && string(b) != tc.json {
			t.Errorf("condition %d is %s", i, b)
		}
	}
}
