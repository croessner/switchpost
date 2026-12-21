//go:build unix && pfxhttpqual

package lookup

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// M3.2 WP-2: the Socketmap client against a real pfxhttp built from a
// pinned source revision (contrib/pfxhttp-qual/run.sh). pfxhttp runs as
// a child process on a Unix socket; its HTTP backend is this test on a
// loopback port. Every value is synthetic.

// backend answers pfxhttp's JSON request {"key": ...} from a table.
type backend struct {
	mu    sync.Mutex
	srv   *http.Server
	addr  string
	keys  []string
	reply map[string]func(w http.ResponseWriter)
}

func startBackend(t *testing.T) *backend {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	b := &backend{addr: ln.Addr().String()}
	b.srv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Key string `json:"key"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		b.mu.Lock()
		b.keys = append(b.keys, req.Key)
		f, ok := b.reply[req.Key]
		b.mu.Unlock()

		if !ok {
			jsonReply(w, http.StatusOK, map[string]any{"error": "none"})

			return
		}

		f(w)
	})}

	go func() { _ = b.srv.Serve(ln) }()

	t.Cleanup(func() { _ = b.srv.Close() })

	return b
}

func (b *backend) last() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.keys) == 0 {
		return ""
	}

	return b.keys[len(b.keys)-1]
}

func jsonReply(w http.ResponseWriter, code int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func value(v any) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { jsonReply(w, http.StatusOK, map[string]any{"value": v, "error": "none"}) }
}

// startPfxhttp runs pfxhttp with one socket map "m" on a Unix socket.
func startPfxhttp(t *testing.T, bin, backendAddr string, maxReply int) string {
	sock, _ := startPfxhttpRestartable(t, bin, backendAddr, maxReply)

	return sock
}

// startPfxhttpRestartable also returns a function that kills pfxhttp and
// starts it again on the same socket.
func startPfxhttpRestartable(t *testing.T, bin, backendAddr string, maxReply int) (string, func()) {
	t.Helper()

	dir, err := os.MkdirTemp("", "pfx")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "map.sock")
	cfg := fmt.Sprintf(`server:
  listen:
    - kind: "socket_map"
      name: "map"
      type: "unix"
      address: %q
  logging:
    json: true
    level: info
  http_client:
    timeout: 2s
  tls:
    enabled: false
  socketmap_max_reply_size: %d
  response_cache:
    enabled: false
socket_maps:
  m:
    target: "http://%s/socket_map"
    payload: >
      {"key": "{{ js .Key }}"}
    status_code: 200
    value_field: "value"
    error_field: "error"
    no_error_value: "none"
`, sock, maxReply, backendAddr)

	path := filepath.Join(dir, "pfxhttp.yml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var cmd *exec.Cmd

	start := func() {
		_ = os.Remove(sock)
		cmd = exec.Command(bin, "--config", path, "--format", "yaml")
		cmd.Stdout, cmd.Stderr = &logSink{t: t}, &logSink{t: t}

		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}

		for range 100 {
			if c, err := net.Dial("unix", sock); err == nil {
				_ = c.Close()

				return
			}

			time.Sleep(50 * time.Millisecond)
		}

		t.Fatal("pfxhttp did not open its socket")
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}

	start()
	t.Cleanup(stop)

	return sock, func() {
		stop()
		start()
	}
}

// logSink counts pfxhttp's output lines without printing them.
type logSink struct {
	t *testing.T
}

func (l *logSink) Write(p []byte) (int, error) { return len(p), nil }

func pfxClient(sock string) *Socketmap {
	return NewSocketmap(SocketmapConfig{
		Network: "unix", Address: sock, MaxQuery: 10000, MaxReply: 100000, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: time.Second, LookupTimeout: 2 * time.Second,
		IdleTimeout: 10 * time.Second, MaxAge: 100 * time.Second,
	})
}

func pfxBinary(t *testing.T) string {
	t.Helper()

	bin := os.Getenv("SWITCHPOST_PFXHTTP")
	if bin == "" {
		t.Fatal("SWITCHPOST_PFXHTTP: run contrib/pfxhttp-qual/run.sh")
	}

	return bin
}

// TestPfxhttpResults maps pfxhttp's answers for one map: hit, list,
// miss, empty value, unexpected backend status and error field, a slow
// backend, consecutive requests, and the reply limit at 99997 and 99998
// value bytes (pfxhttp prepends "OK ").
func TestPfxhttpResults(t *testing.T) {
	b := startBackend(t)
	slow := make(chan struct{})
	b.reply = map[string]func(http.ResponseWriter){
		"anna@example.test":  value("u-anna"),
		"sales@example.test": value([]any{"u-anna", "u ben"}),
		"empty@example.test": value(""),
		"status@example.test": func(w http.ResponseWriter) {
			jsonReply(w, http.StatusInternalServerError, map[string]any{"value": "x", "error": "none"})
		},
		"error@example.test": func(w http.ResponseWriter) { jsonReply(w, http.StatusOK, map[string]any{"error": "backend says no"}) },
		"slow@example.test": func(w http.ResponseWriter) {
			<-slow
			value("late")(w)
		},
		"at-limit":     value(strings.Repeat("x", 99997)),
		"above-limit":  value(strings.Repeat("x", 99998)),
		"multibyte-at": value(strings.Repeat("ä", 49998) + "x"),
	}

	sock := startPfxhttp(t, pfxBinary(t), b.addr, 1000000)
	s := pfxClient(sock)

	defer s.Close()

	ctx := context.Background()

	for key, want := range map[string]Kind{
		"anna@example.test": Hit, "sales@example.test": Hit, "nobody@example.test": Miss, "empty@example.test": Config,
		"status@example.test": Config, "error@example.test": Config, "at-limit": Hit, "above-limit": Contract, "multibyte-at": Hit,
	} {
		if got := s.Lookup(ctx, "m", key); got.Kind != want {
			t.Errorf("%s: %v (%s), want %v", key, got.Kind, got.Detail, want)
		}
	}

	if got := s.Lookup(ctx, "m", "sales@example.test"); strings.Join(got.Items(), "|") != "u-anna|u ben" {
		t.Fatalf("list: %q", got.Items())
	}

	if got := s.Lookup(ctx, "m", "slow@example.test"); got.Kind != Timeout {
		t.Fatalf("slow backend: %+v", got)
	}

	close(slow)

	if got := s.Lookup(ctx, "m", "anna@example.test"); got.Kind != Hit || string(got.Value) != "u-anna" {
		t.Fatalf("after a timeout: %+v", got)
	}

	// pfxhttp closes the connection for an unknown map name.
	if got := s.Lookup(ctx, "unknown", "anna@example.test"); got.Kind != Unavailable {
		t.Fatalf("unknown map: %+v", got)
	}

	// pfxhttp renders the key with text/template; only the js escape in
	// the payload keeps a quote or a backslash in the key from changing
	// the request. These keys must be misses of exactly that key or errors
	// (pfxhttp closes the connection for a key with a space), never
	// another key's hit.
	for _, key := range []string{`anna@example.test", "key": "sales@example.test`, `ann\u0061@example.test`, `a"b@example.test`} {
		got := s.Lookup(ctx, "m", key)

		switch {
		case got.Kind == Miss && b.last() != key:
			t.Fatalf("backend saw %q for %q", b.last(), key)
		case got.Kind != Miss && !got.Failed():
			t.Fatalf("key %q: %+v", key, got)
		}
	}

	// js escapes an apostrophe as \', which is not JSON: pfxhttp closes
	// the connection and the sender is deferred.
	if got := s.Lookup(ctx, "m", "o'brien@example.test"); got.Kind != Unavailable {
		t.Fatalf("apostrophe: %+v", got)
	}

	b.mu.Lock()
	keys := len(b.keys)
	b.mu.Unlock()

	if keys == 0 {
		t.Fatal("backend saw no requests")
	}
}

// TestPfxhttpLimitsAndOutage: a value above pfxhttp's own limit is PERM;
// a backend outage is TEMP; both are errors, never misses.
func TestPfxhttpLimitsAndOutage(t *testing.T) {
	b := startBackend(t)
	b.reply = map[string]func(http.ResponseWriter){"big": value(strings.Repeat("x", 1001)), "fits": value(strings.Repeat("x", 1000))}

	sock := startPfxhttp(t, pfxBinary(t), b.addr, 1000)
	s := pfxClient(sock)

	defer s.Close()

	ctx := context.Background()
	if got := s.Lookup(ctx, "m", "fits"); got.Kind != Hit {
		t.Fatalf("at the server limit: %+v", got)
	}

	if got := s.Lookup(ctx, "m", "big"); got.Kind != Config {
		t.Fatalf("above the server limit: %+v", got)
	}

	_ = b.srv.Close()

	if got := s.Lookup(ctx, "m", "fits"); got.Kind != Unavailable {
		t.Fatalf("backend down: %+v", got)
	}
}

// TestPfxhttpRestart: after pfxhttp restarts, the pooled connection is
// discarded and the next lookup succeeds on a fresh one.
func TestPfxhttpRestart(t *testing.T) {
	b := startBackend(t)
	b.reply = map[string]func(http.ResponseWriter){"anna@example.test": value("u-anna")}

	sock, restart := startPfxhttpRestartable(t, pfxBinary(t), b.addr, 100000)
	s := pfxClient(sock)

	defer s.Close()

	ctx := context.Background()
	if got := s.Lookup(ctx, "m", "anna@example.test"); got.Kind != Hit {
		t.Fatalf("before: %+v", got)
	}

	restart()

	if got := s.Lookup(ctx, "m", "anna@example.test"); got.Kind != Hit {
		t.Fatalf("after the restart: %+v", got)
	}
}
