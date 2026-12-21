//go:build unix && pfxhttpqual

package policysvc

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

// M3.3 WP-2: the policy client against a real pfxhttp built from a
// pinned source revision (contrib/pfxhttp-qual/run.sh). pfxhttp runs as
// a child process with a policy_service listener on a Unix socket and
// forwards the attributes as JSON to this test's HTTP backend on a
// loopback port. Every value is synthetic.

type policyBackend struct {
	mu   sync.Mutex
	srv  *http.Server
	addr string
	got  []map[string]string
	// answer returns the HTTP status and the "result" value for a request.
	answer func(req map[string]string) (int, string)
}

func startPolicyBackend(t *testing.T, answer func(map[string]string) (int, string)) *policyBackend {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	b := &policyBackend{addr: ln.Addr().String(), answer: answer}
	b.srv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		b.mu.Lock()
		b.got = append(b.got, req)
		b.mu.Unlock()

		code, result := b.answer(req)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	})}

	go func() { _ = b.srv.Serve(ln) }()

	t.Cleanup(func() { _ = b.srv.Close() })

	return b
}

func (b *policyBackend) requests() []map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return append([]map[string]string(nil), b.got...)
}

// startPfxhttpPolicy runs pfxhttp with one policy service on a Unix
// socket and returns its path.
func startPfxhttpPolicy(t *testing.T, backendAddr string) string {
	t.Helper()

	bin := os.Getenv("SWITCHPOST_PFXHTTP")
	if bin == "" {
		t.Fatal("SWITCHPOST_PFXHTTP: run contrib/pfxhttp-qual/run.sh")
	}

	dir, err := os.MkdirTemp("", "pfxp")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "policy.sock")
	cfg := fmt.Sprintf(`server:
  listen:
    - kind: "policy_service"
      name: "policy"
      type: "unix"
      address: %q
  logging:
    json: true
    level: info
  http_client:
    timeout: 1s
  tls:
    enabled: false
  response_cache:
    enabled: false
policy_services:
  policy:
    target: "http://%s/policy"
    payload: "{{ .Key }}"
    status_code: 200
    value_field: "result"
`, sock, backendAddr)

	path := filepath.Join(dir, "pfxhttp.yml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "--config", path, "--format", "yaml")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	for range 100 {
		if c, err := net.Dial("unix", sock); err == nil {
			_ = c.Close()

			return sock
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatal("pfxhttp did not open its socket")

	return ""
}

func qualClient(sock string) *Client {
	return New(Config{Network: "unix", Address: sock, Timeout: 3 * time.Second, ConnectTimeout: time.Second, IdleTimeout: 10 * time.Second, MaxAge: 100 * time.Second, MaxReply: 4096})
}

func qualAttrs(rcpt string) []Attr {
	return []Attr{
		{Name: "request", Value: "smtpd_access_policy"},
		{Name: "protocol_state", Value: "RCPT"},
		{Name: "protocol_name", Value: "ESMTP"},
		{Name: "helo_name", Value: "client.example.test"},
		{Name: "sender", Value: "sender@example.org"},
		{Name: "recipient", Value: rcpt},
		{Name: "client_address", Value: "192.0.2.10"},
		{Name: "instance", Value: "abc.1"},
		{Name: "sasl_username", Value: "user@example.org"},
		{Name: "policy_context", Value: "qual"},
	}
}

// TestPfxhttpPolicy: every supported action through pfxhttp on one
// reused connection, the attributes as the backend sees them, an
// unsupported action, an empty result and an unexpected backend status.
func TestPfxhttpPolicy(t *testing.T) {
	results := map[string]string{
		"ok@example.test":       "OK",
		"dunno@example.test":    "DUNNO",
		"reject@example.test":   "REJECT over quota",
		"defer@example.test":    "DEFER busy",
		"ifpermit@example.test": "DEFER_IF_PERMIT maybe",
		"ifreject@example.test": "DEFER_IF_REJECT maybe",
		"code5@example.test":    "554 5.7.1 custom",
		"code4@example.test":    "451 4.7.1 later",
		"hold@example.test":     "HOLD",
		"empty@example.test":    "",
	}

	b := startPolicyBackend(t, func(req map[string]string) (int, string) {
		if req["recipient"] == "status@example.test" {
			return http.StatusInternalServerError, "OK"
		}

		return http.StatusOK, results[req["recipient"]]
	})
	c := qualClient(startPfxhttpPolicy(t, b.addr))

	defer c.Close()

	for rcpt, want := range map[string]Reply{
		"ok@example.test":       {Action: OK},
		"dunno@example.test":    {Action: Dunno},
		"reject@example.test":   {Action: Reject, Text: "over quota"},
		"defer@example.test":    {Action: Defer, Text: "busy"},
		"ifpermit@example.test": {Action: DeferIfPermit, Text: "maybe"},
		"ifreject@example.test": {Action: DeferIfReject, Text: "maybe"},
		"code5@example.test":    {Action: Reject, Code: 554, Text: "5.7.1 custom"},
		"code4@example.test":    {Action: Defer, Code: 451, Text: "4.7.1 later"},
		"empty@example.test":    {Action: Dunno}, // pfxhttp answers an empty value with DUNNO
	} {
		got, err := c.Query(context.Background(), qualAttrs(rcpt))
		if err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", rcpt, got, err, want)
		}
	}

	if _, err := c.Query(context.Background(), qualAttrs("hold@example.test")); err == nil || !strings.Contains(err.Error(), "unsupported action") {
		t.Errorf("HOLD: %v", err)
	}

	// pfxhttp maps an unexpected backend status to DEFER.
	if got, err := c.Query(context.Background(), qualAttrs("status@example.test")); err != nil || got.Action != Defer {
		t.Errorf("backend status: %+v %v", got, err)
	}

	reqs := b.requests()
	if len(reqs) == 0 {
		t.Fatal("backend saw no request")
	}

	for k, v := range map[string]string{
		"request": "smtpd_access_policy", "protocol_state": "RCPT", "sender": "sender@example.org",
		"recipient": "ok@example.test", "client_address": "192.0.2.10", "sasl_username": "user@example.org", "policy_context": "qual",
	} {
		found := false

		for _, r := range reqs {
			if r["recipient"] == "ok@example.test" && r[k] == v {
				found = true
			}
		}

		if !found {
			t.Errorf("backend did not see %s=%s", k, v)
		}
	}
}

// TestPfxhttpPolicyOutage: with its backend gone pfxhttp answers its own
// temporary action, which the client reports as DEFER_IF_PERMIT; with
// pfxhttp gone the client fails (the stage then defers).
func TestPfxhttpPolicyOutage(t *testing.T) {
	b := startPolicyBackend(t, func(map[string]string) (int, string) { return http.StatusOK, "OK" })
	sock := startPfxhttpPolicy(t, b.addr)
	c := qualClient(sock)

	defer c.Close()

	_ = b.srv.Close()

	got, err := c.Query(context.Background(), qualAttrs("ok@example.test"))
	if err != nil || (got.Action != DeferIfPermit && got.Action != Defer) {
		t.Fatalf("backend outage: %+v %v", got, err)
	}

	c2 := qualClient(filepath.Join(filepath.Dir(sock), "absent.sock"))
	defer c2.Close()

	if _, err := c2.Query(context.Background(), qualAttrs("ok@example.test")); err == nil {
		t.Fatal("absent pfxhttp answered")
	}
}
