//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

const mcpToken = "e2e-token"

// mcpIssuer answers introspection requests that carry the current secret.
func mcpIssuer(t *testing.T, ca *testpki.CA, resource string, secret *atomic.Value) string {
	t.Helper()

	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, got, _ := r.BasicAuth(); got != secret.Load() {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": r.FormValue("token") == mcpToken, "iss": "https://login.example.test", "sub": "anna", "azp": "cli",
			"aud": []string{"cli", resource}, "exp": time.Now().Add(time.Hour).Unix(), "scope": "switchpost:inspect", "groups": []string{"ops"},
		})
	}))
	web.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1", "localhost").Cert}}
	web.StartTLS()
	t.Cleanup(web.Close)

	return strings.Replace(web.URL, "127.0.0.1", "localhost", 1)
}

func mcpWrite(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// mcpCall calls a tool over TLS.
func mcpCall(t *testing.T, client *http.Client, url, token, tool string, args map[string]any) (int, string) {
	t.Helper()

	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}

	for k, v := range map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"} {
		r.Header.Set(k, v)
	}

	resp, err := client.Do(r)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	return resp.StatusCode, string(body)
}

// TestMCPEndpoint (M19): the endpoint shows an authorized person a deferred
// message of the running system over its own TLS listener, keeps out others,
// takes a rotated secret on SIGHUP, reports a stopped role, and neither
// stopping it nor killing it touches the mail.
func TestMCPEndpoint(t *testing.T) {
	ca := testpki.NewCA(t, "mcp")
	port := freePort(t)
	url := fmt.Sprintf("https://localhost:%d/mcp", port)

	var secret atomic.Value

	secret.Store("first")

	issuer := mcpIssuer(t, ca, url, &secret)

	var secretFile string

	e := startConfig(t, "1m", func(cfg, dir string) string {
		chain, key := ca.Server(t, "localhost").Write(t, dir)
		caFile := filepath.Join(dir, "ca.pem")
		secretFile = filepath.Join(dir, "mcp-secret")

		mcpWrite(t, caFile, string(ca.PEM))
		mcpWrite(t, secretFile, "first\n")

		if strings.Contains(cfg, "tls.profiles:") {
			t.Fatal("the template has TLS profiles of its own")
		}

		return cfg + fmt.Sprintf(`admin.roles:
  mcp:
    admin.permissions: [inspect]
    admin.users: ["%d"]
tls.profiles:
  mcp:
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
  issuer:
    tls.ca_file: %q
mcp.service:
  mcp.listen: "127.0.0.1:%d"
  mcp.tls_profile_ref: mcp
  mcp.oauth:
    mcp.resource: %q
    mcp.issuer: "https://login.example.test"
    mcp.clients: [cli]
    mcp.introspection_url: "%s/introspect"
    mcp.tls_profile_ref: issuer
    mcp.client_id: sp
    mcp.client_secret: "${file:%s}"
  mcp.principals:
    - mcp.group: ops
  mcp.instances:
    mx1:
      mcp.runtime_directory: "%s/run"
`, os.Getuid(), chain, key, caFile, port, url, issuer, secretFile, dir)
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "451 4.7.1 try again later" }
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	eventually(t, "deferral recorded", func() bool { return len(e.logLines("queue", "recipient outcome")) == 1 })

	e.run(build(t), "mcp")
	eventually(t, "endpoint ready", func() bool { return len(e.logLines("mcp", "mcp endpoint ready")) == 1 })

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
	job := map[string]any{"instance": "mx1", "qid": qid}

	want := func(what, tool string, args map[string]any, parts ...string) {
		t.Helper()

		status, body := mcpCall(t, client, url, mcpToken, tool, args)
		for _, p := range append(parts, `"structuredContent"`) {
			if status != http.StatusOK || !strings.Contains(body, p) {
				t.Fatalf("%s: %d %s", what, status, body)
			}
		}
	}

	want("overview", "instances_list", nil, `"role":"deliver"`, `"role":"receive"`, `"generation":"1"`)
	want("list", "jobs_list", map[string]any{"instance": "mx1", "limit": 10}, qid)
	want("job", "job_get", job, `"deferred"`, "ben@example.org")
	want("history", "job_history", job, "4.7.1")
	want("session", "session_decisions", map[string]any{"instance": "mx1", "queue_id": qid}, `"accepted"`)

	if status, body := mcpCall(t, client, url, "other", "jobs_list", map[string]any{"instance": "mx1"}); status != http.StatusUnauthorized {
		t.Fatalf("an invalid token: %d %s", status, body)
	}

	// The secret is rotated at the issuer first, then here.
	secret.Store("second")

	if status, _ := mcpCall(t, client, url, mcpToken, "jobs_list", map[string]any{"instance": "mx1"}); status != http.StatusServiceUnavailable {
		t.Fatalf("with the old secret: %d", status)
	}

	mcpWrite(t, secretFile, "second\n")
	e.hup(t, "mcp", "reload activated", 1)
	want("new secret", "jobs_list", map[string]any{"instance": "mx1"}, qid)

	if _, err := e.stop("deliver"); err != nil {
		t.Fatal(err)
	}

	want("a stopped role", "role_status", map[string]any{"instance": "mx1", "role": "deliver"}, `"unavailable"`, `"isError":true`)

	if n := len(e.logLines("mcp", "mcp access")); n < 8 {
		t.Errorf("%d access records", n)
	}

	for _, r := range e.logLines("mcp", "mcp access") {
		if s := fmt.Sprint(r); strings.Contains(s, mcpToken) || strings.Contains(s, qid) {
			t.Errorf("an access record holds a token or an argument: %s", s)
		}
	}

	e.kill("mcp")

	reply = send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
}
