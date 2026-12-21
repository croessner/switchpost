//go:build e2e && unix

package e2e

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// hookPeer is a synthetic MTA Hooks scanner over HTTPS (draft-03): it
// confirms the requested subscriptions, records requests and answers
// RCPT and data requests with fixed patches. It sees only synthetic
// mail and a synthetic token.
type hookPeer struct {
	srv *httptest.Server

	mu        sync.Mutex
	stages    []string
	contexts  map[string]bool // MTA-Hooks-Context values seen
	auth      bool            // every request carried the bearer token
	deleted   int
	sawExt    bool // the data request carried the rcpt stage's extension data
	sawFailed bool // the data request listed the rejected recipient as failed
}

func startHookPeer(t *testing.T) *hookPeer {
	t.Helper()

	p := &hookPeer{contexts: map[string]bool{}, auth: true}
	mux := http.NewServeMux()

	authOK := func(r *http.Request) bool {
		ok := r.Header.Get("Authorization") == "Bearer synthetic-e2e-hook-token"

		p.mu.Lock()
		p.auth = p.auth && ok
		p.mu.Unlock()

		return ok
	}

	mux.HandleFunc("GET /.well-known/mta-hooks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "1.0", "registration": "/v1/registrations", "serialization": []string{"application/json"}})
	})
	mux.HandleFunc("POST /v1/registrations", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		var req map[string]any

		_ = json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Location", "/v1/registrations/e2e")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "e2e", "hookEndpoint": "/v1/hooks/e2e", "serialization": "application/json",
			"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "subscriptions": req["subscriptions"],
		})
	})
	mux.HandleFunc("DELETE /v1/registrations/e2e", func(w http.ResponseWriter, r *http.Request) {
		authOK(r)

		p.mu.Lock()
		p.deleted++
		p.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/hooks/e2e", p.hook(authOK))

	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)

	return p
}

func (p *hookPeer) hook(authOK func(*http.Request) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) || r.Header.Get("MTA-Hooks-Registration") != "e2e" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		var body map[string]any

		_ = json.NewDecoder(r.Body).Decode(&body)

		stage, _ := body["stage"].(string)

		p.mu.Lock()
		p.stages = append(p.stages, stage)
		p.contexts[r.Header.Get("MTA-Hooks-Context")] = true
		p.mu.Unlock()

		patch := ""

		switch stage {
		case "rcpt":
			env, _ := body["envelope"].(map[string]any)
			to, _ := env["to"].([]any)
			last, _ := to[len(to)-1].(map[string]any)

			if last["address"] == "blocked@example.test" {
				patch = `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":550,"enhancedCode":"5.7.1","message":"blocked"}}]`
			} else {
				patch = `[{"op":"add","path":"/ext/org.example.e2e","value":{"rcpt":"checked"}}]`
			}
		case "data":
			p.noteData(body)

			patch = `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Hook-Scan","value":" clean"}}]`
		}

		if patch == "" {
			w.WriteHeader(http.StatusNoContent)

			return
		}

		w.Header().Set("Content-Type", "application/json-patch+json")
		_, _ = io.WriteString(w, patch)
	}
}

func (p *hookPeer) noteData(body map[string]any) {
	ext, _ := body["ext"].(map[string]any)
	env, _ := body["envelope"].(map[string]any)
	to, _ := env["to"].([]any)

	p.mu.Lock()
	defer p.mu.Unlock()

	p.sawExt = ext["org.example.e2e"] != nil

	for _, r := range to {
		if m, _ := r.(map[string]any); m["address"] == "blocked@example.test" && m["status"] == "failed" {
			p.sawFailed = true
		}
	}
}

// TestHookScanner runs the real roles with one registration over HTTPS
// found by discovery, at RCPT and at the end of DATA: a scanner refusal
// rejects one recipient, extension data reaches the data stage, the
// header the scanner adds reaches the mailbox, and stopping receive
// deletes the registration (draft-03 §§3, 4.2, 4.4, 5.8, 6.4).
func TestHookScanner(t *testing.T) {
	p := startHookPeer(t)

	e := startConfig(t, "1m", func(cfg, dir string) string {
		ca := filepath.Join(dir, "hook-ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}

		token := filepath.Join(dir, "hook-token")
		if err := os.WriteFile(token, []byte("synthetic-e2e-hook-token\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		top := fmt.Sprintf("tls.profiles:\n  hook-client:\n    tls.ca_file: %q\n", ca)
		block := fmt.Sprintf(`    hooks.registrations:
      e2e:
        hooks.discovery_url: "%s/.well-known/mta-hooks"
        hooks.tls_profile_ref: hook-client
        hooks.bearer: "${file:%s}"
        hooks.timeout: "5s"
        hooks.subscriptions:
          - hooks.stages: [rcpt]
            hooks.properties: [/envelope, /ext]
            hooks.grants:
              - hooks.path: /action
                hooks.values: [accept, reject]
              - hooks.path: /response
              - hooks.path: /response/delayMs
                hooks.max: 0
              - hooks.path: /ext/org.example.e2e
                hooks.max: 1024
          - hooks.stages: [data]
            hooks.properties: [/envelope, /ext, /message/headers]
            hooks.grants:
              - hooks.path: /message/headers
    smtpd.rcpt_rules:
      - smtpd.mta_hook_ref: e2e
    smtpd.end_of_message_rules:
      - smtpd.mta_hook_ref: e2e
    smtpd.limits:`, p.srv.URL, token)

		return top + strings.Replace(cfg, "    smtpd.limits:", block, 1)
	})

	c := e.dial()
	expect(t, c.cmd("EHLO client.example.test"), "250")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<blocked@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: hook\r\nFrom: sender@example.org\r\n\r\nsynthetic body\r\n."), "250 2.0.0 Queued as ")
	expect(t, c.cmd("QUIT"), "221")

	got := e.lmtp.wait(t, 1)
	if len(got[0].to) != 1 || got[0].to[0] != "user@example.test" || !strings.Contains(got[0].data, "X-Hook-Scan: clean\r\nSubject: hook\r\n") {
		t.Fatalf("mailbox delivery: to %v, content %q", got[0].to, got[0].data)
	}

	if _, err := e.stop("receive"); err != nil {
		t.Fatalf("stop receive: %v", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if strings.Join(p.stages, " ") != "rcpt rcpt data" || !p.auth || len(p.contexts) != 1 || p.contexts[""] {
		t.Errorf("requests: stages %v, authenticated %v, contexts %v", p.stages, p.auth, p.contexts)
	}

	if !p.sawExt || !p.sawFailed {
		t.Errorf("data request: extension data %v, failed recipient %v", p.sawExt, p.sawFailed)
	}

	if p.deleted != 1 {
		t.Errorf("registration deletions: %d", p.deleted)
	}
}
