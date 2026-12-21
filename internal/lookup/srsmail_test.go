package lookup

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// srsFake answers /v1/returns/validate with status and code, or with
// the target for a 200.
type srsFake struct {
	mu     sync.Mutex
	status int
	code   string
	// raw, when set, is the whole reply body; location its Location.
	raw      string
	location string
	bodies   []map[string]string
	auth     []string
}

func (f *srsFake) serve(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "srs")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "api.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string

		_ = json.NewDecoder(r.Body).Decode(&body)

		f.mu.Lock()
		f.bodies, f.auth = append(f.bodies, body), append(f.auth, r.Header.Get("Authorization"))
		status, code, raw, location := f.status, f.code, f.raw, f.location
		f.mu.Unlock()

		if location != "" {
			w.Header().Set("Location", location)
		}

		w.WriteHeader(status)

		if raw != "" {
			_, _ = w.Write([]byte(raw))

			return
		}

		if status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(map[string]string{"recipient": code, "issued_at": "2026-12-21T00:00:00Z", "expires_at": "2027-01-11T00:00:00Z"})

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": code})
	})}

	go func() { _ = srv.Serve(l) }()

	t.Cleanup(func() { _ = srv.Close() })

	return sock
}

// TestSRSMailReturns: an issued target is a hit, a refusal that names
// the address a miss, a refused token a permission error and anything
// else an error, so RCPT rejects only a forged or expired address.
func TestSRSMailReturns(t *testing.T) {
	f := &srsFake{}
	sock := f.serve(t)
	m := NewSRSMail(SRSMailConfig{Socket: sock, Token: "synthetic-token", MaxReply: 4096, LookupTimeout: 2 * time.Second}).Map(SRSReturnMap)

	for _, c := range []struct {
		status int
		code   string
		want   Kind
	}{
		{http.StatusOK, "user@origin.test", Hit},
		{http.StatusOK, "", Contract},
		{http.StatusForbidden, "invalid_srs_token", Miss},
		{http.StatusForbidden, "return_not_authorized", Miss},
		{http.StatusForbidden, "return_binding_mismatch", Miss},
		{http.StatusForbidden, "other_policy", Unavailable},
		// A miss code under a failure status is the failure.
		{http.StatusServiceUnavailable, "return_not_authorized", Unavailable},
		{http.StatusUnprocessableEntity, "invalid_srs_token", Unavailable},
		{http.StatusUnauthorized, "", Permission},
		{http.StatusBadRequest, "request_schema_invalid", Contract},
		{http.StatusServiceUnavailable, "store_unavailable", Unavailable},
	} {
		f.mu.Lock()
		f.status, f.code = c.status, c.code
		f.mu.Unlock()

		if r := m.Lookup(context.Background(), "SRS0=abcd=AA=origin.test=user@srs.example.test"); r.Kind != c.want {
			t.Errorf("%d %s: %v", c.status, c.code, r.Kind)
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if b := f.bodies[0]; b["mail_from"] != "" || b["recipient"] != "SRS0=abcd=AA=origin.test=user@srs.example.test" || f.auth[0] != "Bearer synthetic-token" {
		t.Fatalf("request %v %q", b, f.auth[0])
	}
}

// TestSRSMailReturnsMalformed: a success with an error status, trailing
// data or a reply over the limit is a contract error, never a hit.
func TestSRSMailReturnsMalformed(t *testing.T) {
	f := &srsFake{status: http.StatusOK}
	sock := f.serve(t)
	m := NewSRSMail(SRSMailConfig{Socket: sock, Token: "synthetic-token", MaxReply: 128, LookupTimeout: 2 * time.Second}).Map(SRSReturnMap)

	target := `"recipient":"user@origin.test"`
	for name, raw := range map[string]string{
		"error status": `{"status":"error","code":"invalid_srs_token",` + target + `}`,
		"code only":    `{"code":"x",` + target + `}`,
		"trailing":     `{` + target + `}{"x":`,
		"second value": `{` + target + `} {}`,
		"status only":  `{"status":"accepted",` + target + `}`,
		// Present though empty or null: no validation either.
		"null status":    `{"status":null,` + target + `}`,
		"empty code":     `{"code":"",` + target + `}`,
		"bad utf-8":      "{\"recipient\":\"us\xffer@origin.test\"}",
		"lone surrogate": `{"recipient":"\ud800@origin.test"}`,
		"no mailbox":     `{"recipient":"not-an-address"}`,
		"no domain":      `{"recipient":"user@"}`,
		"two ats":        `{"recipient":"user@@example.test"}`,
		"root domain":    `{"recipient":"user@."}`,
		"bad local":      `{"recipient":"us er@example.test"}`,
		"target twice":   `{` + target + `,"Recipient":"other@origin.test"}`,
		// A refusal that names a target or says it succeeded.
		"refusal with target":   "403" + `{"status":"error","code":"invalid_srs_token",` + target + `}`,
		"refusal accepted":      "403" + `{"status":"accepted","code":"invalid_srs_token"}`,
		"refusal without error": "403" + `{"code":"invalid_srs_token"}`,
		// Valid JSON within the limit, followed by more bytes.
		"over limit": `{` + target + `}` + strings.Repeat(" ", 200),
	} {
		status, body := http.StatusOK, raw
		if r, ok := strings.CutPrefix(raw, "403"); ok {
			status, body = http.StatusForbidden, r
		}

		f.mu.Lock()
		f.status, f.raw = status, body
		f.mu.Unlock()

		if r := m.Lookup(context.Background(), "SRS0=abcd=AA=origin.test=user@srs.example.test"); r.Kind != Contract {
			t.Errorf("%s: %v", name, r.Kind)
		}
	}

	f.mu.Lock()
	f.status, f.raw = http.StatusOK, `{`+target+`}`
	f.mu.Unlock()

	if r := m.Lookup(context.Background(), "SRS0=abcd=AA=origin.test=user@srs.example.test"); r.Kind != Hit {
		t.Fatalf("plain: %v", r.Kind)
	}
}

// TestSRSMailReturnsRedirect: a redirection is never followed, so the
// lookup is an error, never the answer of another request.
func TestSRSMailReturnsRedirect(t *testing.T) {
	f := &srsFake{status: http.StatusTemporaryRedirect, location: "/v1/returns/validate", raw: `{"status":"error","code":"moved"}`}
	sock := f.serve(t)
	m := NewSRSMail(SRSMailConfig{Socket: sock, Token: "synthetic-token", MaxReply: 4096, LookupTimeout: 2 * time.Second}).Map(SRSReturnMap)

	// A followed redirection would be a second request.
	if r := m.Lookup(context.Background(), "SRS0=abcd=AA=origin.test=user@srs.example.test"); r.Kind != Unavailable {
		t.Fatalf("redirect: %v", r.Kind)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.bodies) != 1 {
		t.Fatalf("requests %d", len(f.bodies))
	}
}

// TestSRSMailReturnsRefused: an unknown map, an implausible key and an
// unreachable service never hit.
func TestSRSMailReturnsRefused(t *testing.T) {
	s := NewSRSMail(SRSMailConfig{Socket: filepath.Join(t.TempDir(), "none.sock"), MaxReply: 4096, LookupTimeout: time.Second})

	if r := s.Map("other").Lookup(context.Background(), "a@b.test"); r.Kind != Config {
		t.Fatalf("unknown map: %v", r.Kind)
	}

	if r := s.Map(SRSReturnMap).Lookup(context.Background(), "a\r\n@b.test"); r.Kind != Miss {
		t.Fatalf("control characters: %v", r.Kind)
	}

	if r := s.Map(SRSReturnMap).Lookup(context.Background(), "a@b.test"); r.Kind != Unavailable {
		t.Fatalf("unreachable: %v", r.Kind)
	}
}
