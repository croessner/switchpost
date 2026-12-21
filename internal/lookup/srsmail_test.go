package lookup

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
	bodies []map[string]string
	auth   []string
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
		status, code := f.status, f.code
		f.mu.Unlock()

		w.WriteHeader(status)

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
