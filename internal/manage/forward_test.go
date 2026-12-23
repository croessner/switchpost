//go:build unix

package manage

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
)

// TestForward (M16.3): the queue manager passes a remote operator's request on with
// the operator's name and rights; a role believes that from the queue manager only.
func TestForward(t *testing.T) {
	uid := ipc.ServerUID(-1)
	dir := t.TempDir()

	if len(dir) > 70 {
		var err error
		if dir, err = os.MkdirTemp("/tmp", "spm"); err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.DiscardHandler)
	role := &Server{Instance: "mx1", Role: "cleanup", Agent: &uid, Log: log, Revision: func() string { return "r1" }, Generation: func() uint64 { return 4 }}

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { defer close(done); _ = role.ServeLocal(ctx, dir) }()

	defer func() { stop(); <-done }()

	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, Socket("cleanup"))); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}

	hub := &Server{Instance: "mx1", Role: "queue", Log: log, Grants: map[uint32][]string{7: {PermInspect}, 8: {PermActivate}}}
	hub.AddForward(func(r string) *Client {
		return &Client{Socket: filepath.Join(dir, Socket(r)), Server: uid, Instance: "mx1", Timeout: time.Second}
	})

	ask := func(by uint32, method, path string) (int, string) {
		w := httptest.NewRecorder()
		hub.Handler().ServeHTTP(w, httptest.NewRequestWithContext(WithUID(t.Context(), by), method, path, strings.NewReader("{}")))

		return w.Code, w.Body.String()
	}

	if code, body := ask(7, "GET", "/v1/roles/cleanup/status"); code != http.StatusOK || !strings.Contains(body, `"role":"cleanup"`) || !strings.Contains(body, `"principal":"uid=7"`) || !strings.Contains(body, `"permissions":["inspect"]`) {
		t.Errorf("status: %d %s", code, body)
	}

	for _, tc := range []struct {
		by           uint32
		method, path string
		code         int
	}{
		{8, "GET", "/v1/roles/cleanup/status", 403}, {7, "POST", "/v1/roles/cleanup/config/prepare", 403}, {7, "GET", "/v1/roles/other/status", 404},
		{7, "GET", "/v1/roles/deliver/status", 503}, {8, "POST", "/v1/roles/cleanup/config/rollback", 400},
	} {
		if code, body := ask(tc.by, tc.method, tc.path); code != tc.code {
			t.Errorf("%s by %d: %d %s", tc.path, tc.by, code, body)
		}
	}

	// Anybody else who names an operator is nobody.
	for _, agent := range []*uint32{nil, new(uint32)} {
		s := &Server{Instance: "mx1", Role: "cleanup", Agent: agent, Log: log, Grants: map[uint32][]string{9: {PermInspect}}}
		r := httptest.NewRequestWithContext(WithUID(t.Context(), 9), "GET", "/v1/status", nil)
		r.Header.Set(principalHeader, "ops.example.test")
		r.Header.Set(permissionsHeader, "inspect,activate")

		w := httptest.NewRecorder()
		if s.Handler().ServeHTTP(w, r); w.Code != http.StatusForbidden {
			t.Errorf("a claimed operator: %d", w.Code)
		}
	}
}
