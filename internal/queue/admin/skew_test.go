package admin

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// skewClient is a client of a server on a Unix socket that answers as h
// does.
func skewClient(t *testing.T, h http.Handler) *Client {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "spk")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	l, err := net.Listen("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(h)
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)

	return &Client{Socket: l.Addr().String(), Server: uint32(os.Getuid())}
}

// TestVersionSkew (release gate 10): an older queue manager says that it
// has no such operation, which is not an unknown job, and refuses a
// request with a field it does not know instead of ignoring it; the client
// reads an answer to which a newer queue manager added fields.
func TestVersionSkew(t *testing.T) {
	h := newHarness(t)

	if code, b := h.do(100, http.MethodGet, "/v1/later", nil); code != http.StatusNotFound || !strings.Contains(string(b), "no such operation") {
		t.Fatalf("operation of a newer version: %d %s", code, b)
	}

	later := map[string]any{"reason": "r", "expected_version": testJobVersion(t, h), "until": "tomorrow"}
	if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/hold", later); code != http.StatusBadRequest || !strings.Contains(string(b), CodeInvalid) {
		t.Fatalf("field of a newer version: %d %s", code, b)
	}

	delete(later, "until")

	if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/hold", later); code != http.StatusOK {
		t.Fatalf("the same request without it: %d %s", code, b)
	}

	newer := skewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"instance":"mx1","generation":"3","uid":7,"permissions":["inspect","future"],"future":{"a":[1]}}`))
	}))
	if s, err := newer.Status(context.Background()); err != nil || s.Instance != "mx1" || s.Generation != "3" {
		t.Fatalf("answer of a newer version: %+v %v", s, err)
	}
}

// testJobVersion is the version inspect shows for the harness's job.
func testJobVersion(t *testing.T, h *harness) string {
	t.Helper()

	_, b := h.do(200, http.MethodGet, "/v1/jobs/Q1", nil)

	var j Job
	if err := json.Unmarshal(b, &j); err != nil || j.Version == "" {
		t.Fatalf("inspect: %v %s", err, b)
	}

	return j.Version
}
