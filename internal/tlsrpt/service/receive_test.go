package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/testlog"
)

// foreignReport is the example of RFC 8460 Appendix B, shortened.
const foreignReport = `{"organization-name":"Company-X\n","date-range":{"start-datetime":"2026-12-17T00:00:00Z","end-datetime":"2026-12-17T23:59:59Z"},
"contact-info":"sts-reporting@company-x.example","report-id":"5065427c","policies":[{"policy":{"policy-type":"sts","policy-string":["version: STSv1"],
"policy-domain":"Company-Y.example","mx-host":"*.mail.company-y.example"},"summary":{"total-successful-session-count":5326,"total-failure-session-count":303},
"failure-details":[{"result-type":"certificate-expired","failed-session-count":100},{"result-type":"certificate-expired","failed-session-count":200},{"result-type":"new=thing x","failed-session-count":3}]}]}`

func zipped(t *testing.T, s []byte) []byte {
	t.Helper()

	var b bytes.Buffer

	w := gzip.NewWriter(&b)
	_, _ = w.Write(s)

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return b.Bytes()
}

// kept lists the report files of a directory.
func kept(t *testing.T, dir string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(strings.ReplaceAll(dir, "[", `\[`), "*"+inboxSuffix+"*"))
	if err != nil {
		t.Fatal(err)
	}

	for i, f := range files {
		files[i] = filepath.Base(f)
	}

	return files
}

func sendReport(r *Receiver, typ string, body []byte) int {
	q := httptest.NewRequest(http.MethodPost, ReceivePath, bytes.NewReader(body))
	q.Header.Set("Content-Type", typ)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, q)

	return w.Code
}

// TestReceiveReports (M12.4): a report about an own domain is kept once and
// summed up in the log; anything else is refused and leaves no file.
func TestReceiveReports(t *testing.T) {
	var log testlog.Buffer

	dir := filepath.Join(t.TempDir(), "in[box") // no pattern
	clk := &clock{t: day0}

	b, err := OpenInbox("example", []string{"company-Y.example"}, dir, 1<<20, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	r := &Receiver{Inboxes: []*Inbox{b}, Log: slog.New(slog.NewTextHandler(&log, nil)), Telemetry: NewTelemetry(metrics.New(0))}
	js, gz := "application/tlsrpt+json; charset=utf-8", "application/tlsrpt+gzip"
	change := func(from, to string) []byte { return []byte(strings.Replace(foreignReport, from, to, 1)) }

	for _, tc := range []struct {
		what, typ string
		body      []byte
		want      int
	}{
		{"a report", gz, zipped(t, []byte(foreignReport)), http.StatusCreated},
		{"the same uncompressed", js, []byte(foreignReport), http.StatusOK},
		{"the same spelled otherwise", js, []byte(`{"policies":` + foreignReport[strings.Index(foreignReport, "[{\"policy\""):len(foreignReport)-1] + `, "report-id" : "5065427c", ` + foreignReport[1:strings.Index(foreignReport, `,"report-id"`)] + "}"), http.StatusOK},
		{"another domain", js, change("Company-Y", "company-z"), http.StatusForbidden},
		{"no domain name", js, change("Company-Y.example", `a\nb`), http.StatusBadRequest},
		{"a negative count", js, change("5326", "-1"), http.StatusBadRequest},
		{"an immense count", js, change("5326", "9000000000000000000"), http.StatusBadRequest},
		{"no policy", js, []byte(`{"date-range":{"start-datetime":"2026-12-17T00:00:00Z"},"policies":[]}`), http.StatusBadRequest},
		{"no JSON", js, []byte("x"), http.StatusBadRequest},
		{"no gzip", gz, []byte(foreignReport), http.StatusBadRequest},
		{"another type", "text/plain", []byte(foreignReport), http.StatusUnsupportedMediaType},
		{"a large body", js, bytes.Repeat([]byte(" "), maxReportBody+1), http.StatusRequestEntityTooLarge},
		{"a gzip bomb", gz, zipped(t, bytes.Repeat([]byte(" "), maxReportSize+1)), http.StatusRequestEntityTooLarge},
	} {
		if got := sendReport(r, tc.typ, tc.body); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.what, got, tc.want)
		}
	}

	files := kept(t, dir)
	if len(files) != 1 || !strings.HasPrefix(files[0], "20261218-") {
		t.Fatalf("kept %v", files)
	}

	f, _ := os.Open(filepath.Join(dir, files[0]))
	defer func() { _ = f.Close() }()

	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if raw, _ := io.ReadAll(zr); string(raw) != foreignReport {
		t.Errorf("kept %s", raw)
	}

	if out := log.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, `claimed_reporter=Company-X? policy_domain=company-y.example`) ||
		!strings.Contains(out, `successful=5326 failed=303 failures="certificate-expired=300 other=3"`) {
		t.Errorf("log: %s", out)
	}

	if _, err := OpenInbox("other", nil, dir, 1<<20, time.Hour, clk.now); err == nil {
		t.Error("two services share a directory")
	}

	b.close()

	checkInboxRestart(t, dir, clk)
}

func checkInboxRestart(t *testing.T, dir string, clk *clock) {
	t.Helper()

	// The names survive a restart, the retention applies, and unfinished
	// files go.
	_ = os.WriteFile(filepath.Join(dir, "20261218-ab.json.gz.tmp"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600)

	for _, tc := range []struct {
		at    time.Time
		files int
		have  int
	}{{day0.Add(7 * 24 * time.Hour), 1, 1}, {day0.Add(8 * 24 * time.Hour), 0, 0}} {
		clk.set(tc.at)

		b, err := OpenInbox("example", nil, dir, 1<<20, 7*24*time.Hour, clk.now)
		if err != nil {
			t.Fatal(err)
		}

		if files := kept(t, dir); len(files) != tc.files || len(b.have) != tc.have {
			t.Errorf("at %v: files %v, %d known", tc.at, files, len(b.have))
		}

		b.close()
	}
}

// TestReceiveBounds: a full directory and too many reports at once ask the
// sender to come back, and nothing already kept is lost for a new one.
func TestReceiveBounds(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: day0}

	b, err := OpenInbox("example", []string{"company-y.example"}, dir, 500, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	r := &Receiver{Inboxes: []*Inbox{b}, Log: slog.New(slog.DiscardHandler)}
	second := []byte(strings.Replace(foreignReport, "5065427c", "another", 1))

	for i, tc := range []struct {
		body []byte
		want int
	}{{[]byte(foreignReport), http.StatusCreated}, {second, http.StatusServiceUnavailable}} {
		if got := sendReport(r, "application/tlsrpt+json", tc.body); got != tc.want {
			t.Errorf("report %d: %d, want %d", i, got, tc.want)
		}
	}

	if files := kept(t, dir); len(files) != 1 {
		t.Errorf("kept %v", files)
	}

	for range maxReceiving {
		r.slots <- struct{}{}
	}

	if got := sendReport(r, "application/tlsrpt+json", second); got != http.StatusServiceUnavailable {
		t.Errorf("one too many: %d", got)
	}

	for range maxReceiving {
		<-r.slots
	}

	// Once the retention has passed there is room again.
	clk.set(day0.Add(9 * 24 * time.Hour))

	if got := sendReport(r, "application/tlsrpt+json", second); got != http.StatusCreated {
		t.Errorf("after the retention: %d", got)
	}
}

// TestServeUntil: a stop waits for the requests that run, also when their
// connections are closed after drainTime.
func TestServeUntil(t *testing.T) {
	for what, drain := range map[string]time.Duration{"within the drain time": drainTime, "beyond it": time.Millisecond} {
		t.Run(what, func(t *testing.T) {
			old := drainTime
			drainTime = drain

			defer func() { drainTime = old }()

			stopWhileServing(t)
		})
	}
}

func stopWhileServing(t *testing.T) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var ended atomic.Bool

	entered, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
		time.Sleep(50 * time.Millisecond)
		ended.Store(true)
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- serveUntil(ctx, ln, h, slog.New(slog.DiscardHandler)) }()
	go func() {
		if resp, err := http.Get("http://" + ln.Addr().String()); err == nil {
			_ = resp.Body.Close()
		}
	}()

	<-entered
	cancel()

	select {
	case err := <-done:
		t.Fatalf("stopped while a request runs: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(release)

	if err := <-done; err != nil || !ended.Load() {
		t.Errorf("%v, request ended %v", err, ended.Load())
	}
}

// brokenListener fails like a listener whose descriptor is gone.
type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) { return nil, errors.New("gone") }
func (brokenListener) Close() error              { return nil }

// TestListenerFailure: a listener that ends by itself is an error, a stopped
// one is none.
func TestListenerFailure(t *testing.T) {
	if err := serveUntil(t.Context(), brokenListener{}, http.NotFoundHandler(), slog.New(slog.DiscardHandler)); err == nil {
		t.Error("nobody learns of the failure")
	}
}
