package otlp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/croessner/switchpost/internal/metrics"
)

// node is a decoded Protobuf message: fields by number, each a list of
// raw values (bytes for length-delimited fields, the number otherwise).
type node map[protowire.Number][]any

func decode(t *testing.T, b []byte) node {
	t.Helper()

	n := node{}

	for len(b) > 0 {
		num, typ, l := protowire.ConsumeTag(b)
		if l < 0 {
			t.Fatalf("bad tag: %v", protowire.ParseError(l))
		}

		b = b[l:]

		switch typ {
		case protowire.BytesType:
			v, l := protowire.ConsumeBytes(b)
			if l < 0 {
				t.Fatal("bad bytes")
			}

			n[num] = append(n[num], v)
			b = b[l:]
		case protowire.Fixed64Type:
			v, l := protowire.ConsumeFixed64(b)
			if l < 0 {
				t.Fatal("bad fixed64")
			}

			n[num] = append(n[num], v)
			b = b[l:]
		case protowire.VarintType:
			v, l := protowire.ConsumeVarint(b)
			if l < 0 {
				t.Fatal("bad varint")
			}

			n[num] = append(n[num], v)
			b = b[l:]
		default:
			t.Fatalf("unexpected wire type %d", typ)
		}
	}

	return n
}

func (n node) msgs(t *testing.T, f protowire.Number) []node {
	t.Helper()

	var out []node
	for _, v := range n[f] {
		out = append(out, decode(t, v.([]byte)))
	}

	return out
}

func (n node) str(f protowire.Number) string {
	if len(n[f]) == 0 {
		return ""
	}

	return string(n[f][0].([]byte))
}

func attrs(t *testing.T, n node, f protowire.Number) map[string]string {
	t.Helper()

	m := map[string]string{}
	for _, kv := range n.msgs(t, f) {
		m[kv.str(kvKey)] = kv.msgs(t, kvValue)[0].str(anyString)
	}

	return m
}

func packed(t *testing.T, b []byte) []uint64 {
	t.Helper()

	var out []uint64

	for len(b) > 0 {
		v, l := protowire.ConsumeFixed64(b)
		if l < 0 {
			t.Fatal("bad packed fixed64")
		}

		out = append(out, v)
		b = b[l:]
	}

	return out
}

// TestEncode (M4.5 WP-4d): the request follows opentelemetry-proto v1:
// the resource and scope, a counter as a cumulative monotonic sum from
// the start, a gauge, a histogram with per-bucket counts and its
// overflow bucket, label pairs as attributes, and a gauge never set
// left out.
func TestEncode(t *testing.T) {
	reg := metrics.New(0)
	reg.Counter("switchpost_a_total", "A counter.", "route").Add(3, "relay")
	reg.Gauge("switchpost_g", "A gauge.").Set(2.5)
	reg.Gauge("switchpost_unset", "Never set.")
	h := reg.Histogram("switchpost_h_seconds", "A histogram.", []float64{1, 10})
	h.Observe(0.5)
	h.Observe(5)
	h.Observe(50)

	b := Encode(reg.Snapshot(), []Attribute{{"service.name", "switchpost"}, {"switchpost.role", "deliver"}}, "switchpost", "v1", 100, 200)

	req := decode(t, b)
	rm := req.msgs(t, reqResourceMetrics)[0]

	if a := attrs(t, rm.msgs(t, rmResource)[0], resAttributes); a["service.name"] != "switchpost" || a["switchpost.role"] != "deliver" {
		t.Fatalf("resource %v", a)
	}

	sm := rm.msgs(t, rmScopeMetrics)[0]
	if sc := sm.msgs(t, smScope)[0]; sc.str(scopeName) != "switchpost" || sc.str(scopeVersion) != "v1" {
		t.Fatal("scope")
	}

	got := map[string]node{}
	for _, m := range sm.msgs(t, smMetrics) {
		got[m.str(metricName)] = m
	}

	if _, ok := got["switchpost_unset"]; ok || len(got) != 3 {
		t.Fatalf("metrics %v", got)
	}

	checkSum(t, got["switchpost_a_total"])
	checkGauge(t, got["switchpost_g"])
	checkHistogram(t, got["switchpost_h_seconds"])
}

// checkSum checks the counter: a cumulative monotonic sum.
func checkSum(t *testing.T, m node) {
	t.Helper()

	sum := m.msgs(t, metricSum)[0]
	if sum[temporality][0] != uint64(cumulative) || sum[monotonic][0] != uint64(1) {
		t.Fatal("sum not cumulative and monotonic")
	}

	// The reserved overflow series comes along at zero, as in the text
	// exposition.
	var p node

	for _, dp := range sum.msgs(t, dataPoints) {
		if attrs(t, dp, ndpAttributes)["route"] == "relay" {
			p = dp
		}
	}

	if p[ndpStart][0] != uint64(100) || p[ndpTime][0] != uint64(200) || math.Float64frombits(p[ndpAsDouble][0].(uint64)) != 3 || attrs(t, p, ndpAttributes)["route"] != "relay" {
		t.Fatalf("counter point %v", p)
	}
}

// checkGauge checks the gauge: no start time.
func checkGauge(t *testing.T, m node) {
	t.Helper()

	g := m.msgs(t, metricGauge)[0].msgs(t, dataPoints)[0]
	if len(g[ndpStart]) != 0 || math.Float64frombits(g[ndpAsDouble][0].(uint64)) != 2.5 {
		t.Fatalf("gauge point %v", g)
	}
}

// checkHistogram checks per-bucket counts with the overflow bucket.
func checkHistogram(t *testing.T, m node) {
	t.Helper()

	hist := m.msgs(t, metricHistogram)[0]
	hp := hist.msgs(t, dataPoints)[0]

	if hist[temporality][0] != uint64(cumulative) || hp[hdpCount][0] != uint64(3) || math.Float64frombits(hp[hdpSum][0].(uint64)) != 55.5 {
		t.Fatalf("histogram %v", hp)
	}

	if c := packed(t, hp[hdpBuckets][0].([]byte)); len(c) != 3 || c[0] != 1 || c[1] != 1 || c[2] != 1 {
		t.Fatalf("bucket counts %v", c)
	}

	if bs := packed(t, hp[hdpBounds][0].([]byte)); len(bs) != 2 || math.Float64frombits(bs[0]) != 1 || math.Float64frombits(bs[1]) != 10 {
		t.Fatalf("bounds %v", bs)
	}
}

// collector is a test OTLP receiver.
type collector struct {
	mu     sync.Mutex
	status int
	answer []byte
	auth   []string
	bodies int
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()

	_, _ = io.Copy(io.Discard, r.Body)

	c.bodies++
	c.auth = append(c.auth, r.Header.Get("Authorization"))

	if r.Header.Get("Content-Type") != "application/x-protobuf" {
		w.WriteHeader(http.StatusUnsupportedMediaType)

		return
	}

	w.WriteHeader(c.status)
	_, _ = w.Write(c.answer)
}

func counterValue(t *testing.T, reg *metrics.Registry, result string) float64 {
	t.Helper()

	for _, f := range reg.Snapshot() {
		if f.Name != "switchpost_otlp_exports_total" {
			continue
		}

		for _, s := range f.Series {
			if s.Values[0] == result {
				return s.Value
			}
		}
	}

	return 0
}

// TestRun (M4.5 WP-4d): exports carry the bearer token read at every
// export; a refusal, a partial rejection and a redirect count as failed
// exports, logged once until one succeeds again; the role's context
// ending sends one last export.
func TestRun(t *testing.T) {
	c := &collector{status: http.StatusOK}

	srv := httptest.NewServer(c)
	defer srv.Close()

	var logs strings.Builder

	reg := metrics.New(0)
	tokens := 0
	cfg := Config{
		Endpoint: srv.URL + "/v1/metrics", Interval: 20 * time.Millisecond, Start: time.Now(),
		Log:   slog.New(slog.NewTextHandler(&syncWriter{w: &logs}, nil)),
		Token: func() (string, error) { tokens++; return "tok", nil },
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { defer close(done); Run(ctx, cfg, reg) }()

	wait := func(cond func() bool) {
		t.Helper()

		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatal("timed out")
			}

			time.Sleep(5 * time.Millisecond)
		}
	}

	wait(func() bool { return counterValue(t, reg, "ok") >= 2 })

	// A partial rejection (partial_success.rejected_data_points = 4).
	c.mu.Lock()
	c.answer = protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 4))
	c.mu.Unlock()
	wait(func() bool { return counterValue(t, reg, "failed") >= 2 })

	c.mu.Lock()
	c.answer, c.status = nil, http.StatusServiceUnavailable
	c.mu.Unlock()

	n := counterValue(t, reg, "failed")

	wait(func() bool { return counterValue(t, reg, "failed") >= n+2 })

	c.mu.Lock()
	c.status = http.StatusOK
	c.mu.Unlock()

	n = counterValue(t, reg, "ok")

	wait(func() bool { return counterValue(t, reg, "ok") > n })

	c.mu.Lock()
	before := c.bodies
	c.mu.Unlock()

	cancel()
	<-done

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.bodies != before+1 {
		t.Errorf("%d exports at stop, want one", c.bodies-before)
	}

	for _, a := range c.auth {
		if a != "Bearer tok" {
			t.Fatalf("authorization %q", a)
		}
	}

	if tokens != c.bodies {
		t.Errorf("token read %d times for %d exports", tokens, c.bodies)
	}

	l := logs.String()
	// One warning per cause: the rejection, then the 503.
	if strings.Count(l, "OTLP export failed") != 2 || strings.Count(l, "OTLP export succeeded again") != 1 || strings.Contains(l, "tok") {
		t.Fatalf("logs:\n%s", l)
	}
}

// TestRunNoRedirect: a redirect is a failed export, so the token never
// follows it to another address.
func TestRunNoRedirect(t *testing.T) {
	other := &collector{status: http.StatusOK}

	target := httptest.NewServer(other)
	defer target.Close()

	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	reg := metrics.New(0)
	cfg := Config{Endpoint: srv.URL, Interval: time.Hour, Start: time.Now(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Token: func() (string, error) { return "tok", nil }}

	if err := export(context.Background(), cfg, []*metrics.Registry{reg}); err == nil || other.bodies != 0 {
		t.Fatalf("redirect followed: %v, %d", err, other.bodies)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.w.Write(p)
}

// TestExportAnswers: only 200 with an empty body or
// a well-formed OTLP response counts as an export; another 2xx, an HTML
// page and a truncated answer are failures.
func TestExportAnswers(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
		ok   bool
	}{
		{"empty", func(http.ResponseWriter, *http.Request) {}, true},
		{"empty partial success", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), nil))
		}, true},
		{"accepted", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }, false},
		{"html", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>ok</html>")) }, false},
		{"truncated", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte{0x0a})
		}, false},
	}

	for _, c := range cases {
		srv := httptest.NewServer(c.h)
		cfg := Config{Endpoint: srv.URL, Interval: time.Hour, Start: time.Now(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

		err := export(context.Background(), cfg, []*metrics.Registry{metrics.New(0)})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}

		srv.Close()
	}
}

// TestRetryAfter: a 429 or 503 with Retry-After holds
// the next exports back, capped at five minutes; another status does not.
func TestRetryAfter(t *testing.T) {
	cases := []struct {
		code   int
		header string
		want   time.Duration
	}{
		{http.StatusTooManyRequests, "60", time.Minute},
		{http.StatusServiceUnavailable, "86400", maxRetryAfter},
		{http.StatusServiceUnavailable, "soon", 0},
		{http.StatusBadGateway, "60", 0},
		{http.StatusTooManyRequests, "", 0},
		{http.StatusTooManyRequests, "10000000000", maxRetryAfter},
		{http.StatusTooManyRequests, "99999999999999999999999", maxRetryAfter},
		{http.StatusTooManyRequests, "0", 0},
	}

	for _, c := range cases {
		r := &http.Response{StatusCode: c.code, Header: http.Header{}}
		if c.header != "" {
			r.Header.Set("Retry-After", c.header)
		}

		if got := retryAfter(r); got != c.want {
			t.Errorf("%d %q: %v, want %v", c.code, c.header, got, c.want)
		}
	}

	// A date in the past waits nothing.
	r := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"Wed, 21 Oct 2015 07:28:00 GMT"}}}
	if got := retryAfter(r); got != 0 {
		t.Errorf("past date: %v", got)
	}

	// Run skips its ticks while the collector throttles.
	c := &collector{status: http.StatusTooManyRequests}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		c.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		Run(ctx, Config{Endpoint: srv.URL, Interval: 10 * time.Millisecond, Start: time.Now(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, metrics.New(0))
	}()

	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done

	c.mu.Lock()
	defer c.mu.Unlock()

	// The first export and the last one at stop, nothing in between.
	if c.bodies != 2 {
		t.Fatalf("%d exports while throttled", c.bodies)
	}
}

// TestCauseOf: each stage of a failure is its own
// cause, so fixing one exposes the next in the log.
func TestCauseOf(t *testing.T) {
	cfg := Config{Endpoint: "https://127.0.0.1:1/v1/metrics", Version: "test"}

	cfg.Token = func() (string, error) { return "", errors.New("otel.credentials: cannot open the file") }
	a := causeOf(export(context.Background(), cfg, []*metrics.Registry{metrics.New(0)}))

	cfg.Token = func() (string, error) { return "t", nil }
	cfg.TLS = func() (*tls.Config, error) { return nil, errors.New("no such profile") }
	b := causeOf(export(context.Background(), cfg, []*metrics.Registry{metrics.New(0)}))

	cfg.TLS = nil
	c := causeOf(export(context.Background(), cfg, []*metrics.Registry{metrics.New(0)}))

	if a != "credentials" || b != "tls" || c != "connection" {
		t.Fatalf("causes %q %q %q", a, b, c)
	}
}

// TestRunFamilies: the exporter's own series, which the shipped alert
// rules read, exist from the start, primed at 0.
func TestRunFamilies(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join("..", "..", "..", "contrib", "prometheus", "switchpost-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}

	reg := metrics.New(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Run(ctx, Config{Endpoint: "https://127.0.0.1:1/v1/metrics", Interval: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, reg)

	have := map[string]bool{}
	for _, f := range reg.Snapshot() {
		have[f.Name] = len(f.Series) > 0
	}

	names := regexp.MustCompile(`switchpost_otlp_[a-z0-9_]+`).FindAllString(string(rules), -1)
	if len(names) == 0 {
		t.Fatal("no exporter series in the alert rules")
	}

	for _, n := range names {
		if !have[n] {
			t.Errorf("the alert rules read %s, which the exporter does not export", n)
		}
	}
}
