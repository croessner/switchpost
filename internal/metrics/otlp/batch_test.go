package otlp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/timing"
)

// batches is a collector that answers each request with the next status,
// the last one from then on.
type batches struct {
	mu     sync.Mutex
	status []int
	bodies [][]byte
	hold   chan struct{}
}

func (c *batches) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)

	if c.hold != nil {
		<-c.hold
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	code := c.status[0]
	if len(c.status) > 1 {
		c.status = c.status[1:]
	}

	if code == http.StatusOK {
		c.bodies = append(c.bodies, b)
	}

	w.WriteHeader(code)
}

func (c *batches) records(t *testing.T) []node {
	t.Helper()

	c.mu.Lock()
	defer c.mu.Unlock()

	var out []node
	for _, b := range c.bodies {
		out = append(out, decode(t, b).msgs(t, reqResourceMetrics)[0].msgs(t, rmScopeMetrics)[0].msgs(t, smMetrics)...)
	}

	return out
}

func batchFixture(t *testing.T, c *batches) (Config, *Signals, *metrics.Registry) {
	t.Helper()

	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)

	reg := metrics.New(0)

	return Config{Endpoint: srv.URL, Scope: "switchpost", Version: "1", Resource: []Attribute{{"service.name", "sp"}}, Log: slog.New(slog.DiscardHandler)}, NewSignals(reg), reg
}

var quick = BatchConfig{Buffer: 64, Batch: 4, Interval: 20 * time.Millisecond, Timeout: time.Second}

func span(name string) timing.SpanData {
	c := timing.NewContext()

	return timing.SpanData{Context: c, Parent: timing.SpanID{1}, Name: name, Start: time.Unix(1, 0), End: time.Unix(2, 0), Failed: name == "failed", Server: name == "server",
		Attrs: []timing.Attr{{Key: "switchpost.route", Value: "relay"}}, Links: []timing.SpanContext{timing.NewContext()}}
}

func has(t *testing.T, reg *metrics.Registry, line string) bool {
	t.Helper()

	var b strings.Builder
	if err := reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	return strings.Contains(b.String(), line+"\n")
}

// checkSpan compares an encoded span with its data.
func checkSpan(t *testing.T, g node, s timing.SpanData) {
	t.Helper()

	id := func(n node, f protowire.Number) string { return string(n[f][0].([]byte)) }
	l := g.msgs(t, spanLinks)[0]

	if id(g, spanTraceID) != string(s.Context.Trace[:]) || id(g, spanSpanID) != string(s.Context.Span[:]) || id(g, spanParentID) != string(s.Parent[:]) ||
		id(l, spanTraceID) != string(s.Links[0].Trace[:]) || g.str(spanName) != s.Name {
		t.Errorf("span %s: %v", s.Name, g)
	}

	if g[spanStart][0] != uint64(1e9) || g[spanEnd][0] != uint64(2e9) || attrs(t, g, spanAttrs)["switchpost.route"] != "relay" {
		t.Errorf("span %s fields: %v", s.Name, g)
	}

	if (g[spanKind][0] == uint64(kindServer)) != s.Server || (len(g[spanStatus]) == 1) != s.Failed {
		t.Errorf("span %s kind and status: %v", s.Name, g)
	}
}

// TestSpans: spans reach the collector with their identifiers, times,
// links and status; a throttled batch is sent again once, none is doubled.
func TestSpans(t *testing.T) {
	c := &batches{status: []int{http.StatusServiceUnavailable, http.StatusOK}}
	cfg, sig, reg := batchFixture(t, c)

	x := NewSpans(cfg, quick, sig)
	want := []timing.SpanData{span("server"), span("failed"), span("plain")}

	for _, s := range want {
		x.Span(s)
	}

	// The retry comes with the next interval.
	for range 200 {
		if len(c.records(t)) > 0 {
			break
		}

		time.Sleep(10 * time.Millisecond)
	}

	x.Close()

	got := c.records(t)
	if len(got) != len(want) {
		t.Fatalf("%d spans, want %d", len(got), len(want))
	}

	for i, s := range want {
		checkSpan(t, got[i], s)
	}

	if !has(t, reg, `switchpost_telemetry_batches_total{signal="traces",result="failed"} 1`) {
		t.Error("the refused request is not counted")
	}
}

// TestBatchLoss: a collector that hangs never blocks the caller; what does
// not fit or cannot be sent is counted, once per record.
func TestBatchLoss(t *testing.T) {
	c := &batches{status: []int{http.StatusOK}, hold: make(chan struct{})}
	cfg, sig, reg := batchFixture(t, c)

	defer close(c.hold)

	small := BatchConfig{Buffer: 16, Batch: 4, Interval: time.Hour, Timeout: 100 * time.Millisecond}
	x := NewSpans(cfg, small, sig)

	begin := time.Now()

	for range 200 {
		x.Span(span("s"))
	}

	if d := time.Since(begin); d > time.Second {
		t.Fatalf("adding took %v", d)
	}

	x.Close()

	var lost float64

	for _, f := range reg.Snapshot() {
		if f.Name == "switchpost_telemetry_dropped_total" {
			for _, s := range f.Series {
				lost += s.Value
			}
		}
	}

	if lost != 200 {
		t.Fatalf("%v records counted as lost, want 200", lost)
	}
}

// TestBatchShutdown: a request that hangs ends with the close deadline,
// not with its own longer one.
func TestBatchShutdown(t *testing.T) {
	c := &batches{status: []int{http.StatusOK}, hold: make(chan struct{})}
	cfg, sig, reg := batchFixture(t, c)

	defer close(c.hold)

	x := NewSpans(cfg, BatchConfig{Buffer: 16, Batch: 1, Interval: time.Hour, Timeout: time.Minute}, sig)
	x.Span(span("s"))
	time.Sleep(50 * time.Millisecond)

	begin := time.Now()

	x.Close()

	if d := time.Since(begin); d > closeTime+time.Second {
		t.Fatalf("closing took %v", d)
	}

	if !has(t, reg, `switchpost_telemetry_dropped_total{signal="traces",reason="shutdown"} 1`) {
		t.Error("the cut record is not counted")
	}
}

// TestPartialRejection: only the records the collector refused are lost.
func TestPartialRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(message(nil, 1, varint(nil, 1, 1)))
	}))
	defer srv.Close()

	reg := metrics.New(0)
	x := NewSpans(Config{Endpoint: srv.URL, Log: slog.New(slog.DiscardHandler)}, quick, NewSignals(reg))

	for range 3 {
		x.Span(span("s"))
	}

	x.Close()

	if !has(t, reg, `switchpost_telemetry_dropped_total{signal="traces",reason="export_failed"} 1`) {
		t.Error("lost records counted wrongly")
	}
}

// TestRecords: the local log is written unchanged whatever the export
// does; the copy carries level, text, attributes by group and the span.
func TestRecords(t *testing.T) {
	c := &batches{status: []int{http.StatusOK}}
	cfg, sig, _ := batchFixture(t, c)
	x := NewRecords(cfg, quick, sig)

	var plain, teed bytes.Buffer

	opts := &slog.HandlerOptions{Level: slog.LevelInfo, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}

		return a
	}}

	for _, l := range []*slog.Logger{slog.New(slog.NewJSONHandler(&plain, opts)), slog.New(x.Tee(slog.NewJSONHandler(&teed, opts)))} {
		l = l.With("role", "queue")
		l.Debug("not shown")
		l.WithGroup("job").Warn("message queued", "queue_id", "Q1", slog.Group("n", "bytes", 5), "took", time.Second)
		l.ErrorContext(context.Background(), "stopped")
	}

	x.Close()

	if plain.String() != teed.String() || plain.Len() == 0 {
		t.Fatalf("local log differs:\n%s\n%s", plain.String(), teed.String())
	}

	got := c.records(t)
	if len(got) != 2 {
		t.Fatalf("%d records", len(got))
	}

	a := attrs(t, got[0], logAttrs)
	if a["role"] != "queue" || a["job.queue_id"] != "Q1" || a["job.n.bytes"] != "5" || a["job.took"] != "1s" || got[0][logSeverity][0] != uint64(13) || got[0].msgs(t, logBody)[0].str(anyString) != "message queued" || got[1][logSeverity][0] != uint64(17) {
		t.Fatalf("record %v %v", a, got[0])
	}
}
