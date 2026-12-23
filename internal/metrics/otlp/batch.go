package otlp

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/timing"
)

// BatchConfig bounds the asynchronous export of spans or log records.
type BatchConfig struct {
	// Buffer is the most records that wait; a further one is dropped and
	// counted. Batch is the most one request carries.
	Buffer, Batch int
	// Interval is the longest a record waits for its batch, Timeout the
	// deadline of one request.
	Interval, Timeout time.Duration
}

// Signals count the losses and requests of the batched signals.
type Signals struct {
	dropped, exports *metrics.Counter
}

// NewSignals registers the families; a nil registry registers none.
func NewSignals(reg *metrics.Registry) *Signals {
	if reg == nil {
		return nil
	}

	return &Signals{
		dropped: reg.Counter("switchpost_telemetry_dropped_total", "Spans and log records lost before export, by signal and reason.", "signal", "reason"),
		exports: reg.Counter("switchpost_telemetry_batches_total", "OTLP span and log requests by signal and result.", "signal", "result"),
	}
}

// Batcher exports records in the background. Adding never blocks: a full
// buffer drops the record (docs/telemetry.md "Failure scenarios and
// acceptance tests").
type Batcher[T any] struct {
	cfg    Config
	bounds BatchConfig
	signal string
	encode func([]T, Config) []byte
	counts *Signals
	warned atomic.Int64 // UnixNano of the last note of a loss
	ch     chan T
	stop   chan struct{}
	done   chan struct{}
	// ctx ends closeTime after Close, a request under way included.
	ctx    context.Context //nolint:containedctx // the exporter's own lifetime
	cancel context.CancelFunc

	// The exporter's own state: the batch being filled or sent again, the
	// current failure's cause and the time a throttling collector named.
	batch []T
	cause string
	retry time.Time
}

// NewSpans exports finished spans; it is a timing.Sink.
func NewSpans(cfg Config, b BatchConfig, s *Signals) *Spans {
	return &Spans{newBatcher(cfg, b, "traces", encodeSpans, s)}
}

// Spans is the span exporter.
type Spans struct{ *Batcher[timing.SpanData] }

// Span implements timing.Sink.
func (s *Spans) Span(d timing.SpanData) { s.add(d) }

// NewRecords exports log records.
func NewRecords(cfg Config, b BatchConfig, s *Signals) *Records {
	return &Records{newBatcher(cfg, b, "logs", encodeRecords, s)}
}

// Records is the log exporter.
type Records struct{ *Batcher[record] }

func newBatcher[T any](cfg Config, b BatchConfig, signal string, encode func([]T, Config) []byte, s *Signals) *Batcher[T] {
	x := &Batcher[T]{cfg: cfg, bounds: b, signal: signal, encode: encode, counts: s, ch: make(chan T, b.Buffer), stop: make(chan struct{}), done: make(chan struct{})}

	x.ctx, x.cancel = context.WithCancel(context.Background()) //nolint:gosec // Close cancels it

	go x.run()

	return x
}

func (x *Batcher[T]) add(v T) {
	select {
	case x.ch <- v:
	default:
		x.lost("buffer_full", 1)
	}
}

func (x *Batcher[T]) lost(reason string, n int) {
	// Once a minute at most: a full buffer loses many.
	if now, last := time.Now().UnixNano(), x.warned.Load(); now-last > int64(time.Minute) && x.warned.CompareAndSwap(last, now) {
		slog.Default().Warn("telemetry is lost", "signal", x.signal, "reason", reason, "count", n)
	}

	if x.counts != nil {
		x.counts.dropped.Add(float64(n), x.signal, reason)
	}
}

// Close exports what waits, within a short deadline, and ends the
// exporter.
func (x *Batcher[T]) Close() {
	t := time.AfterFunc(closeTime, x.cancel)
	defer t.Stop()

	close(x.stop)
	<-x.done
	x.cancel()
}

// closeTime bounds the exports after Close.
const closeTime = 2 * time.Second

func (x *Batcher[T]) run() {
	defer close(x.done)

	tick := time.NewTicker(x.bounds.Interval)
	defer tick.Stop()

	for {
		// A kept batch that is full takes nothing more: the buffer fills and
		// drops, so memory stays bounded.
		in := x.ch
		if len(x.batch) >= x.bounds.Batch {
			in = nil
		}

		select {
		case v := <-in:
			if x.batch = append(x.batch, v); len(x.batch) == x.bounds.Batch {
				x.send(x.bounds.Timeout)
			}
		case <-tick.C:
			x.send(x.bounds.Timeout)
		case <-x.stop:
			x.drain()

			return
		}
	}
}

// send exports the batch. A throttled or unreachable collector keeps it for
// the next try; what a collector judged is not sent twice.
func (x *Batcher[T]) send(d time.Duration) {
	if len(x.batch) == 0 || time.Now().Before(x.retry) {
		return
	}

	ctx, cancel := context.WithTimeout(x.ctx, d)
	defer cancel()

	err := post(ctx, x.cfg, x.encode(x.batch, x.cfg), "records")
	x.outcome(err)

	if err != nil {
		var refused *statusError
		if errors.As(err, &refused) {
			x.retry = time.Now().Add(refused.retryAfter)
		}

		if again(err) {
			return
		}

		n := len(x.batch)

		// A partial success names how many records it refused.
		var st *stageError
		if errors.As(err, &st) && st.rejected > 0 {
			n = int(min(st.rejected, uint64(n))) //nolint:gosec // at most the batch
		}

		x.lost("export_failed", n)
	}

	x.batch = nil
}

// again reports a failure after which the same records may be sent again.
func again(err error) bool {
	var (
		refused *statusError
		st      *stageError
	)

	if errors.As(err, &refused) {
		return refused.retryable()
	}

	return errors.As(err, &st) && st.stage != "rejected" && st.stage != "answer"
}

// drain sends the rest until the close deadline and counts what is left.
func (x *Batcher[T]) drain() {
	for x.ctx.Err() == nil {
		for len(x.batch) < x.bounds.Batch && len(x.ch) > 0 {
			x.batch = append(x.batch, <-x.ch)
		}

		if len(x.batch) == 0 {
			return
		}

		x.send(closeTime)

		if len(x.batch) > 0 {
			break // the collector does not take it
		}
	}

	x.lost("shutdown", len(x.batch)+len(x.ch))
}

// outcome counts a request and logs a failure when it starts and when its
// cause changes.
func (x *Batcher[T]) outcome(err error) {
	if x.counts != nil {
		x.counts.exports.Inc(x.signal, timing.Result(err))
	}

	if err == nil {
		if x.cause != "" {
			x.cfg.Log.Info("OTLP export succeeded again", "signal", x.signal)
		}

		x.cause = ""

		return
	}

	if c := causeOf(err); c != x.cause {
		x.cfg.Log.Warn("OTLP export failed", "signal", x.signal, "error", err)

		x.cause = c
	}
}

// Field numbers of opentelemetry-proto v1, trace and logs; the request and
// the resource and scope envelopes are numbered as for metrics.
const (
	spanTraceID  = 1
	spanSpanID   = 2
	spanParentID = 4
	spanName     = 5
	spanKind     = 6
	spanStart    = 7
	spanEnd      = 8
	spanAttrs    = 9
	spanLinks    = 13
	spanStatus   = 15

	kindInternal = 1
	kindServer   = 2

	statusCode  = 3
	statusFault = 2

	logTime     = 1
	logSeverity = 2
	logLevel    = 3
	logBody     = 5
	logAttrs    = 6
	logTraceID  = 9
	logSpanID   = 10
	logObserved = 11
)

// envelope wraps encoded records in their scope, resource and request.
func envelope(cfg Config, records [][]byte) []byte {
	var res []byte
	for _, a := range cfg.Resource {
		res = message(res, resAttributes, keyValue(a.Key, a.Value))
	}

	sc := message(nil, smScope, str(str(nil, scopeName, cfg.Scope), scopeVersion, cfg.Version))
	for _, r := range records {
		sc = message(sc, smMetrics, r)
	}

	return message(nil, reqResourceMetrics, message(message(nil, rmResource, res), rmScopeMetrics, sc))
}

func encodeSpans(list []timing.SpanData, cfg Config) []byte {
	out := make([][]byte, len(list))
	for i, s := range list {
		out[i] = encodeSpan(s)
	}

	return envelope(cfg, out)
}

func encodeSpan(s timing.SpanData) []byte {
	b := message(message(nil, spanTraceID, s.Context.Trace[:]), spanSpanID, s.Context.Span[:])
	if s.Parent != (timing.SpanID{}) {
		b = message(b, spanParentID, s.Parent[:])
	}

	kind := uint64(kindInternal)
	if s.Server {
		kind = kindServer
	}

	b = varint(str(b, spanName, s.Name), spanKind, kind)
	b = fixed64(fixed64(b, spanStart, uint64(s.Start.UnixNano())), spanEnd, uint64(s.End.UnixNano()))

	for _, a := range s.Attrs {
		b = message(b, spanAttrs, keyValue(a.Key, a.Value))
	}

	for _, l := range s.Links {
		b = message(b, spanLinks, message(message(nil, spanTraceID, l.Trace[:]), spanSpanID, l.Span[:]))
	}

	if s.Failed {
		b = message(b, spanStatus, varint(nil, statusCode, statusFault))
	}

	return b
}

// record is one operational log record.
type record struct {
	at    time.Time
	level slog.Level
	text  string
	attrs []timing.Attr
	span  timing.SpanContext
}

func encodeRecords(list []record, cfg Config) []byte {
	out := make([][]byte, len(list))

	for i, r := range list {
		at := uint64(r.at.UnixNano())
		b := varint(fixed64(nil, logTime, at), logSeverity, severity(r.level))
		b = message(str(b, logLevel, r.level.String()), logBody, str(nil, anyString, r.text))

		for _, a := range r.attrs {
			b = message(b, logAttrs, keyValue(a.Key, a.Value))
		}

		if r.span.Valid() {
			b = message(message(b, logTraceID, r.span.Trace[:]), logSpanID, r.span.Span[:])
		}

		out[i] = fixed64(b, logObserved, at)
	}

	return envelope(cfg, out)
}

// severity maps a level to the SeverityNumber range of its name: DEBUG 5,
// INFO 9, WARN 13, ERROR 17.
func severity(l slog.Level) uint64 {
	return uint64(min(max(int64(l)+9, 1), 24))
}

// Tee returns a handler that writes every record to local first, whose
// result alone counts, and hands a copy to the exporter.
func (r *Records) Tee(local slog.Handler) slog.Handler { return tee{local: local, out: r} }

type tee struct {
	local  slog.Handler
	out    *Records
	prefix string
	attrs  []timing.Attr
}

// Enabled follows the local log's level.
func (t tee) Enabled(ctx context.Context, l slog.Level) bool { return t.local.Enabled(ctx, l) }

func (t tee) Handle(ctx context.Context, rec slog.Record) error {
	err := t.local.Handle(ctx, rec)

	r := record{at: rec.Time, level: rec.Level, text: rec.Message, attrs: append([]timing.Attr(nil), t.attrs...), span: timing.FromContext(ctx)}

	rec.Attrs(func(a slog.Attr) bool {
		r.attrs = flatten(r.attrs, t.prefix, a)

		return true
	})

	t.out.add(r)

	return err
}

func (t tee) WithAttrs(as []slog.Attr) slog.Handler {
	n := t
	n.local, n.attrs = t.local.WithAttrs(as), append([]timing.Attr(nil), t.attrs...)

	for _, a := range as {
		n.attrs = flatten(n.attrs, t.prefix, a)
	}

	return n
}

func (t tee) WithGroup(name string) slog.Handler {
	if name == "" {
		return t
	}

	n := t
	n.local, n.prefix = t.local.WithGroup(name), t.prefix+name+"."

	return n
}

// flatten writes an attribute, a group's members under its name.
func flatten(out []timing.Attr, prefix string, a slog.Attr) []timing.Attr {
	v := a.Value.Resolve()

	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}

		for _, m := range v.Group() {
			out = flatten(out, prefix, m)
		}

		return out
	}

	if a.Key == "" {
		return out
	}

	text := v.String()

	switch v.Kind() {
	case slog.KindTime:
		text = v.Time().UTC().Format(time.RFC3339Nano)
	case slog.KindFloat64:
		text = strconv.FormatFloat(v.Float64(), 'g', -1, 64)
	}

	return append(out, timing.Attr{Key: prefix + a.Key, Value: text})
}
