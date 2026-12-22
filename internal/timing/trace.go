package timing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TraceID is a W3C Trace Context trace-id.
type TraceID [16]byte

// SpanID is a W3C Trace Context parent-id.
type SpanID [8]byte

// SpanContext names a span across processes. The zero value is no span; a
// context that is not sampled is never carried, so the zero value also
// stands for "not traced".
type SpanContext struct {
	Trace TraceID
	Span  SpanID
}

// Valid reports a context that names a span.
func (c SpanContext) Valid() bool { return c.Trace != TraceID{} && c.Span != SpanID{} }

// String is the W3C traceparent of a sampled span, empty without one.
func (c SpanContext) String() string {
	if !c.Valid() {
		return ""
	}

	return "00-" + hex.EncodeToString(c.Trace[:]) + "-" + hex.EncodeToString(c.Span[:]) + "-01"
}

// ParseContext reads what String wrote; anything else, an empty value
// included, is no span.
func ParseContext(s string) SpanContext {
	var c SpanContext

	if len(s) != 55 || !strings.HasPrefix(s, "00-") || s[35] != '-' || s[52:] != "-01" || strings.ToLower(s) != s {
		return SpanContext{}
	}

	if _, err := hex.Decode(c.Trace[:], []byte(s[3:35])); err != nil {
		return SpanContext{}
	}

	if _, err := hex.Decode(c.Span[:], []byte(s[36:52])); err != nil || !c.Valid() {
		return SpanContext{}
	}

	return c
}

// ValidContext reports an empty value or one ParseContext reads.
func ValidContext(s string) bool { return s == "" || ParseContext(s).Valid() }

// AttemptContext is the span context of a delivery attempt of a traced
// acceptance: every attempt is a trace of its own, and anyone who knows the
// acceptance and the attempt's number derives the same identifiers, so a
// later attempt links to an earlier one without another stored field.
func AttemptContext(accepted SpanContext, queueID string, attempt int64) SpanContext {
	if !accepted.Valid() || attempt <= 0 {
		return SpanContext{}
	}

	h := sha256.New()
	_, _ = h.Write([]byte("switchpost-attempt-v1\x00" + accepted.String() + "\x00" + queueID + "\x00" + strconv.FormatInt(attempt, 10)))
	sum := h.Sum(nil)

	var c SpanContext

	copy(c.Trace[:], sum[:16])
	copy(c.Span[:], sum[16:24])

	return c
}

// Attr is a span attribute.
type Attr struct{ Key, Value string }

// SpanData is a finished span.
type SpanData struct {
	Context    SpanContext
	Parent     SpanID
	Name       string
	Server     bool
	Failed     bool
	Start, End time.Time
	Attrs      []Attr
	Links      []SpanContext
}

// Sink takes finished spans; it must not block.
type Sink interface{ Span(s SpanData) }

// Tracer samples new local traces and hands finished spans to its sink. A
// remote context never decides: only spans this installation started are
// continued (docs/telemetry.md "Correlation and cost", Trust).
type Tracer struct {
	sink Sink
	// below is the sampling bound of a trace ID's low 63 bits
	// (traceidratio).
	below uint64
}

// NewTracer returns a tracer that samples the given share (0 to 1) of new
// traces.
func NewTracer(sink Sink, rate float64) *Tracer {
	t := &Tracer{sink: sink}

	switch {
	case rate >= 1:
		t.below = 1 << 63
	case rate > 0:
		t.below = uint64(rate * (1 << 63))
	}

	return t
}

// Span is a running span; nil is a span that is not recorded.
type Span struct {
	t *Tracer

	mu   sync.Mutex
	data SpanData
	done bool
}

type spanKey struct{}

// maxLinks bounds the links of a span: further associations stay in the
// operational log.
const maxLinks = 128

// Root starts a new local trace when it is sampled.
func Root(ctx context.Context, name string, attrs ...Attr) (context.Context, *Span) {
	r := current.Load()
	if r == nil || r.tracer == nil {
		return ctx, nil
	}

	c := NewContext()

	if binary.BigEndian.Uint64(c.Trace[8:])>>1 >= r.tracer.below {
		return ctx, nil
	}

	return r.tracer.begin(ctx, SpanData{Context: c, Name: name, Server: true, Start: time.Now(), Attrs: attrs})
}

// Continue starts a span under parent, a context another process of this
// installation passed on; without one it starts nothing.
func Continue(ctx context.Context, parent SpanContext, name string, attrs ...Attr) (context.Context, *Span) {
	r := current.Load()
	if r == nil || r.tracer == nil || !parent.Valid() {
		return ctx, nil
	}

	c := SpanContext{Trace: parent.Trace}
	_, _ = rand.Read(c.Span[:])

	return r.tracer.begin(ctx, SpanData{Context: c, Parent: parent.Span, Name: name, Server: true, Start: time.Now(), Attrs: attrs})
}

// Attempt starts the trace of a delivery attempt under its derived
// context c, linked to the acceptance and earlier attempts.
func Attempt(ctx context.Context, c SpanContext, name string, links []SpanContext, attrs ...Attr) (context.Context, *Span) {
	r := current.Load()
	if r == nil || r.tracer == nil || !c.Valid() {
		return ctx, nil
	}

	return r.tracer.begin(ctx, SpanData{Context: c, Name: name, Start: time.Now(), Attrs: attrs, Links: links[:min(len(links), maxLinks)]})
}

func (t *Tracer) begin(ctx context.Context, d SpanData) (context.Context, *Span) {
	s := &Span{t: t, data: d}

	return context.WithValue(ctx, spanKey{}, s), s
}

// child starts a span under ctx's own, if it has one.
func (t *Tracer) child(ctx context.Context, name string, start time.Time) (context.Context, *Span) {
	if ctx == nil {
		return ctx, nil
	}

	parent, _ := ctx.Value(spanKey{}).(*Span)
	if parent == nil {
		return ctx, nil
	}

	c := SpanContext{Trace: parent.data.Context.Trace}
	_, _ = rand.Read(c.Span[:])

	return t.begin(ctx, SpanData{Context: c, Parent: parent.data.Context.Span, Name: name, Start: start})
}

// With returns ctx carrying s, for work of a span that spans several
// calls.
func With(ctx context.Context, s *Span) context.Context {
	if s == nil {
		return ctx
	}

	return context.WithValue(ctx, spanKey{}, s)
}

// NewContext names a new trace.
func NewContext() SpanContext {
	var c SpanContext

	_, _ = rand.Read(c.Trace[:])
	_, _ = rand.Read(c.Span[:])

	return c
}

// FromContext is the span context ctx carries, for a request to another
// process of this installation.
func FromContext(ctx context.Context) SpanContext {
	if ctx == nil {
		return SpanContext{}
	}

	s, _ := ctx.Value(spanKey{}).(*Span)

	return s.SpanContext()
}

// SpanContext names s.
func (s *Span) SpanContext() SpanContext {
	if s == nil {
		return SpanContext{}
	}

	return s.data.Context
}

// Set adds an attribute.
func (s *Span) Set(key, value string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.Attrs = append(s.data.Attrs, Attr{key, value})
}

// End finishes the span once.
func (s *Span) End(failed bool) { s.end(failed, time.Now()) }

func (s *Span) end(failed bool, at time.Time) {
	if s == nil {
		return
	}

	s.mu.Lock()

	if s.done {
		s.mu.Unlock()

		return
	}

	s.done = true
	s.data.Failed, s.data.End = failed, at
	d := s.data
	s.mu.Unlock()

	s.t.sink.Span(d)
}

// finish ends an operation's span with its labels as attributes.
func (s *Span) finish(k Kind, labels []string, result string, at time.Time) {
	names := families[k].labels

	for i, v := range labels {
		if i < len(names)-1 {
			s.Set("switchpost."+names[i], strings.ToLower(v))
		}
	}

	s.Set("switchpost."+names[len(names)-1], result)
	s.end(failure[result], at)
}

// failure lists the results that mark a span as failed: an outage or
// timeout of the operation itself, not a refusal or a miss.
var failure = map[string]bool{"failed": true, "timeout": true, "unavailable": true, "error": true}
