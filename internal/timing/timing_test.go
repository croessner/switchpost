package timing

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
)

type sink struct {
	mu    sync.Mutex
	spans []SpanData
}

func (s *sink) Span(d SpanData) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.spans = append(s.spans, d)
}

func text(t *testing.T, reg *metrics.Registry) string {
	t.Helper()

	var b strings.Builder
	if err := reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

// TestFamilies: every kind has a family with the labels its callers give,
// the whole set fits the series budget, and a value that is no bounded word
// never becomes a label.
func TestFamilies(t *testing.T) {
	reg := metrics.New(0)

	var all []Kind
	for k := range kinds {
		all = append(all, k)
	}

	defer Install(New(reg, nil, all...))()

	for k, f := range families {
		if f.name == "" || len(f.labels) == 0 || len(f.buckets) == 0 {
			t.Fatalf("kind %d has no family", k)
		}

		labels := make([]string, len(f.labels))
		for i := range labels {
			labels[i] = "x"
		}

		Observe(Kind(k), time.Second, labels...)
	}

	Observe(Lookup, -time.Second, "user@example.test", "hit")

	out := text(t, reg)
	if strings.Contains(out, "user@") || !strings.Contains(out, `switchpost_map_lookup_seconds_count{map="invalid",result="hit"} 1`) || strings.Contains(out, `_sum{map="invalid",result="hit"} -`) {
		t.Fatalf("labels or a negative duration:\n%s", out)
	}
}

// TestStart: an operation counts under its result; a kind the role does
// not measure and a process without a recorder record nothing.
func TestStart(t *testing.T) {
	_, op := Start(context.Background(), DNS, "MX")
	op.End("secure")

	reg := metrics.New(0)
	defer Install(New(reg, nil, DNS))()

	_, op = Start(context.Background(), DNS, "MX")
	op.Took(20 * time.Second).End("secure")

	_, op = Start(context.Background(), API, "list")
	op.End("2xx")

	out := text(t, reg)
	if !strings.Contains(out, `switchpost_dns_lookup_seconds_sum{type="mx",result="secure"} 20`) || strings.Contains(out, "api_request") {
		t.Fatalf("metrics:\n%s", out)
	}
}

// TestTrace: a sampled submission is a trace with its operations below it;
// an attempt is a trace of its own that anyone who knows the acceptance
// derives, linked to it and to the previous attempt.
func TestTrace(t *testing.T) {
	s := &sink{}
	defer Install(New(nil, NewTracer(s, 1)))()

	ctx, root := Root(context.Background(), "submission")
	octx, op := Start(ctx, Lookup, "aliases")

	if FromContext(octx) == root.SpanContext() || FromContext(octx).Trace != root.SpanContext().Trace {
		t.Fatal("the operation is no child of the submission")
	}

	op.End("unavailable")

	// Another process continues it from the text form.
	parent := ParseContext(root.SpanContext().String())
	_, cont := Continue(context.Background(), parent, "cleanup")
	cont.End(false)
	root.End(false)
	root.End(true) // once only

	a1, a2 := AttemptContext(parent, "Q1", 1), AttemptContext(parent, "Q1", 2)

	_, at := Attempt(context.Background(), a2, "delivery", []SpanContext{parent, a1}, Attr{"queue_id", "Q1"})
	at.End(true)

	if len(s.spans) != 4 {
		t.Fatalf("%d spans", len(s.spans))
	}

	look, clean, sub, del := s.spans[0], s.spans[1], s.spans[2], s.spans[3]
	if look.Name != "map_lookup aliases" || look.Parent != parent.Span || !look.Failed || clean.Parent != parent.Span || clean.Context.Trace != parent.Trace {
		t.Fatalf("operation %+v, cleanup %+v", look, clean)
	}

	if sub.Failed || sub.Parent != (SpanID{}) {
		t.Fatalf("submission %+v", sub)
	}

	if del.Context != a2 || len(del.Links) != 2 || !del.Failed {
		t.Fatalf("delivery %+v", del)
	}
}

// TestAttemptContext: the same attempt has the same context everywhere;
// another attempt, job or acceptance another one.
func TestAttemptContext(t *testing.T) {
	p := NewContext()
	seen := map[SpanContext]bool{p: true}

	for _, c := range []SpanContext{AttemptContext(p, "Q1", 1), AttemptContext(p, "Q1", 2), AttemptContext(p, "Q2", 1), AttemptContext(NewContext(), "Q1", 1)} {
		if seen[c] || !c.Valid() {
			t.Fatalf("context %v repeated", c)
		}

		seen[c] = true
	}

	if !seen[AttemptContext(ParseContext(p.String()), "Q1", 1)] || AttemptContext(p, "Q1", 0).Valid() {
		t.Fatal("not derived from the attempt")
	}
}

// TestNotSampled: without a sampled submission nothing is recorded or
// passed on, whatever a peer names.
func TestNotSampled(t *testing.T) {
	s := &sink{}
	defer Install(New(nil, NewTracer(s, 0)))()

	ctx, root := Root(context.Background(), "submission")
	_, op := Start(ctx, DNS, "MX")
	op.End("secure")
	root.Set("k", "v")
	root.End(false)

	if FromContext(ctx).String() != "" || AttemptContext(FromContext(ctx), "Q1", 1).Valid() || len(s.spans) != 0 {
		t.Fatal("an unsampled submission left a trace")
	}

	if ctx, sp := Continue(context.Background(), SpanContext{}, "cleanup"); sp != nil || FromContext(ctx).Valid() {
		t.Fatal("continued no trace")
	}
}

// TestSampler: the share of sampled traces follows the rate.
func TestSampler(t *testing.T) {
	s := &sink{}
	defer Install(New(nil, NewTracer(s, 0.25)))()

	for range 4000 {
		_, sp := Root(context.Background(), "submission")
		sp.End(false)
	}

	if n := len(s.spans); n < 800 || n > 1200 {
		t.Fatalf("%d of 4000 sampled at 0.25", n)
	}
}

func FuzzParseContext(f *testing.F) {
	f.Add("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	f.Add("00-00000000000000000000000000000000-0000000000000000-01")
	f.Fuzz(func(t *testing.T, s string) {
		if c := ParseContext(s); c.Valid() && c.String() != s {
			t.Fatalf("%q reads as %q", s, c)
		} else if !c.Valid() && c != (SpanContext{}) {
			t.Fatalf("%q reads half", s)
		}
	})
}
