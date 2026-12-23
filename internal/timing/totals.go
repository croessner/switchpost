package timing

import (
	"context"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"
)

// Totals adds up what the operations of one request or attempt took, by kind, for its
// line in the operational log (docs/telemetry.md "Correlation and cost"). It is there
// without any export. Operations that run side by side count each for itself, so the
// sum may exceed the elapsed time.
type Totals struct {
	// Up counts the same operations too: those of a command are the message's.
	Up *Totals

	mu   sync.Mutex
	took [kinds]time.Duration
	ran  [kinds]bool
}

type totalsKey struct{}

// WithTotals lets the operations below ctx count in t.
func WithTotals(ctx context.Context, t *Totals) context.Context {
	if t == nil {
		return ctx
	}

	return context.WithValue(ctx, totalsKey{}, t)
}

func totalsOf(ctx context.Context) *Totals {
	t, _ := ctx.Value(totalsKey{}).(*Totals)

	return t
}

func (t *Totals) add(k Kind, took time.Duration) {
	if t == nil {
		return
	}

	t.Up.add(k, took)

	t.mu.Lock()
	defer t.mu.Unlock()

	t.took[k] += max(took, 0)
	t.ran[k] = true
}

// logged are the kinds a log line shows, and their names. A hook's requests and a Lua
// call's own time are parts of others.
var logged = []struct {
	kind Kind
	name string
}{
	{DNS, "dns"}, {Lookup, "lookup"}, {Policy, "policy"}, {Lua, "lua"}, {Hook, "hook"}, {Connect, "connect"}, {Handshake, "tls_handshake"}, {Transport, "replies"},
}

// Attrs are the kinds that ran. A kind that did not is left out, not zero.
func (t *Totals) Attrs() []any {
	if t == nil {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var out []any

	for _, l := range logged {
		if t.ran[l.kind] {
			out = append(out, slog.Duration(l.name, t.took[l.kind]))
		}
	}

	return out
}

// TraceAttr is the trace of c for a log line, nil without one.
func TraceAttr(c SpanContext) []any {
	if !c.Valid() {
		return nil
	}

	return []any{"trace_id", hex.EncodeToString(c.Trace[:]), "span_id", hex.EncodeToString(c.Span[:])}
}
