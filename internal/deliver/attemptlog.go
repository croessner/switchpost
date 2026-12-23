package deliver

import (
	"cmp"
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// noteReply keeps the peer's words about a recipient for the log: the queue records
// codes only.
func (a *run) noteReply(k int, rr smtp.RecipientResult) {
	if len(rr.Reply.Lines) == 0 {
		return
	}

	if a.said == nil {
		a.said = map[int]string{}
	}

	a.said[k] = strings.Join(rr.Reply.Lines, "\n")
}

// logAttempt writes one line for each recipient of the attempt, with everything a
// postmaster needs to follow it (ARCHITECTURE "Operational logging and identities"):
// the envelope and the peer's reply as they were, who the peer was and how the
// connection was secured, and what took how long. The queue's own line, "recipient
// outcome", says what became of it.
func (a *run) logAttempt(ctx context.Context, results []queuewire.Result, start time.Time, elapsed time.Duration, reported error) {
	common := []any{
		"queue_id", a.l.QueueID, "attempt_id", a.l.Attempt, "from", a.l.From, "size", a.l.Length,
		"started", start.UTC().Format(time.RFC3339Nano), slog.Duration("duration", elapsed),
	}
	if p, _ := queuewire.DecodeProvenance(a.l.Provenance); p.Accepted != nil {
		common = append(common, "session", p.Accepted.Session)
	}

	if a.link != "" {
		common = append(common, "connection", a.link, "connection_use", a.linkUse)
	}

	common = append(common, a.totals.Attrs()...)

	common = append(common, timing.TraceAttr(a.traced)...)

	if reported != nil {
		common = append(common, "reported", false)
	}

	for k, r := range results {
		if k >= len(a.l.Recipients) {
			break
		}

		a.s.cfg.Log.InfoContext(ctx, "delivery attempt", append(common[:len(common):len(common)], a.recipientAttrs(a.l.Recipients[k], r, a.said[k], start)...)...)
	}
}

// recipientAttrs are the fields of one recipient.
func (a *run) recipientAttrs(l queuewire.LeaseRecipient, r queuewire.Result, said string, start time.Time) []any {
	route := cmp.Or(r.Route, a.l.Route)
	out := []any{"recipient", l.Index, "to", l.Address, "attempt", l.Attempts, "route", route}

	add := func(key, value string) {
		if value != "" {
			out = append(out, key, value)
		}
	}

	add("original_to", l.Original)

	if !l.Due.IsZero() {
		// From the time it was due to its start: waiting for a slot.
		out = append(out, slog.Duration("waited", max(start.Sub(l.Due), 0)))
	}

	if l.Hidden {
		out = append(out, "automatic_copy", true)
	}

	add("next_hop", a.g.routes[route].NextHop)

	out = append(out, evidenceAttrs(r.Evidence)...)
	out = append(out, "outcome", r.Outcome)
	add("reason", r.Reason)

	if r.Code != 0 {
		out = append(out, "code", r.Code)
	}

	add("enhanced", r.Enhanced)
	add("reply", said)

	if !r.NotBefore.IsZero() {
		add("not_before", r.NotBefore.UTC().Format(time.RFC3339))
	}

	return out
}

// evidenceNames are the log's names of evidence keys; others keep theirs.
var evidenceNames = map[string]string{
	"host": "relay", "addr": "relay_ip", "port": "relay_port", "source": "source_ip", "auth": "authenticated_by", "config": "revision", "policy": "tls_policy",
}

func evidenceAttrs(evidence string) []any {
	var out []any

	for _, f := range strings.Fields(evidence) {
		if k, v, ok := strings.Cut(f, "="); ok {
			out = append(out, cmp.Or(evidenceNames[k], k), v)
		}
	}

	return out
}
