package deliver

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/smtp"
)

// Telemetry counts the delivery role's attempts, recipient results and
// egress use in bounded metrics (docs/telemetry.md, "Per-recipient
// delivery", "Local outbound rates", "Tuning outbound rates manually";
// M4.5 WP-4b). Labels are configured route names, the instance's egress
// name and fixed keys, never addresses, domains or source IPs. A nil
// Telemetry counts nothing.
type Telemetry struct {
	egress string

	cycles   *metrics.Counter
	attempts *metrics.Counter
	duration *metrics.Histogram
	results  *metrics.Counter
	rcpts    *metrics.Counter
	replies  *metrics.Counter
	blocks   *metrics.Counter
	wait     *metrics.Histogram
	auth     *metrics.Counter
	used     *metrics.Gauge
	limit    *metrics.Gauge
}

// attemptBuckets cover a delivery attempt, DNS to final reply, in
// seconds.
var attemptBuckets = []float64{0.01, 0.1, 1, 5, 30, 300}

// waitBuckets cover a local rate wait, from seconds to a day.
var waitBuckets = []float64{1, 10, 60, 300, 1800, 7200, 86400}

// NewTelemetry registers the delivery families in reg for the egress of
// instance; nil reg returns nil.
func NewTelemetry(reg *metrics.Registry, instance string) *Telemetry {
	if reg == nil {
		return nil
	}

	return &Telemetry{
		egress:   metrics.Value(strings.ToLower(instance)),
		cycles:   reg.Counter("switchpost_delivery_cycles_total", "Leases reported to the queue, by route; those without an attempt at the peer included.", "route"),
		attempts: reg.Counter("switchpost_delivery_attempts_total", "Delivery attempts reported to the queue, by route.", "route"),
		duration: reg.Histogram("switchpost_attempt_duration_seconds", "Time from lease to the attempt's last result, by route.", attemptBuckets, "route"),
		results:  reg.Counter("switchpost_recipient_results_total", "Recipient results reported to the queue, by route and outcome.", "route", "outcome"),
		rcpts:    reg.Counter("switchpost_egress_recipient_attempts_total", "RCPT commands written to a peer, retries and refusals included; local waits excluded.", "egress"),
		replies:  reg.Counter("switchpost_egress_smtp_replies_total", "Peer replies that decided a recipient (the RCPT reply for a refusal, the final reply otherwise), by class.", "egress", "class"),
		blocks:   reg.Counter("switchpost_egress_rate_blocks_total", "Recipients held back by a local egress limit, by limit scope.", "egress", "scope"),
		wait:     reg.Histogram("switchpost_egress_rate_wait_seconds", "Announced local wait until a full egress window has room.", waitBuckets, "egress", "scope"),
		auth:     reg.Counter("switchpost_smtp_auth_failures_total", "Service logins to a relay host that did not complete, by route and reply class.", "route", "class"),
		used:     reg.Gauge("switchpost_egress_window_used", "Commands in the egress window closest to its limit, by limit scope.", "egress", "scope"),
		limit:    reg.Gauge("switchpost_egress_window_limit", "Limit of the egress window closest to its limit, by limit scope.", "egress", "scope"),
	}
}

// attempt counts one reported attempt and its recipient results.
func (t *Telemetry) attempt(route string, elapsed time.Duration, results []queuewire.Result) {
	if t == nil {
		return
	}

	t.cycles.Inc(route)

	// A lease that only waited or that a scanner skipped is no attempt.
	if slices.ContainsFunc(results, func(r queuewire.Result) bool { return !queuewire.NoAttempt(r.Reason) }) {
		t.attempts.Inc(route)
		t.duration.Observe(elapsed.Seconds(), route)
	}

	for _, r := range results {
		t.results.Inc(route, metrics.Value(r.Outcome))
	}
}

// session counts what one client transaction wrote and received: every
// RCPT command written to the peer and each recipient reply by class, and
// a service login that did not complete.
func (t *Telemetry) session(route string, auth bool, res smtp.Result) {
	if t == nil {
		return
	}

	// A transmitted RCPT counts whatever its answer and whatever
	// decided the recipient later.
	for i, rr := range res.Recipients {
		if i < len(res.RcptWritten) && res.RcptWritten[i] {
			t.rcpts.Inc(t.egress)
		}

		// The peer's deciding reply, when one was received.
		if !rr.Local && rr.Reply.Code != 0 {
			t.replies.Inc(t.egress, replyClass(rr.Reply.Code))
		}
	}

	if !auth {
		return
	}

	// A refused or failed login decides every recipient the peer was to
	// see; the first such recipient carries its reply.
	for _, rr := range res.Recipients {
		if rr.Phase == smtp.PhaseAuth && !rr.Local {
			class := replyClass(rr.Reply.Code)
			if class == "" {
				class = "none"
			}

			t.auth.Inc(route, class)

			return
		}
	}
}

// blocked counts recipients a local limit held back and their announced
// wait; scope is ip, domain or unavailable.
func (t *Telemetry) blocked(scope string, n int, wait time.Duration) {
	if t == nil || n <= 0 {
		return
	}

	t.blocks.Add(float64(n), t.egress, scope)

	if wait > 0 {
		for range n {
			t.wait.Observe(wait.Seconds(), t.egress, scope)
		}
	}
}

// window sets the egress window gauges from the budget's peaks.
func (t *Telemetry) window(peaks map[string]WindowPeak) {
	if t == nil {
		return
	}

	// A scope without an active window reads 0 of 0 rather than its
	// last value.
	for _, scope := range []string{"ip", "domain"} {
		p := peaks[scope]
		t.used.Set(float64(p.Used), t.egress, scope)
		t.limit.Set(float64(p.Max), t.egress, scope)
	}
}

// replyClass is the class of an SMTP reply code: 2xx, 4xx or 5xx; ""
// without a reply.
func replyClass(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500 && code < 600:
		return "5xx"
	}

	return ""
}

// windowInterval is how often the egress window gauges are sampled.
const windowInterval = 10 * time.Second

// sampleBudgets samples the budget's window peaks into tel until ctx
// ends; without a budget or telemetry it does
// nothing.
func sampleBudgets(ctx context.Context, b *Budgets, tel *Telemetry) {
	if b == nil || tel == nil {
		return
	}

	go func() {
		tick := time.NewTicker(windowInterval)
		defer tick.Stop()

		for {
			tel.window(b.Peaks())

			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

// prime creates the counters the shipped alert rules watch at zero, so
// the first failure is an increase from zero and not a new series that
// increase() cannot see: the rate blocks of the
// egress, and the login failures of each route with a service login.
func (t *Telemetry) prime(routes map[string]Route) {
	if t == nil {
		return
	}

	for _, scope := range []string{"ip", "domain", "unavailable"} {
		t.blocks.Add(0, t.egress, scope)
	}

	for name, r := range routes {
		if r.Auth == nil {
			continue
		}

		for _, class := range []string{"4xx", "5xx", "none"} {
			t.auth.Add(0, name, class)
		}
	}
}
