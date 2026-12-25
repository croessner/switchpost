package receive

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// Telemetry holds the receive role's metric families (docs/telemetry.md
// "Listeners and PROXY", "Inbound SMTP and submission", "AUTH and
// Nauthilus"; M4.5 WP-4b). Labels are configured listener names and
// fixed words only, never addresses, accounts or reply text. A nil
// Telemetry records nothing.
type Telemetry struct {
	connections *metrics.Counter
	active      *metrics.Gauge
	replies     *metrics.Counter
	submission  *metrics.Histogram
	bytes       *metrics.Histogram
	auth        *metrics.Counter
	admissions  *metrics.Counter
	proxies     *metrics.Counter
	workarounds *metrics.Counter
	handoffs    *metrics.Counter
	handoffTime *metrics.Histogram
	submits     *metrics.Counter
	submitTime  *metrics.Histogram

	mu   sync.Mutex
	open map[string]int
}

// commands are the verbs a reply is counted under; anything else is
// "other", so a client cannot add series.
var commands = map[string]bool{
	"CONNECT": true, "EHLO": true, "HELO": true, "LHLO": true, "MAIL": true, "RCPT": true, "DATA": true, "BDAT": true,
	"RSET": true, "NOOP": true, "QUIT": true, "VRFY": true, "HELP": true, "STARTTLS": true, "AUTH": true,
}

// NewTelemetry registers the receive families in reg; nil without one.
func NewTelemetry(reg *metrics.Registry) *Telemetry {
	if reg == nil {
		return nil
	}

	return &Telemetry{
		connections: reg.Counter("switchpost_connections_total", "Accepted inbound connections by listener.", "listener"),
		active:      reg.Gauge("switchpost_connections_active", "Open inbound connections by listener.", "listener"),
		replies:     reg.Counter("switchpost_smtp_replies_total", "Inbound SMTP and LMTP replies by listener, command and class.", "listener", "command", "class"),
		submission: reg.Histogram("switchpost_submission_seconds", "Time from the start of message data to its final reply, by listener and reply class.",
			[]float64{0.01, 0.05, 0.25, 1, 5, 30, 120}, "listener", "class"),
		bytes: reg.Histogram("switchpost_message_bytes", "Size of accepted messages by listener.",
			[]float64{4096, 65536, 1 << 20, 10 << 20, 50 << 20}, "listener"),
		auth:        reg.Counter("switchpost_auth_checks_total", "Inbound AUTH checks by listener, mechanism and result.", "listener", "mechanism", "result"),
		admissions:  reg.Counter("switchpost_admission_refusals_total", "Commands refused by an admission limit, by listener and limit.", "listener", "limit"),
		proxies:     reg.Counter("switchpost_proxy_refusals_total", "Connections a PROXY listener closed before SMTP, by listener and reason.", "listener", "reason"),
		workarounds: reg.Counter("switchpost_client_workarounds_total", "Commands a client workaround applied to, by listener and workaround.", "listener", "workaround"),
		handoffs:    reg.Counter("switchpost_relay_handoffs_total", "Internal handoffs received, by source service and result.", "service", "result"),
		handoffTime: reg.Histogram("switchpost_relay_handoff_seconds", "Time of a received internal handoff, by source service and result.",
			[]float64{0.01, 0.05, 0.25, 1, 5, 30, 120}, "service", "result"),
		submits: reg.Counter("switchpost_jmap_submissions_total", "Native submissions of the JMAP service, by result.", "result"),
		submitTime: reg.Histogram("switchpost_jmap_submission_seconds", "Time of a native submission, by result.",
			[]float64{0.01, 0.05, 0.25, 1, 5, 30, 120}, "result"),
		open: map[string]int{},
	}
}

func listenerValue(name string) string { return metrics.Value(strings.ToLower(name)) }

// connected counts a connection and returns the call that ends it.
func (t *Telemetry) connected(listener string) func() {
	if t == nil {
		return func() {}
	}

	l := listenerValue(listener)
	t.connections.Inc(l)
	t.adjust(l, 1)

	return func() { t.adjust(l, -1) }
}

func (t *Telemetry) adjust(l string, d int) {
	// The gauge is set under the same lock, so concurrent sessions
	// never publish counts out of order.
	t.mu.Lock()
	defer t.mu.Unlock()

	t.open[l] += d
	t.active.Set(float64(t.open[l]), l)
}

// reply counts one reply written to the client.
func (t *Telemetry) reply(ctx context.Context, listener, verb string, code int, took time.Duration) {
	if t == nil {
		return
	}

	if !commands[verb] {
		verb = "other"
	}

	t.replies.Inc(listenerValue(listener), strings.ToLower(verb), replyClass(code))

	// The greeting ends the connection setup, which its caller times.
	if verb != "CONNECT" {
		timing.Record(ctx, timing.SMTPCommand, took, listener, verb, replyClass(code))
	}
}

// data records the time from the start of message data to its final
// reply as written, after the SMTP layer's own content checks, and, when
// accepted, the message size.
func (t *Telemetry) data(listener string, elapsed time.Duration, code int, size int64) {
	if t == nil {
		return
	}

	l := listenerValue(listener)
	t.submission.Observe(elapsed.Seconds(), l, replyClass(code))

	if code/100 == 2 {
		t.bytes.Observe(float64(size), l)
	}
}

// authChecked counts one AUTH check by its result.
func (t *Telemetry) authChecked(listener, mechanism string, r nauthilus.Result) {
	if t == nil {
		return
	}

	result := "unavailable"

	switch r {
	case nauthilus.OK:
		result = "ok"
	case nauthilus.Invalid:
		result = "invalid"
	}

	mech := strings.ToLower(mechanism)

	switch mechanism {
	case smtp.MechPlain, smtp.MechLogin, smtp.MechXOAUTH2, smtp.MechOAuthBearer:
	default:
		mech = "other"
	}

	t.auth.Inc(listenerValue(listener), mech, result)
}

func replyClass(code int) string {
	switch code / 100 {
	case 2:
		return "2xx"
	case 3:
		return "3xx"
	case 4:
		return "4xx"
	case 5:
		return "5xx"
	}

	return "none"
}

// busy counts a 421 written to a connection over a limit.
func (t *Telemetry) busy(listener string) {
	if t != nil {
		t.replies.Inc(listenerValue(listener), "connect", "4xx")
	}
}

// proxyRefused counts a connection a PROXY listener closed before SMTP:
// reason is untrusted (peer), header (missing, invalid or late) or busy
// (over a connection limit).
func (t *Telemetry) proxyRefused(listener, reason string) {
	if t != nil {
		t.proxies.Inc(listenerValue(listener), reason)
	}
}

// workaround counts a command to which one of smtpd.client_workarounds
// applied.
func (t *Telemetry) workaround(listener, name string) {
	if t != nil {
		t.workarounds.Inc(listenerValue(listener), name)
	}
}

// admission counts a command refused by an admission limit.
func (t *Telemetry) admission(listener, limit string) {
	if t != nil {
		t.admissions.Inc(listenerValue(listener), limit)
	}
}

// handshakeTimed records an inbound TLS handshake.
func handshakeTimed(took time.Duration, err error) {
	timing.Observe(timing.Handshake, took, "inbound", timing.Result(err))
}
