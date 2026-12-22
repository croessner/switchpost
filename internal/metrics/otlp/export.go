package otlp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/croessner/switchpost/internal/metrics"
)

// Config is one role's OTLP metrics export.
type Config struct {
	// Endpoint is the collector's full OTLP/HTTP metrics URL.
	Endpoint string
	Interval time.Duration
	// TLS returns the client TLS configuration, read again at every
	// export so renewed files take effect; nil uses the system roots.
	TLS func() (*tls.Config, error)
	// Token returns the bearer token, read again at every export; nil
	// sends none.
	Token    func() (string, error)
	Resource []Attribute
	Scope    string
	Version  string
	// Start is the start of every cumulative series: the process start.
	Start time.Time
	Log   *slog.Logger
}

// maxResponse bounds the collector's answer that is read.
const maxResponse = 64 << 10

// Run exports regs every Interval, the first time after at most 5 s,
// until ctx ends, then once more with a short deadline. A failed export
// is logged when it starts and whenever its cause changes, until one
// succeeds again, and retried at the next interval, or after the
// collector's Retry-After (at most 5 minutes) on 429 and 503; it never
// stops the role (telemetry contract: export failures never affect
// delivery). The outcome of every export is counted in the first
// registry as switchpost_otlp_exports_total{result}; an export cut short
// by the role's stop is not counted.
func Run(ctx context.Context, cfg Config, regs ...*metrics.Registry) {
	if len(regs) == 0 {
		return
	}

	exports := regs[0].Counter("switchpost_otlp_exports_total", "OTLP metric exports by result.", "result")
	exports.Add(0, "ok")
	exports.Add(0, "failed")

	// The start of the current failure, 0 while exports succeed: an alert
	// on its age does not depend on the export interval.
	failingSince := regs[0].Gauge("switchpost_otlp_failing_since_timestamp_seconds", "Start of the current OTLP export failure; 0 while exports succeed.")
	failingSince.Set(0)

	timeout := min(10*time.Second, cfg.Interval)
	cause := "" // the failing export's cause, "" while exports succeed

	var notBefore time.Time

	once := func(parent context.Context, d time.Duration) {
		if time.Now().Before(notBefore) {
			return
		}

		ctx, cancel := context.WithTimeout(parent, d)
		defer cancel()

		err := export(ctx, cfg, regs)

		switch {
		case err != nil && parent.Err() != nil:
			// The role is stopping; the last export follows.
		case err != nil:
			exports.Inc("failed")

			var se *statusError
			if errors.As(err, &se) && se.retryAfter > 0 {
				notBefore = time.Now().Add(se.retryAfter)
			}

			if cause == "" {
				failingSince.Set(float64(time.Now().Unix()))
			}

			if c := causeOf(err); c != cause {
				cfg.Log.Warn("OTLP export failed; retrying at the next interval", "error", err)

				cause = c
			}
		default:
			exports.Inc("ok")

			if cause != "" {
				cfg.Log.Info("OTLP export succeeded again")
			}

			cause = ""

			failingSince.Set(0)
		}
	}

	next := time.NewTimer(min(cfg.Interval, 5*time.Second))
	defer next.Stop()

	for {
		select {
		case <-ctx.Done():
			notBefore = time.Time{}

			once(context.WithoutCancel(ctx), 2*time.Second)

			return
		case <-next.C:
			once(ctx, timeout)
			next.Reset(cfg.Interval)
		}
	}
}

// statusError is a collector's refusal by HTTP status.
type statusError struct {
	code       int
	retryAfter time.Duration
}

func (e *statusError) Error() string { return fmt.Sprintf("collector answered %d", e.code) }

// retryable reports a status the OTLP/HTTP protocol lets a client retry.
func (e *statusError) retryable() bool {
	switch e.code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}

	return false
}

// maxRetryAfter caps a collector's Retry-After.
const maxRetryAfter = 5 * time.Minute

// retryAfter reads Retry-After on 429 and 503 (RFC 9110 §10.2.3, the
// OTLP/HTTP throttling rule): seconds or an HTTP date, capped.
func retryAfter(resp *http.Response) time.Duration {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0
	}

	v := resp.Header.Get("Retry-After")
	if v == "" {
		return 0
	}

	var d time.Duration

	if isDigits(v) {
		// Bounded before the conversion: a huge value is the cap, never
		// an overflow.
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}

		d = time.Duration(n) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = time.Until(at)
	}

	return min(max(d, 0), maxRetryAfter)
}

// stageError is a failure at one stage of an export: reading the
// credentials or the TLS profile, building the request, connecting,
// reading the answer or a partial rejection.
type stageError struct {
	stage string
	err   error
	// rejected is the count of a partial rejection.
	rejected uint64
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// isDigits reports a non-empty string of ASCII digits, the delay-seconds
// form of Retry-After.
func isDigits(v string) bool {
	if v == "" {
		return false
	}

	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}

	return true
}

// causeOf names the kind of a failure, so a change of cause, such as an
// outage turning into a refused token or a fixed credential file
// exposing a bad TLS profile, is logged again.
func causeOf(err error) string {
	var se *statusError
	if errors.As(err, &se) {
		return se.Error()
	}

	// A certificate or handshake failure is told apart from a refused
	// connection.
	var (
		ce *tls.CertificateVerificationError
		ue x509.UnknownAuthorityError
		he x509.HostnameError
		ae tls.AlertError
	)
	if errors.As(err, &ce) || errors.As(err, &ue) || errors.As(err, &he) || errors.As(err, &ae) {
		return "handshake"
	}

	var st *stageError
	if errors.As(err, &st) {
		return st.stage
	}

	return "other"
}

func export(ctx context.Context, cfg Config, regs []*metrics.Registry) error {
	var fams []metrics.Family
	for _, r := range regs {
		fams = append(fams, r.Snapshot()...)
	}

	body := Encode(fams, cfg.Resource, cfg.Scope, cfg.Version, uint64(cfg.Start.UnixNano()), uint64(time.Now().UnixNano()))

	return post(ctx, cfg, body, "data points")
}

// post sends one OTLP request; what names its records in a partial
// rejection.
func post(ctx context.Context, cfg Config, body []byte, what string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return &stageError{stage: "request", err: err}
	}

	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("User-Agent", "SwitchPost-OTLP-Exporter/"+cfg.Version)

	if cfg.Token != nil {
		tok, err := cfg.Token()
		if err != nil {
			return &stageError{stage: "credentials", err: err} // the reader names otel.credentials
		}

		req.Header.Set("Authorization", "Bearer "+tok)
	}

	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}

	if cfg.TLS != nil {
		tc, err := cfg.TLS()
		if err != nil {
			return &stageError{stage: "tls", err: fmt.Errorf("otel.tls: %w", err)}
		}

		tr.TLSClientConfig = tc
	}

	defer tr.CloseIdleConnections()

	// Redirects are not followed: the token goes to the configured
	// endpoint only.
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.Do(req)
	if err != nil {
		return &stageError{stage: "connection", err: err}
	}
	defer resp.Body.Close()

	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))

	switch {
	case resp.StatusCode != http.StatusOK:
		// The collector's text is not logged: it may echo request data.
		return &statusError{code: resp.StatusCode, retryAfter: retryAfter(resp)}
	case err != nil:
		return &stageError{stage: "answer", err: fmt.Errorf("collector answer: %w", err)}
	}

	// An empty body is a valid empty response; anything else must be an
	// ExportMetricsServiceResponse.
	n, ok := rejected(answer)
	if !ok {
		return &stageError{stage: "answer", err: errors.New("collector answer is not an OTLP response")}
	}

	if n > 0 {
		return &stageError{stage: "rejected", rejected: n, err: fmt.Errorf("collector rejected %d %s", n, what)}
	}

	return nil
}

// rejected reads ExportMetricsServiceResponse.partial_success
// .rejected_data_points (fields 1 and 1) from a Protobuf answer; false
// when the answer is not well-formed Protobuf.
func rejected(b []byte) (uint64, bool) {
	var n uint64

	ok := walk(b, func(num protowire.Number, typ protowire.Type, v []byte) bool {
		if num != 1 || typ != protowire.BytesType {
			return true
		}

		ps, l := protowire.ConsumeBytes(v)
		if l < 0 {
			return false
		}

		return walk(ps, func(num protowire.Number, typ protowire.Type, v []byte) bool {
			if num == 1 && typ == protowire.VarintType {
				x, l := protowire.ConsumeVarint(v)
				if l < 0 {
					return false
				}

				n = x
			}

			return true
		})
	})

	return n, ok
}

// walk calls f with every field of a Protobuf message, v starting at the
// field's value; false when the message is malformed or f refuses.
func walk(b []byte, f func(protowire.Number, protowire.Type, []byte) bool) bool {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return false
		}

		b = b[n:]

		if !f(num, typ, b) {
			return false
		}

		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return false
		}

		b = b[n:]
	}

	return true
}
