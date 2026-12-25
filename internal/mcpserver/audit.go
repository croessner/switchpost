//go:build unix

package mcpserver

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/croessner/switchpost/internal/metrics"
)

// Results of a request.
const (
	resultOK           = "ok"
	resultToolError    = "tool_error"
	resultUnauthorized = "unauthorized"
	resultForbidden    = "forbidden"
	resultRejected     = "rejected"
	resultRateLimited  = "rate_limited"
	resultBusy         = "busy"
	resultError        = "error"
)

func newRequests(reg *metrics.Registry) *metrics.Counter {
	if reg == nil {
		reg = metrics.New(0)
	}

	c := reg.Counter("switchpost_mcp_requests_total", "Refused requests and tool calls of the MCP endpoint.", "result")
	for _, r := range []string{resultOK, resultToolError, resultUnauthorized, resultForbidden, resultRejected, resultRateLimited, resultBusy, resultError} {
		c.Add(0, r)
	}

	return c
}

// access is one line of the access record: who asked what of which instance,
// and how it ended. It never holds a token, another argument or a result.
type access struct {
	result, reason string
	status         int
	person         string
	tool, instance string
	role, code     string
}

type outcomeKey struct{}

// outcome is the answer to an admitted request. It notes the status and whether
// the request has its access line, so that a refusal by the SDK gets one too.
type outcome struct {
	http.ResponseWriter

	status   int
	recorded atomic.Bool
}

func (o *outcome) WriteHeader(status int) {
	if o.status == 0 {
		o.status = status
	}

	o.ResponseWriter.WriteHeader(status)
}

// Unwrap serves http.ResponseController.
func (o *outcome) Unwrap() http.ResponseWriter { return o.ResponseWriter }

func (s *Server) record(ctx context.Context, a access) {
	if o, ok := ctx.Value(outcomeKey{}).(*outcome); ok {
		o.recorded.Store(true)
	}

	s.requests.Inc(a.result)

	attrs := []slog.Attr{slog.String("result", a.result)}
	if a.status != 0 {
		attrs = append(attrs, slog.Int("status", a.status))
	}

	if c := clientIP(ctx); c.IsValid() {
		attrs = append(attrs, slog.String("client_ip", c.String()))
	}

	for _, f := range [][2]string{{"reason", a.reason}, {"principal", a.person}, {"tool", a.tool}, {"instance", a.instance}, {"target_role", a.role}, {"code", a.code}} {
		if f[1] != "" {
			attrs = append(attrs, slog.String(f[0], f[1]))
		}
	}

	s.audit.LogAttrs(context.WithoutCancel(ctx), slog.LevelInfo, "mcp access", attrs...)
}

// warnings passes on what is a warning or worse.
type warnings struct{ slog.Handler }

func (h warnings) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelWarn && h.Handler.Enabled(ctx, l)
}

func (h warnings) WithAttrs(a []slog.Attr) slog.Handler { return warnings{h.Handler.WithAttrs(a)} }
func (h warnings) WithGroup(name string) slog.Handler   { return warnings{h.Handler.WithGroup(name)} }
