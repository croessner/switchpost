package receive

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// replyTLSDeferred refuses STARTTLS for now (tls.deferred, RFC 3207 §4);
// the session continues in cleartext.
var replyTLSDeferred = smtp.Reply{Code: 454, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"TLS not available due to temporary reason"}}

// luaCall is one lua.calls entry of an executed stage without a rule
// list (ARCHITECTURE "Binding and grants").
type luaCall struct {
	id, mode string
	ext      *extEntry
}

func compileLuaCalls(r *rules, ic config.Instance, lk *lookups) {
	for i, c := range ic.LuaCalls {
		// A call without its runtime defers like a list rule does;
		// validation makes this unreachable.
		ext, mode := luaExtMode(c.BindingRef, "enforce", lk)

		if r.calls == nil {
			r.calls = map[string][]luaCall{}
		}

		r.calls[c.Stage] = append(r.calls[c.Stage], luaCall{id: "lua.calls/" + strconv.Itoa(i), mode: mode, ext: ext})
	}
}

// hasCalls reports lua.calls at a stage.
func (r *rules) hasCalls(stage string) bool { return r != nil && len(r.calls[stage]) > 0 }

// callGate runs the Gate calls of a stage in order; the first result that
// is not continue ends the list.
func (r *rules) callGate(ctx context.Context, stage string, f sessionFacts, req extRequest) string {
	for _, c := range r.calls[stage] {
		if a := r.entryAction(ctx, c.ext, c.mode, c.id, f, req); a != "continue" {
			return a
		}
	}

	return "continue"
}

// callNotice queues the Notice calls of a stage on the observation queue
// in either mode: a notice never changes the session, so it never holds
// it up either (ARCHITECTURE "inbound.tls_ready", "inbound.disconnect").
func (r *rules) callNotice(stage string, f sessionFacts, req extRequest) {
	// A notice never spends the message budget.
	req.uncharged = true

	for _, c := range r.calls[stage] {
		r.entryAction(context.Background(), c.ext, "observe", c.id, f, req)
	}
}

// errNarrow is a narrowing call that failed; AUTH is then disabled for
// the session's current offer (error policy disable_auth).
var errNarrow = errors.New("lua: auth capabilities unavailable")

// callNarrow intersects the offered mechanisms with every enforced
// restrict result in order; observed calls only log. A failed call
// disables AUTH.
func (r *rules) callNarrow(ctx context.Context, f sessionFacts, offered []string) []string {
	set := offered

	for _, c := range r.calls["inbound.auth_capabilities"] {
		req := extRequest{stage: "auth_capabilities", mechanisms: set}
		if c.mode == "observe" {
			r.entryAction(ctx, c.ext, "observe", c.id, f, req)

			continue
		}

		res, err := r.narrow(ctx, c, f, req)
		if err != nil {
			r.log.Warn("stage entry failed", "stage", req.stage, "rule", c.id, "kind", c.ext.ext.kind(), "error", err)

			return nil
		}

		if res.action == "restrict" {
			set = slices.DeleteFunc(slices.Clone(set), func(m string) bool { return !slices.Contains(res.mechanisms, m) })
		}
	}

	return set
}

func (r *rules) narrow(ctx context.Context, c luaCall, f sessionFacts, req extRequest) (extResult, error) {
	ctx, cancel := newBudget(r.limit(req.stage)).within(ctx)
	defer cancel()

	res, err := c.ext.ext.call(ctx, r.requestFacts(f, req))

	switch {
	case err != nil:
		return extResult{}, err
	case res.action != "continue" && res.action != "restrict":
		return extResult{}, errNarrow
	}

	return res, nil
}

// closeReason names why a session ended, from Serve's result.
func closeReason(err error) string {
	switch {
	case err == nil:
		return "quit"
	case errors.Is(err, smtp.ErrSessionTimeout):
		return "timeout"
	case errors.Is(err, smtp.ErrSessionLimit):
		return "limit"
	case errors.Is(err, smtp.ErrShutdown):
		return "shutdown"
	case errors.Is(err, smtp.ErrRefused):
		return "refused"
	default:
		return "error"
	}
}

// StartTLS runs the inbound.starttls calls before 220 (smtp.TLSGate): a
// refusal of any kind answers tls.deferred.
func (s *session) StartTLS(ctx context.Context) smtp.Reply {
	// A client over its TLS start limit is deferred before the handshake.
	if limit := s.adm.tlsStart(s.client, s.admLimits); limit != "" {
		s.admissionRefused(limit)

		return replyTLSDeferred
	}

	if rp := s.starttlsCalls(ctx); rp.Code != 0 {
		return rp
	}

	// Last, so a refusal above holds no slot.
	if !s.takeHandshake() {
		s.admissionRefused(limitHandshakes)

		return replyTLSDeferred
	}

	return smtp.Reply{}
}

// limitHandshakes names smtpd.max_tls_handshakes in telemetry.
const limitHandshakes = "tls_handshakes"

// takeHandshake takes a slot for the handshake about to run, false when
// none is free. The server runs one session on one goroutine, so the flag
// needs no lock.
func (s *session) takeHandshake() bool {
	if s.handshakes == nil || s.shaking {
		return true
	}

	select {
	case s.handshakes <- struct{}{}:
		s.shaking = true

		return true
	default:
		return false
	}
}

func (s *session) freeHandshake() {
	if s.shaking {
		s.shaking = false
		<-s.handshakes
	}
}

// handshakeDone records an inbound handshake and frees its slot.
func (s *session) handshakeDone(took time.Duration, err error) {
	s.freeHandshake()
	handshakeTimed(took, err)
}

// starttlsCalls runs the inbound.starttls bindings.
func (s *session) starttlsCalls(ctx context.Context) smtp.Reply {
	if !s.p.Rules.hasCalls("inbound.starttls") {
		return smtp.Reply{}
	}

	switch s.p.Rules.callGate(ctx, "inbound.starttls", s.facts(), extRequest{stage: "starttls"}) {
	case "reject", "defer", "defer_if_permit", "defer_if_reject", "disconnect":
		return replyTLSDeferred
	default:
		return smtp.Reply{}
	}
}

// ResetStarting queues the inbound.reset notices before an open
// transaction is discarded (smtp.ResetObserver).
func (s *session) ResetStarting(_ context.Context, reason string) {
	if s.p.Rules.hasCalls("inbound.reset") {
		s.p.Rules.callNotice("inbound.reset", s.facts(), extRequest{stage: "reset", reason: reason})
	}
}

// disconnected queues the inbound.disconnect notices once the session
// ended, without delaying the release of its resources.
func (s *session) disconnected(err error) {
	if s.p.Rules.hasCalls("inbound.disconnect") {
		s.p.Rules.callNotice("inbound.disconnect", s.facts(), extRequest{stage: "disconnect", reason: closeReason(err)})
	}
}
