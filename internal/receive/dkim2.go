package receive

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/smtp"
)

// Processor verifies a message as received: the DKIM2 daemon's process
// route (*dkim2.Client).
type Processor interface {
	Process(ctx context.Context, msg []byte, in dkim2.Envelope, tenant, authservID string) (dkim2.Verdict, error)
}

// Verifier is the daemon receive verifies with (dkim2.verify, M3.5
// WP-7c3).
type Verifier struct {
	Processor  Processor
	Tenant     string
	AuthservID string
	// MessageBytes is the largest message verified; 0 means 32 MiB.
	// Budget bounds what all sessions hold for it; nil is unbounded.
	MessageBytes int64
	Budget       *dkim2.Budget
	Log          *slog.Logger // used when the policy has no rules
}

// verifyCharge is what a verification holds per octet from the end of
// DATA to the end of the transaction: the kept message and its base64
// JSON request, which encoding holds twice for a moment. It is taken at once: a smaller first reservation that grows
// before the call lets concurrent sessions deadlock.
const verifyCharge = 4

const defaultVerifyBytes = 32 << 20

// replyVerifyTooBig refuses a message the daemon cannot verify:
// accepting it unverified would let a large message pass the check. The
// limit is local configuration, so soft bounce makes it temporary.
var replyVerifyTooBig = smtp.Reply{Code: 552, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 3, Detail: 4}, Lines: []string{"Message too large to verify"}}

// verifies reports whether the transaction is verified: the instance
// verifies, no account submitted it and it is no prepared copy, which
// its forwarding service already verified and revised. Submitted mail is signed on the
// way out instead (WP-7c2).
func (s *session) verifies() bool {
	return s.p.DKIM2 != nil && s.account() == "" && !s.prepared
}

// received is the message as received, held from the end of DATA to
// the daemon's answer (M3.5 WP-7c3).
type received struct {
	msg    []byte
	in     dkim2.Envelope
	held   int64 // budget held
	budget *dkim2.Budget
}

func (r *received) done() {
	if r == nil {
		return
	}

	r.msg = nil

	if r.budget != nil && r.held > 0 {
		r.budget.Release(r.held)
		r.held = 0
	}
}

// grow raises what r holds to n, waiting until the session deadline.
func (r *received) grow(ctx context.Context, end time.Time, n int64) error {
	if r.budget == nil || n <= r.held {
		return nil
	}

	// The role's context outlives the session: the wait ends with the
	// session deadline.
	wait, cancel := context.WithDeadline(ctx, end)
	defer cancel()

	if err := r.budget.Acquire(wait, n-r.held); err != nil {
		return err
	}

	r.held = n

	return nil
}

// holdReceived keeps the spooled message as received for verification,
// within dkim2.message_bytes and the working set. A
// message over the limit is refused (552 5.3.4). nil without
// verification.
func (s *session) holdReceived(ctx context.Context, sp *spool) (*received, smtp.Reply) {
	if !s.verifies() {
		return nil, smtp.Reply{}
	}

	v := s.p.DKIM2

	if sp == nil {
		return nil, replyDataDefer
	}

	if sp.n > cmp.Or(v.MessageBytes, defaultVerifyBytes) {
		return nil, replyVerifyTooBig
	}

	r := &received{in: dkim2.Envelope{MailFrom: s.from}}

	for _, o := range s.sources {
		if !o.added {
			// The bare <Postmaster> is recorded with its brackets.
			r.in.RcptTo = append(r.in.RcptTo, strings.TrimSuffix(strings.TrimPrefix(o.received, "<"), ">"))
		}
	}

	r.budget = v.Budget
	if err := r.grow(ctx, s.end, verifyCharge*sp.n); err != nil {
		return nil, replyDataDefer
	}

	r.msg = make([]byte, sp.n)
	if _, err := sp.f.ReadAt(r.msg, 0); err != nil && !errors.Is(err, io.EOF) {
		r.done()
		s.logger().Error("spool unreadable", "error", err)

		return nil, replyDataDefer
	}

	return r, smtp.Reply{}
}

// verifyDKIM2 runs the daemon's process route over the message as
// received, after every rule, filter and hook decided and right before
// publication, so that a later deferral cannot turn the client's retry
// into a replay at the daemon (draft -11 §15.1):
//
//   - accept and continue go on, with the daemon's Authentication-Results
//     field on top of the header as it is now;
//   - reject refuses (550 5.7.1), tempfail and every daemon failure
//     defer (451 4.7.1), the daemon's 413 is 552 5.3.4; nothing is
//     published either way.
func (s *session) verifyDKIM2(ctx context.Context, sp *spool, r *received) smtp.Reply {
	if r == nil {
		return smtp.Reply{}
	}

	v := s.p.DKIM2

	// Every check that could still defer runs before the call: the
	// header as rules and filters left it must take the daemon's field.
	if _, _, err := parseHeader(sp.f, sp.n); err != nil {
		s.logger().Warn("edited header unusable", "session", s.sid, "error", err)

		return replyDataDefer
	}

	// The role's context outlives the session: the call ends with the
	// session deadline.
	ctx, cancel := context.WithDeadline(ctx, s.end)
	defer cancel()

	verdict, err := v.Processor.Process(ctx, r.msg, r.in, v.Tenant, v.AuthservID)
	if rp := s.judge(verdict, err); rp.Code != 0 {
		return rp
	}

	if err := s.reportDKIM2(sp, verdict.Actions); err != nil {
		s.logger().Warn("dkim2 result not recorded", "session", s.sid, "error", err)

		return replyDataDefer
	}

	return smtp.Reply{}
}

// judge maps the daemon's answer to a refusal; accept and continue go
// on.
func (s *session) judge(verdict dkim2.Verdict, err error) smtp.Reply {
	switch {
	case errors.Is(err, dkim2.ErrTooLarge):
		// The daemon's own limit is below dkim2.message_bytes: the same
		// answer on every retry.
		s.logger().Warn("dkim2 daemon limit below dkim2.message_bytes", "session", s.sid)

		return replyVerifyTooBig
	case errors.Is(err, dkim2.ErrRefused):
		s.logger().Error("dkim2 daemon refused the request", "session", s.sid, "error", err)

		return replyDataDefer
	case err != nil:
		s.logger().Warn("dkim2 verification failed", "session", s.sid, "error", err)

		return replyDataDefer
	case verdict.Disposition == "reject":
		s.logger().Info("dkim2 verification rejected the message", "session", s.sid)

		return replyMessageDenied
	case verdict.Disposition != "accept" && verdict.Disposition != "continue":
		return replyDataDefer
	}

	return smtp.Reply{}
}

// reportDKIM2 puts the daemon's fields on top of the header.
func (s *session) reportDKIM2(sp *spool, acts []dkim2.Action) error {
	if len(acts) == 0 {
		return nil
	}

	top := make([]headerField, 0, len(acts))

	for _, a := range acts {
		value, err := a.Folded()
		if err != nil {
			return err
		}

		if !validFieldName(a.Name) {
			return errDKIM2Field
		}

		top = append(top, headerField{name: a.Name, raw: []byte(a.Name + ": " + value + "\r\n")})
	}

	return sp.addOnTop(top)
}
