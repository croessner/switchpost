package receive

import (
	"log/slog"
	"slices"

	"github.com/croessner/switchpost/smtp"
)

// Soft bounce (core.soft_bounce, M3.5 WP-6b; ARCHITECTURE "SMTP reject
// footers and soft bounce", docs/status.md): with it, a local permanent
// policy refusal is answered with a temporary reply of the same phase.
// The decision itself, its key and its log stay as they were; only the
// reply the client sees changes. Syntax, sequence, framing and negotiated
// capability errors keep their protocol replies: they are no policy
// refusals, and the smtp package answers most of them itself.

// Phases of a softened reply. Each has the temporary replies RFC 5321
// §4.3.2 allows there.
const (
	phaseConnect = "connect" // the greeting: 421 and close
	phaseHelo    = "helo"    // EHLO, HELO, LHLO: only 421 is temporary
	phaseMail    = "mail"
	phaseRcpt    = "rcpt"
	phaseData    = "data"    // the DATA command
	phaseMessage = "message" // the end of the content
)

// policyRefusals are the local permanent policy refusals. A 5xx reply of
// this package that is not listed here keeps its code under soft bounce;
// TestSoftBounceClassified keeps both lists complete. At RCPT the unknown
// mailbox and the relay denial take their catalog pair in rcptReply
// instead (M3.5 WP-6c); they stay listed as policy refusals.
var policyRefusals = []smtp.Reply{
	replyUnknownUser,
	replyConnectDenied, replyHeloDenied, replySenderDenied, replyPartnerUnknown, replyRelayDenied,
	replyUnknownRecipient, replyRcptDenied, replyDataDenied, replyMessageDenied,
	replyHeaderDenied, replyOverLimit, replyVerifyTooBig, replyCopyConflict,
	replyUnknownRelayRcpt, replyUnknownAlias, replyUnknownVirtual, replyListed,
	replyUnknownRcptDomain, replyUnknownHelo, replyUnknownClient, replyUnknownSenderDomain,
}

// fixedRefusals keep their permanent reply under soft bounce: content the
// protocol or the negotiated size cannot carry, and the login submission
// requires, as the smtp server's own 530 does.
var fixedRefusals = []smtp.Reply{replyHeaderTooBig, replyMalformed, replyStructure, replyLoginRequired, replyTooManyHops, replyRelaySyntax}

func sameReply(a, b smtp.Reply) bool {
	return a.Code == b.Code && a.Enhanced == b.Enhanced && slices.Equal(a.Lines, b.Lines)
}

// soften returns the temporary form of a policy refusal in phase, and
// whether it changed the reply.
func soften(phase string, rp smtp.Reply) (smtp.Reply, bool) {
	if !slices.ContainsFunc(policyRefusals, func(p smtp.Reply) bool { return sameReply(p, rp) }) {
		return rp, false
	}

	out := smtp.Reply{Lines: rp.Lines}

	switch phase {
	case phaseConnect, phaseHelo:
		// An early refusal has no temporary in-phase reply but 421,
		// which closes the session.
		return replyConnectDefer, true
	case phaseRcpt:
		// RCPT keeps the reason's subject and detail (RFC 3463 §3).
		out.Code = 450
		if !rp.Enhanced.IsZero() {
			out.Enhanced = smtp.EnhancedCode{Class: 4, Subject: rp.Enhanced.Subject, Detail: rp.Enhanced.Detail}
		}
	default:
		// MAIL, DATA and the end of the content: 451 4.7.0.
		out.Code, out.Enhanced = 451, smtp.EnhancedCode{Class: 4, Subject: 7}
	}

	return out, true
}

// soft applies the instance's soft bounce to a reply of phase and logs
// the original and the effective code; the log carries no address or
// peer text.
func (s *session) soft(phase string, rp smtp.Reply) smtp.Reply {
	if !s.p.SoftBounce {
		return rp
	}

	out, changed := soften(phase, rp)
	if changed {
		s.p.logger().Info("soft bounce", "session", s.sid, "phase", phase,
			"original_code", rp.Code, "original_enhanced", rp.Enhanced.String(), "code", out.Code, "enhanced", out.Enhanced.String())
	}

	return out
}

// logger is the instance's rule log, or the default one in tests that
// build a session without rules.
func (p *Policy) logger() *slog.Logger {
	if p.Rules != nil && p.Rules.log != nil {
		return p.Rules.log
	}

	return slog.Default()
}
