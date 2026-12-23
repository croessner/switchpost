package receive

import (
	"strings"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// Reject footers (smtpd.reject_footers, M3.5 WP-6c2; ARCHITECTURE "SMTP
// reject footers and soft bounce", docs/status.md "Safe text
// customization"). A footer is chosen by the catalog key of the original
// decision, after soft bounce and disclosure have produced the effective
// reply, and appended to its last line after " - ". It changes neither
// the code nor the decision. Only the keys below may carry one; every
// other reply (greetings, successes, AUTH, syntax, sequence, capacity)
// stays untouched.

// keyed pairs an original reply with its catalog key.
type keyed struct {
	reply smtp.Reply
	key   string
}

// catalogKeys are the footer-eligible keys by phase. One reply can carry
// different keys in different phases (a 421 is connect.deferred at the
// greeting and hello.deferred at EHLO).
var catalogKeys = map[string][]keyed{
	phaseConnect: {{replyConnectDenied, "connect.denied"}, {replyConnectDefer, "connect.deferred"}},
	phaseHelo:    {{replyHeloDenied, "hello.denied"}, {replyConnectDefer, "hello.deferred"}},
	phaseMail:    {{replySenderDenied, "mail.sender_denied"}, {replySenderDefer, "mail.sender_deferred"}},
	phaseRcpt: {
		{replyUnknownRecipient, keyUnknown}, {replyUnknownRelayRcpt, keyUnknownRelay}, {replyUnknownAlias, keyUnknownAlias}, {replyUnknownVirtual, keyUnknownVirtual}, {replyRelayDenied, keyRelayDenied}, {replyRelayDeferred, "rcpt.relay_deferred"},
		{replyRcptDenied, "rcpt.denied"}, {replyRcptDeferred, "rcpt.deferred"}, {replyLookup, "rcpt.lookup_unavailable"},
		{replyNoRelayHost, "rcpt.no_route"},
	},
	phaseData: {{replyDataDenied, "data.denied"}, {replyDataDefer, "data.deferred"}},
	phaseMessage: {
		{replyMessageDenied, "message.denied"}, {replyDataDefer, "message.deferred"},
		{replyHeaderDenied, "header.denied"}, {replyHeaderDefer, "header.deferred"},
	},
}

// catalogKey is the footer-eligible key of an original reply in phase,
// empty for a reply that may not carry a footer.
func catalogKey(phase string, rp smtp.Reply) string {
	for _, k := range catalogKeys[phase] {
		if sameReply(k.reply, rp) {
			return k.key
		}
	}

	return ""
}

// finish turns the original reply of phase into the one the client sees:
// soft bounce, then the footer of the original key.
func (s *session) finish(phase string, rp smtp.Reply) smtp.Reply {
	if own, ok := s.hooks.override(rp); ok {
		s.refusalKey = ""

		return s.soft(phase, own) // a scanner's text has no key and no footer
	}

	key := catalogKey(phase, rp)

	switch s.refusalKey {
	case "":
	case noKey:
		key = ""
	default:
		key = s.refusalKey
	}

	s.refusalKey = ""

	return s.footer(phase, key, s.soft(phase, rp))
}

// plain reports whether the smtp package sends a reply of phase without
// its enhanced code: the greeting, a hello reply and every reply of a
// session without EHLO or LHLO (RFC 2034 §3). The footer is measured as
// sent.
func (s *session) plain(phase string) bool {
	return phase == phaseConnect || phase == phaseHelo || (s.verb != "EHLO" && s.verb != "LHLO")
}

// noKey marks a refusal that carries no catalog key.
const noKey = "-"

// noFooterFor marks a stage's disconnect, whose reply equals the
// deferral at connect and hello but has no catalog key.
func (s *session) noFooterFor(res stageResult) {
	if res.action == "disconnect" {
		s.refusalKey = noKey
	}
}

// now is the footer clock; tests replace it.
var now = time.Now

// footer appends the instance's footer for key to out: the exact entry,
// else the wildcard. A placeholder without a value, an unsafe result or a
// line over 512 octets drops the whole footer (no wildcard retry, no
// truncation) and logs the key and the cause, never the text.
func (s *session) footer(phase, key string, out smtp.Reply) smtp.Reply {
	if key == "" || out.Code < 400 || len(out.Lines) == 0 {
		return out
	}

	text, ok := s.p.Footers[key]
	if !ok {
		if text, ok = s.p.Footers["*"]; !ok {
			return out
		}
	}

	rendered, cause := s.expand(text)

	enhanced := out.Enhanced
	if s.plain(phase) {
		enhanced = smtp.EnhancedCode{}
	}

	last := out.Lines[len(out.Lines)-1] + " - " + rendered
	if cause == "" && (!printable(rendered) || smtp.RenderedLen(enhanced, last, true) > maxReplyLine) {
		cause = "line too long or unsafe"
	}

	if cause != "" {
		s.p.logger().Warn("reject footer omitted", "session", s.sid, "key", key, "cause", cause)

		return out
	}

	lines := append([]string(nil), out.Lines...)
	lines[len(lines)-1] = last
	out.Lines = lines

	return out
}

// expand substitutes the footer placeholders; {queue_id} has a value only
// where cleanup refused a message that already had one (M10.6).
func (s *session) expand(text string) (string, string) {
	values := map[string]string{
		"session_id":    s.sid,
		"server_name":   s.p.Hostname,
		"queue_id":      s.refusedID,
		"timestamp_utc": now().UTC().Format("2006-01-02T15:04:05Z"),
	}

	var b strings.Builder

	for rest := text; rest != ""; {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			b.WriteString(rest)

			break
		}

		j := strings.IndexByte(rest[i:], '}')
		if j < 0 {
			return "", "unsafe template"
		}

		v, ok := values[rest[i+1:i+j]]
		if !ok || v == "" {
			return "", "value unavailable: " + rest[i+1:i+j]
		}

		b.WriteString(rest[:i])
		b.WriteString(v)

		rest = rest[i+j+1:]
	}

	return b.String(), ""
}
