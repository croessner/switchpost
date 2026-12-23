package receive

import (
	"strings"

	"github.com/croessner/switchpost/smtp"
)

// The reply catalog's decision order at RCPT (M3.5 WP-6c; ARCHITECTURE
// "Rejection policy by reason" and "Disclosure to the submitting peer",
// docs/status.md): the reason's key, then the catalog default or the
// instance's smtpd.reject_policy, then core.soft_bounce, then the
// disclosure mode. A temporary reply never accepts the recipient.

// Catalog keys with a configurable disposition that this build decides.
const (
	keyUnknown     = "rcpt.unknown"
	keyRelayDenied = "rcpt.relay_denied"
	// The reasons of the DNS checks (M5), temporary by default.
	keyUnknownDomain = "rcpt.unknown_domain"
	keyUnknownHelo   = "helo.unknown_domain"
	keyUnknownClient = "connect.unknown_client"
	keySenderUnknown = "mail.unknown_domain"
	// The other classes of unknown recipients and a block list's listing
	// (M10.2), permanent by default like an unknown mailbox.
	keyUnknownRelay   = "rcpt.unknown_relay_recipient"
	keyUnknownAlias   = "rcpt.unknown_virtual_alias"
	keyUnknownVirtual = "rcpt.unknown_virtual_mailbox"
	keyListed         = "connect.dnsbl_listed"
)

// dnsReasons pair the permanent reply of each DNS check with its key and
// temporary reply (ARCHITECTURE "Phase and lifetime boundaries").
var dnsReasons = []struct {
	perm, temp smtp.Reply
	key        string
}{
	{replyUnknownRcptDomain, smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4}, Lines: replyUnknownRcptDomain.Lines}, keyUnknownDomain},
	{replyUnknownHelo, smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4}, Lines: replyUnknownHelo.Lines}, keyUnknownHelo},
	{replyUnknownClient, smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4}, Lines: replyUnknownClient.Lines}, keyUnknownClient},
	{replyUnknownSenderDomain, smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4}, Lines: replyUnknownSenderDomain.Lines}, keySenderUnknown},
	{replyListed, smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7}, Lines: replyListed.Lines}, keyListed},
}

// dnsReason decides the reply of a DNS check's refusal in phase, or
// reports that rp is none.
func (s *session) dnsReason(phase string, rp smtp.Reply) (smtp.Reply, bool) {
	for _, r := range dnsReasons {
		if !sameReply(rp, r.perm) {
			continue
		}

		d := s.disposition(r.key)

		out := r.temp
		if d.permanent {
			out = r.perm
		}

		s.logDecision(r.key, rp, out, d)

		return s.footer(phase, r.key, out), true
	}

	return smtp.Reply{}, false
}

// The temporary half of the relay-denied pair; the permanent half is
// replyRelayDenied.
var replyRelayDeniedTemp = smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7}, Lines: []string{"Relaying denied"}}

// Disclosure modes of smtpd.unknown_recipient_reply.
const (
	discloseGeneric = "generic"
	discloseReason  = "reason"
	discloseAddress = "address"
)

// rcptReply decides the reply to an RCPT refusal.
func (s *session) rcptReply(rp smtp.Reply, to smtp.RcptTo) smtp.Reply {
	var (
		key string
		out smtp.Reply
	)

	if own, ok := s.hooks.override(rp); ok {
		return s.soft(phaseRcpt, own)
	}

	if out, ok := s.dnsReason(phaseRcpt, rp); ok {
		return out
	}

	switch {
	case unknownKey(rp) != "":
		key = unknownKey(rp)
		d := s.disposition(key)
		out = s.unknownRecipient(to, d.permanent)
		s.logDecision(key, rp, out, d)

		if s.p.Disclosure != discloseReason && s.p.Disclosure != discloseAddress {
			// generic: no footer, so no footer tells reasons apart.
			return out
		}
	case sameReply(rp, replyRelayDenied):
		key = keyRelayDenied
		d := s.disposition(key)

		out = replyRelayDeniedTemp
		if d.permanent {
			out = rp
		}

		s.logDecision(key, rp, out, d)
	default:
		key = catalogKey(phaseRcpt, rp)
		out = s.soft(phaseRcpt, rp)
	}

	return s.footer(phaseRcpt, key, out)
}

// decision is the disposition of a key: the configured or catalog value,
// where it came from, whether soft bounce changed it, and the result.
type decision struct {
	disposition, source string
	soft, permanent     bool
}

// temporaryKeys are the reasons whose catalog default is temporary: names
// the DNS does not know.
var temporaryKeys = map[string]bool{keyUnknownDomain: true, keyUnknownHelo: true, keyUnknownClient: true, keySenderUnknown: true}

// disposition applies the catalog default (permanent for an unknown
// recipient, a relay denial and a listing, temporary for the DNS names), an
// override, and soft bounce, which always wins over a permanent
// disposition.
func (s *session) disposition(key string) decision {
	d := decision{disposition: "permanent", source: "catalog"}
	if temporaryKeys[key] {
		d.disposition = "temporary"
	}

	if v, ok := s.p.Dispositions[key]; ok {
		d.disposition, d.source = v, "override"
	}

	d.soft = d.disposition == "permanent" && s.p.SoftBounce
	d.permanent = d.disposition == "permanent" && !d.soft

	return d
}

// logDecision records each step of the decision order separately: the
// key, the original catalog reply with its text, the disposition and its
// source, the soft-bounce effect and the effective codes. It names no
// address; the effective text is left out, since address mode adds one.
func (s *session) logDecision(key string, orig, out smtp.Reply, d decision) {
	s.p.logger().Info("reply decision", "session", s.sid, "key", key,
		"original_code", orig.Code, "original_enhanced", orig.Enhanced.String(), "original_text", strings.Join(orig.Lines, " "),
		"disposition", d.disposition, "source", d.source, "soft_bounce", d.soft, "disclosure", s.p.Disclosure,
		"code", out.Code, "enhanced", out.Enhanced.String())
}

// unknownRecipient renders an unknown-mailbox reply in the instance's
// disclosure mode. Only "address" names a mailbox, and only the one this
// RCPT carried before any rewriting, when it fits as printable ASCII.
func (s *session) unknownRecipient(to smtp.RcptTo, perm bool) smtp.Reply {
	rp := smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4}}
	if perm {
		rp = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}}
	}

	switch s.p.Disclosure {
	case discloseReason, discloseAddress:
		text := "No such mailbox"

		if s.p.Disclosure == discloseAddress {
			enhanced := rp.Enhanced
			if s.plain(phaseRcpt) {
				enhanced = smtp.EnhancedCode{}
			}

			if addr := to.Path.String(); printable(addr) && smtp.RenderedLen(enhanced, text+" "+addr, true) <= maxReplyLine {
				text += " " + addr
			}
		}

		rp.Lines = []string{text}
	default:
		// generic: one reply for every unknown-recipient reason.
		if perm {
			rp.Enhanced = smtp.EnhancedCode{Class: 5}
		}

		rp.Lines = []string{"Recipient unavailable"}
	}

	return rp
}

// maxReplyLine is the reply line limit with CRLF (RFC 5321 §4.5.3.1.5).
const maxReplyLine = 512

// printable reports printable ASCII without controls.
func printable(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}

	return true
}
