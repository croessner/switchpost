package smtp

import (
	"maps"
	"slices"
	"strings"
)

// XFORWARD (Postfix XFORWARD_README): an internal hop hands over where a
// message came from, for tracing only. The values belong to the next mail
// transaction, never replace the session's own view and grant nothing.

// XForwardAttributes are the attributes a session may take, in EHLO order.
var XForwardAttributes = []string{"NAME", "ADDR", "PORT", "PROTO", "HELO", "IDENT", "SOURCE"}

// offersXForward is true when the session may announce XFORWARD.
func (s *session) offersXForward() bool {
	return len(s.cfg.XForward) > 0 && s.extended && !s.cfg.LMTP && !s.needsTLS("XFORWARD")
}

// cmdXForward adds attributes to the record of the next transaction.
func (s *session) cmdXForward(cmd Command) error {
	switch {
	case len(s.cfg.XForward) == 0 || s.cfg.LMTP:
		return s.refuse(replyUnknown, true)
	case s.hello == "" || s.inMail:
		return s.refuse(replySequence, true)
	case !s.offersXForward():
		return s.refuse(replyXClientDenied, true)
	}

	attrs, ok := parseAttrs(cmd.Arg, s.cfg.XForward, ValidXForwardValue)
	if !ok {
		return s.refuse(replySyntax, true)
	}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	// A new map: the last transaction's handler may still hold the old one.
	next := maps.Clone(s.forward)
	if next == nil {
		next = attrs
	} else {
		maps.Copy(next, attrs)
	}

	s.forward = next

	return s.answer(replyOK)
}

// ValidXForwardValue checks a decoded attribute value: printable ASCII
// without white space or characters special in a header, at most 255
// octets, and the form its attribute prescribes.
func ValidXForwardValue(name, v string) bool {
	if v == Unavailable {
		return true
	}

	if v == "" || len(v) > 255 || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`()<>",;\`, r) }) {
		return false
	}

	switch name {
	case "ADDR", "PORT":
		return validXClientValue(name, v)
	case "PROTO":
		return len(v) <= 64
	case "SOURCE":
		return v == "LOCAL" || v == "REMOTE"
	}

	return slices.Contains(XForwardAttributes, name)
}
