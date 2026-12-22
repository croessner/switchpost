package smtp

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// XCLIENT, server side (Postfix XCLIENT_README): an authorized SMTP
// intermediary replaces the client view of the session. The session
// offers only the attributes ServerConfig.XClient names, never LOGIN:
// a login comes from SMTP AUTH alone. After a positive handler reply the
// session starts again at the greeting, keeps TLS and asks for a new
// EHLO.

// XClientAttributes are the attributes a session may offer, in EHLO
// order.
var XClientAttributes = []string{"NAME", "ADDR", "PORT", "PROTO", "HELO"}

// Special attribute values: the sender does not know the attribute.
const (
	Unavailable     = "[UNAVAILABLE]"
	TempUnavailable = "[TEMPUNAVAIL]"
)

// XClient is a validated XCLIENT command: the attributes it sets, by
// upper-case name, after xtext decoding. A value "[UNAVAILABLE]" or
// "[TEMPUNAVAIL]" says the intermediary does not know it.
type XClient struct {
	Attrs map[string]string
}

// XClientHandler is an optional Handler extension: XClient decides a
// validated XCLIENT command. A 2xx reply (or the zero Reply) restarts the
// session with the configured greeting; a 554 replaces the greeting and
// leaves only QUIT; a 421 closes; any other reply refuses the command
// and keeps the current view.
type XClientHandler interface {
	XClient(ctx context.Context, x XClient) Reply
}

var replyXClientDenied = Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 0}, Lines: []string{"Insufficient authorization"}}

// offersXClient is true when the session may announce XCLIENT: an
// extended hello, attributes configured, a handler that decides it and
// no login yet (a login is never repurposed).
func (s *session) offersXClient() bool {
	_, ok := s.h.(XClientHandler)

	return ok && len(s.cfg.XClient) > 0 && s.extended && !s.authenticated && !s.cfg.LMTP && !s.needsTLS("XCLIENT")
}

// attrLine is an EHLO keyword with the offered ones of all attributes.
func attrLine(keyword string, all, offered []string) string {
	for _, a := range all {
		if slices.Contains(offered, a) {
			keyword += " " + a
		}
	}

	return keyword
}

func (s *session) cmdXClient(cmd Command) error {
	h, ok := s.h.(XClientHandler)

	switch {
	case !ok || len(s.cfg.XClient) == 0 || s.cfg.LMTP:
		return s.refuse(replyUnknown, true)
	case s.hello == "" || s.inMail:
		// Outside a transaction only (XCLIENT_README "XCLIENT Command
		// syntax"), and after the EHLO that announced it.
		return s.refuse(replySequence, true)
	case !s.offersXClient():
		return s.refuse(replyXClientDenied, true)
	}

	attrs, ok := parseAttrs(cmd.Arg, s.cfg.XClient, validXClientValue)
	if !ok {
		return s.refuse(replySyntax, true)
	}

	x := XClient{Attrs: attrs}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	rp, err := s.call(func() Reply { return h.XClient(s.ctx, x) })
	if err != nil {
		return err
	}

	if !validClass(rp, false) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	switch {
	case rp.Code == 421:
		return s.closeWith(rp, ErrRefused)
	case rp.Code == 554:
		s.restart()
		s.refused = true

		return s.sendNow(rp)
	case rp.Code != 0 && rp.Code/100 != 2:
		return s.answer(rp)
	}

	s.restart()

	return s.sendNow(s.greeting())
}

// restart forgets the hello and its extensions, as a new connection
// would; TLS and the counters stay.
func (s *session) restart() {
	s.hello, s.extended, s.enhanced, s.ext, s.mechs, s.forward = "", false, false, Extensions{}, nil, nil
}

// parseAttrs parses "attr=xtext ..." of XCLIENT and XFORWARD: every name
// must be offered, at most once, every value valid; any error refuses the
// whole command, so nothing changes partly. A special value counts in any
// case (XFORWARD_README note 3) and is returned in capitals.
func parseAttrs(arg string, offered []string, valid func(name, v string) bool) (map[string]string, bool) {
	out := map[string]string{}

	fields := strings.Fields(arg)
	if len(fields) == 0 || strings.Count(arg, " ") != len(fields)-1 || strings.TrimSpace(arg) != arg {
		return nil, false
	}

	for _, f := range fields {
		name, raw, ok := strings.Cut(f, "=")
		name = strings.ToUpper(name)

		if !ok || !slices.Contains(offered, name) || out[name] != "" {
			return nil, false
		}

		v, ok := DecodeXtext(raw)
		if up := strings.ToUpper(v); up == Unavailable || up == TempUnavailable {
			v = up
		}

		if !ok || v == "" || !valid(name, v) {
			return nil, false
		}

		out[name] = v
	}

	return out, true
}

func validXClientValue(name, v string) bool {
	if v == Unavailable || (v == TempUnavailable && (name == "NAME" || name == "ADDR")) {
		return true
	}

	switch name {
	case "ADDR":
		_, ok := XClientAddr(v)

		return ok
	case "PORT":
		n, err := strconv.ParseUint(v, 10, 16)

		return err == nil && strconv.FormatUint(n, 10) == v
	case "PROTO":
		return v == "SMTP" || v == "ESMTP"
	case "NAME":
		return v[0] != '[' && validHelloName(v)
	case "HELO":
		return validHelloName(v)
	}

	return false
}

// XClientAddr parses an XCLIENT ADDR value: dotted IPv4, or IPv6 with
// the "IPV6:" prefix (XCLIENT_README "XCLIENT attribute values").
func XClientAddr(v string) (netip.Addr, bool) {
	if rest, ok := strings.CutPrefix(strings.ToUpper(v), "IPV6:"); ok {
		a, err := netip.ParseAddr(v[len(v)-len(rest):])

		return a, err == nil && a.Is6() && !a.Is4In6() && a.Zone() == ""
	}

	a, err := netip.ParseAddr(v)

	return a, err == nil && a.Is4()
}
