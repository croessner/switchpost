package smtp

import (
	"slices"
	"strconv"
	"strings"
)

// Capabilities are the extensions of an EHLO or LHLO reply by keyword, with
// their parameters; "" has none.
type Capabilities map[string]string

// CapabilityHandler is implemented by a Handler that may withhold extensions
// from a client.
type CapabilityHandler interface {
	// Capabilities is asked after an accepted EHLO or LHLO, whose Hello named
	// what the session offers. What it leaves out is neither announced nor
	// served until the next hello: a keyword, a parameter, or a part of SIZE.
	// It never adds anything; nil withholds nothing.
	Capabilities() Capabilities
}

// offers is what the session would announce to an accepted hello.
func (s *session) offers(verb string) Capabilities {
	if verb == "HELO" {
		return nil
	}

	hello, extended, cfg, mechs, caps, noSize := s.hello, s.extended, s.cfg, s.mechs, s.caps, s.noSize
	defer func() {
		s.hello, s.extended, s.cfg, s.mechs, s.caps, s.noSize = hello, extended, cfg, mechs, caps, noSize
	}()

	s.restore()
	s.hello, s.extended, s.mechs = verb, true, s.authMechanisms()

	return capabilitiesOf(s.helloReply(true).Lines[1:])
}

func capabilitiesOf(lines []string) Capabilities {
	out := Capabilities{}

	for _, l := range lines {
		k, v, _ := strings.Cut(l, " ")
		out[k] = v
	}

	return out
}

// restore ends what the last hello withheld.
func (s *session) restore() { s.cfg, s.caps, s.noSize = s.full, nil, false }

// withhold takes the handler's restriction into force: an extension that is
// not announced is not served either.
func (s *session) withhold() {
	h, ok := s.h.(CapabilityHandler)
	if !ok || !s.extended {
		return
	}

	caps := h.Capabilities()
	if caps == nil {
		return
	}

	s.caps = caps

	for k, v := range capabilitiesOf(s.unrestricted()) {
		if now, ok := caps[k]; !ok || now != v {
			s.reduce(k, now, ok)
		}
	}
}

// reduce applies one difference: a keyword that is gone, or its parameters.
func (s *session) reduce(keyword, now string, kept bool) {
	if !kept {
		s.remove(keyword)

		return
	}

	params := strings.Fields(now)
	gone := func(p string) bool { return !slices.Contains(params, p) }

	switch keyword {
	case "SIZE":
		if n, err := strconv.ParseInt(now, 10, 64); err == nil && n > 0 && n < s.cfg.MaxMessageBytes {
			s.cfg.MaxMessageBytes = n
		}
	case "AUTH":
		s.mechs = slices.DeleteFunc(slices.Clone(s.mechs), gone)
	case "XCLIENT":
		s.cfg.XClient = slices.DeleteFunc(slices.Clone(s.cfg.XClient), gone)
	case "XFORWARD":
		s.cfg.XForward = slices.DeleteFunc(slices.Clone(s.cfg.XForward), gone)
	}
}

// remove switches an extension off. The limits that SIZE and LIMITS tell stay in
// force, but MAIL takes no SIZE any more (RFC 1870 §4).
func (s *session) remove(keyword string) {
	switch keyword {
	case "SIZE":
		s.noSize = true
	case "PIPELINING":
		s.cfg.NoPipelining = true
	case "CHUNKING":
		s.cfg.Chunking = false
	case "8BITMIME":
		s.cfg.EightBitMIME = false
	case "SMTPUTF8":
		s.cfg.SMTPUTF8 = false
	case "DSN":
		s.cfg.DSN = false
	case "REQUIRETLS":
		s.cfg.RequireTLS = false
	case "STARTTLS":
		s.cfg.TLS = nil
	case "ENHANCEDSTATUSCODES":
		s.enhanced = false
	case "AUTH":
		s.mechs = nil
	case "XCLIENT":
		s.cfg.XClient = nil
	case "XFORWARD":
		s.cfg.XForward = nil
	case s.cfg.PrivateMailParam:
		s.cfg.PrivateMailParam = ""
	}
}

// announced are the lines of the reply that the handler left, as it left them.
func (s *session) announced(lines []string) []string {
	if s.caps == nil {
		return lines
	}

	var out []string

	for _, l := range lines {
		k, v, _ := strings.Cut(l, " ")

		now, ok := s.caps[k]
		if !ok {
			continue
		}

		if k != "AUTH" { // the mechanisms may have changed since
			v = now
		}

		out = append(out, strings.TrimSpace(k+" "+v))
	}

	return out
}
