package receive

import (
	"context"
	"net/netip"
	"slices"
	"strconv"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// XCLIENT on a listener with smtpd.xclient (ARCHITECTURE "Optional SMTP
// provenance information", docs/addresses-and-provenance.md "XCLIENT for
// delegated inbound checks"): a trusted intermediary, identified by its
// socket address, replaces the client view. The session restarts at the
// greeting, the connect list decides again for the new client, and
// admission counts the new client in place of the intermediary. LOGIN is
// never offered: a login comes from SMTP AUTH and Nauthilus alone.

// clientName is the client host name for Milter and policy services:
// the XCLIENT NAME, else "unknown" as Postfix reports it.
func clientName(f sessionFacts) string {
	if f.clientName == "" {
		return "unknown"
	}

	return f.clientName
}

// xclientOffer returns the attributes the listener offers peer, or nil.
func xclientOffer(x config.XClient, peer netip.Addr) []string {
	if len(x.Attributes) == 0 || !peer.IsValid() || !slices.ContainsFunc(prefixes(x.TrustedPeers), func(p netip.Prefix) bool { return p.Contains(peer) }) {
		return nil
	}

	return x.Attributes
}

// XClient applies a validated XCLIENT command (smtp.XClientHandler).
// Attributes not sent keep their value; [UNAVAILABLE] and [TEMPUNAVAIL]
// clear it, so no client prefix matches an unknown address.
func (s *session) XClient(ctx context.Context, x smtp.XClient) smtp.Reply {
	addr, port, name := s.xclientView(x)

	client := ""
	if addr.IsValid() {
		client = addr.String()
	}

	// Admission counts the new client once; the intermediary's slot is
	// given back only when the new one is granted. An unchanged address
	// keeps its slot.
	if s.adm != nil && client != s.client {
		release, limit := s.adm.connect(client, s.admLimits)
		if limit != "" {
			s.tel.admission(s.listener, limit)

			if limit == limitClientEntries {
				return replyTableFull
			}

			return replyConnections
		}

		if s.admRelease != nil {
			s.admRelease()
		}

		s.admRelease = release
	}

	s.hooks.proxy.xclient(x.Attrs, s.hooks.conn.clientPort)
	s.hooks.cert = nil // the intermediary's

	s.client, s.clientAddr, s.clientName, s.hooks.conn.clientPort, s.delegated = client, addr, name, port, true
	s.certFP, s.spki = "", "" // the certificate is the intermediary's, not the named client's
	s.admExempt = rcptExempt(client, s.admLimits.RcptExemptClientIPs)
	s.helo, s.protocol, s.verb, s.mechs = "", "", "", nil

	if v, ok := x.Attrs["HELO"]; ok {
		s.namedHelo = known(v)
	}

	if v, ok := x.Attrs["PROTO"]; ok {
		s.namedProto = known(v)
	}

	if s.auth != nil {
		s.auth.facts.ClientIP, s.auth.facts.ClientPort = client, ""
		if port != 0 {
			s.auth.facts.ClientPort = strconv.Itoa(int(port))
		}
	}

	// Milter dialogues opened for the old view end; the next stage opens
	// them with the new client.
	s.milters.close()

	attrs := make([]string, 0, len(x.Attrs))
	for _, a := range smtp.XClientAttributes {
		if _, ok := x.Attrs[a]; ok {
			attrs = append(attrs, a)
		}
	}

	s.logger().Info("client view replaced by XCLIENT", "session", s.sid, "listener", s.listener, "peer", s.peer.String(), "client", client, "attributes", attrs)

	if s.p.Rules == nil {
		return smtp.Reply{}
	}

	return s.connected(ctx)
}

// xclientView is the client view after x: attributes not sent keep the
// current value.
func (s *session) xclientView(x smtp.XClient) (netip.Addr, uint16, string) {
	addr, port, name := s.clientAddr, s.hooks.conn.clientPort, s.clientName

	if v, ok := x.Attrs["ADDR"]; ok {
		addr, _ = smtp.XClientAddr(v) // a special value is the zero address
	}

	if v, ok := x.Attrs["PORT"]; ok {
		n, _ := strconv.ParseUint(v, 10, 16) // [UNAVAILABLE] is 0
		port = uint16(n)
	}

	if v, ok := x.Attrs["NAME"]; ok {
		name = ""
		if v[0] != '[' {
			name = v
		}
	}

	return addr, port, name
}

// connected runs the connect list over the client the session has now.
func (s *session) connected(ctx context.Context) smtp.Reply {
	c := newClock(nil)
	res := s.p.Rules.connect.decide(c.with(s.journal.with(ctx)), s.p.Rules, s.stageFacts(), extRequest{})
	s.noFooterFor(res)

	rp := s.finish(phaseConnect, res.replyFor(replyConnectDenied, replyConnectDefer))
	s.journal.reply("connect", s.client, rp)
	s.refused("connect", rp, c)

	return rp
}
