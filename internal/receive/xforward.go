package receive

import (
	"net/netip"
	"strconv"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// known is an attribute value, "" for one its sender does not know.
func known(v string) string {
	if v == smtp.Unavailable || v == smtp.TempUnavailable {
		return ""
	}

	return v
}

// xforwardOffer returns the attributes the listener takes from peer, or nil.
func xforwardOffer(x config.XForward, peer netip.Addr) []string {
	return xclientOffer(config.XClient(x), peer)
}

// takeForwarded records what an authorized hop said about the message's
// origin (XFORWARD): for the log and a later hop, never for a decision.
func (s *session) takeForwarded(attrs map[string]string) *queuewire.Origin {
	if len(attrs) == 0 {
		return nil
	}

	o := &queuewire.Origin{
		Name: known(attrs["NAME"]), Addr: known(attrs["ADDR"]), Port: known(attrs["PORT"]), Proto: known(attrs["PROTO"]),
		Helo: known(attrs["HELO"]), Ident: known(attrs["IDENT"]), Source: known(attrs["SOURCE"]),
	}

	s.logger().Info("origin forwarded by XFORWARD", "session", s.sid, "listener", s.listener, "peer", s.peer.String(),
		"name", o.Name, "addr", o.Addr, "port", o.Port, "proto", o.Proto, "helo", o.Helo, "ident", o.Ident, "source", o.Source)

	return o
}

// provenance is the origin stored with the job: the session's client view
// where a route passes it on, and a forwarded record. Neither fills gaps of
// the other.
func (s *session) provenance() string {
	p := queuewire.Provenance{Forwarded: s.forwarded, Source: s.source, Accepted: &queuewire.Accepted{Session: s.sid, Listener: s.listener, Ingress: s.ingress, Origin: "external", Kind: "mail"}}

	if s.txGen != nil {
		p.Accepted.Revision = s.txGen.revision
	}

	if s.source != nil {
		p.Accepted.Origin, p.Accepted.Kind = s.source.Origin, s.source.Kind
	}

	if s.keepOrigin && s.clientAddr.IsValid() {
		p.Client = &queuewire.Origin{Name: s.clientName, Addr: addrAttr(s.clientAddr), Proto: s.protocol, Helo: s.helo}
		if s.hooks.conn.clientPort != 0 {
			p.Client.Port = strconv.Itoa(int(s.hooks.conn.clientPort))
		}
	}

	return p.Encode()
}

// addrAttr is an address as the ADDR attribute writes it.
func addrAttr(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		return "IPV6:" + a.String()
	}

	return a.String()
}

// passesOrigin reports a route that hands a message's origin on.
func passesOrigin(routes map[string]config.Route) bool {
	for _, r := range routes {
		if r.Provenance.XClient || r.Provenance.XForward {
			return true
		}
	}

	return false
}
