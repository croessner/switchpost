package deliver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// Direct route properties (draft-03 §6.6, M14.3): beside the name of a route a
// scanner with grants may choose its next hop, port, source address and TLS
// requirement. The choice is bound with the route, once, and every attempt
// applies it to the route as configured then. A chosen next hop is found and
// guarded like a mail exchanger: never this instance itself, public addresses
// only, and those of the route's allowed networks for the route's own host. It gets no login and no
// origin of the message, which belong to the route's own next hop.

const (
	// reasonOverride defers a recipient whose bound properties the route as
	// configured now cannot take.
	reasonOverride = "route.override"
	smtpPort       = 25
)

// chosenHop replaces a route's next hop.
type chosenHop struct {
	name   string // a domain or host; empty for the recipient's domain
	lookup bool   // look up the exchangers of name
	port   uint16
	fixed  bool // the route has a next hop of its own
}

// policyKey is what a TLS policy map is asked for: a fixed route's next hop with
// its port, otherwise the domain whose exchangers are looked up.
func (h *chosenHop) policyKey(domain string) string {
	switch {
	case h.named() && h.fixed:
		return net.JoinHostPort(h.name, strconv.Itoa(int(h.port)))
	case h.named():
		return h.name
	}

	return domain
}

// named reports a host or domain of its own, for every recipient alike.
func (h *chosenHop) named() bool { return h != nil && h.name != "" }

// plainRelay reports a route whose transport takes direct properties: SMTP to
// another system, no gRPC handoff, no srsmail and no final destination.
func plainRelay(r Route) bool {
	_, _, tcp := tcpHop(r.NextHop)

	return !r.LMTP && r.Relay == nil && r.SRSMail == nil && !finalRoute(r) && (r.MX || tcp)
}

func tcpHop(hop string) (host string, port uint16, ok bool) {
	h, p, err := net.SplitHostPort(hop)
	if err != nil {
		return "", 0, false
	}

	n, err := strconv.ParseUint(p, 10, 16)

	return h, uint16(n), err == nil
}

// tlsRank is the requirement a route applies, in the terms of the draft.
func tlsRank(r Route) int {
	switch {
	case r.TLS == nil:
		return queuewire.TLSRank("none")
	case authenticates(r.TLS), r.DANEOnly:
		return queuewire.TLSRank("verified")
	case r.TLS.Required:
		return queuewire.TLSRank("required")
	default:
		return queuewire.TLSRank("opportunistic")
	}
}

// tlsRankName is the draft's name of a requirement.
func tlsRankName(rank int) string {
	for _, n := range []string{"none", "opportunistic", "required", "verified"} {
		if queuewire.TLSRank(n) == rank {
			return n
		}
	}

	return ""
}

// checkOverride reports why route r cannot take o, "" when it can.
func checkOverride(r Route, o queuewire.RouteOverride) string {
	rank := queuewire.TLSRank(o.TLS)

	switch {
	case o == (queuewire.RouteOverride{}):
		return ""
	case !plainRelay(r):
		return "a route that is no SMTP relay takes no direct properties"
	case (r.Auth != nil || r.Provenance.XClient || r.Provenance.XForward) && (o.Hop() || rank >= 0 && rank < tlsRank(r)):
		return "a login or the origin of the message stays with the route's own next hop and its TLS policy"
	case rank >= 0 && r.PolicyMap != "":
		return "the route's TLS policy map decides about TLS"
	case rank >= 0 && rank < tlsRank(r) && !o.Relaxed:
		return "a TLS requirement below the route's"
	}

	return ""
}

// overridden is the route with the properties applied.
func overridden(r Route, o queuewire.RouteOverride, roots *x509.CertPool) Route {
	if o.Hop() {
		hop := chosenHop{name: o.NextHop, lookup: r.MX, port: smtpPort}

		own := false

		if host, port, ok := tcpHop(r.NextHop); ok && !r.MX {
			hop.fixed, hop.port = true, port
			if hop.name == "" {
				hop.name = host
			}

			own = strings.EqualFold(hop.name, host)
		}

		if o.Port != 0 {
			hop.port = o.Port
		}

		if o.MXLookup != nil {
			hop.lookup = *o.MXLookup
		}

		// The exchanger path resolves, guards and tries addresses; its target
		// sets the name TLS verifies.
		r.MX, r.Hop, r.NextHop = true, &hop, "mx"

		if !own || hop.lookup {
			r.Networks = nil // the operator's exception is for the host they named
		}

		r.Auth, r.Provenance.XClient, r.Provenance.XForward = nil, false, false
	}

	if a, err := netip.ParseAddr(o.SourceIP); err == nil {
		if a = a.Unmap(); a.Is4() {
			r.Source = Source{V4: a, NoV6: true}
		} else {
			r.Source = Source{V6: a, NoV4: true}
		}
	}

	if o.TLS != "" {
		r = withTLSRank(r, o, roots)
	}

	return r
}

// withTLSRank applies the TLS requirement. Below the route's own it also leaves
// out what the destination publishes, as "TLS-Required: No" does (§6.6).
func withTLSRank(r Route, o queuewire.RouteOverride, roots *x509.CertPool) Route {
	rank := queuewire.TLSRank(o.TLS)
	if rank == tlsRank(r) {
		return r
	}

	if rank < tlsRank(r) || o.Relaxed && rank < queuewire.TLSRank("verified") {
		r.Unpublished, r.DANEOnly = true, false
	}

	host := ""
	if !r.MX {
		host = hopHost(r.NextHop)
	}

	switch o.TLS {
	case "none":
		r.TLS = nil
	case "opportunistic", "required":
		r.TLS = unverifiedTLS(host, o.TLS == "required")
	default:
		r.TLS = &smtp.ClientTLS{Config: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}, Required: true}
	}

	return r
}

// applyOverride gives the attempt its route with the bound properties; false
// when the route cannot take them any more.
func (a *run) applyOverride() bool {
	o, ok := queuewire.DecodeRouteOverride(a.l.Override)
	if !ok {
		return false
	}

	if o == (queuewire.RouteOverride{}) {
		return true
	}

	base, known := a.g.routes[a.l.Route]
	if !known {
		return true // route.unknown says so
	}

	// REQUIRETLS stands above a scanner's right to relax (§6.6).
	if a.l.RequireTLS && o.Relaxed && queuewire.TLSRank(o.TLS) < tlsRank(base) {
		o.TLS, o.Relaxed = "", false
	}

	if why := checkOverride(base, o); why != "" {
		a.s.cfg.Log.Error("the route cannot take the properties its recipients are bound to", "queue_id", a.l.QueueID, "route", a.l.Route, "cause", why)

		return false
	}

	routes := maps.Clone(a.g.routes)
	routes[a.l.Route] = overridden(base, o, a.s.cfg.MX.STSRoots)
	a.g.routes, a.detached = routes, o.Hop() // this attempt's view only

	return true
}

// planRoute resolves where an exchanger route goes: the recipient's domain, or
// the hop a scanner chose.
func (a *run) planRoute(ctx context.Context, m MXConfig, route Route, domain string) ([]target, *planFailure) {
	if route.Hop == nil {
		return m.plan(ctx, domain)
	}

	if m.Allow = allowIn(m.Allow, route.Networks); route.Hop.name != "" {
		domain = route.Hop.name
	}

	if ip, err := netip.ParseAddr(domain); err == nil {
		return m.literal(domain, ip)
	}

	if route.Hop.lookup {
		return m.plan(ctx, domain)
	}

	return m.planHost(ctx, domain)
}

// allowIn extends the destination guard by the networks the operator allows for
// the route.
func allowIn(allow func(netip.Addr) bool, networks []netip.Prefix) func(netip.Addr) bool {
	if allow == nil {
		allow = PublicUnicast
	}

	return func(a netip.Addr) bool {
		return allow(a) || slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
	}
}

// routeView is a recipient's route as a scanner sees it (§6.6): its name and
// the properties chosen beside it, null where the route's own apply.
func routeView(name string, o queuewire.RouteOverride) map[string]any {
	port, lookup := any(nil), any(nil)
	if o.Port != 0 {
		port = json.Number(strconv.Itoa(int(o.Port)))
	}

	if o.MXLookup != nil {
		lookup = *o.MXLookup
	}

	return map[string]any{"name": name, "nextHop": orNull(o.NextHop), "port": port, "mxLookup": lookup, "sourceIp": orNull(o.SourceIP), "tls": orNull(o.TLS)}
}

// overrideOf reads the properties of a changed route object.
func overrideOf(rcpt any, relaxed bool) (queuewire.RouteOverride, error) {
	var o queuewire.RouteOverride

	m, _ := rcpt.(map[string]any)
	r, _ := m["route"].(map[string]any)

	for k, v := range r {
		if v == nil {
			continue
		}

		ok := true

		switch k {
		case "name":
		case "nextHop":
			o.NextHop, ok = v.(string)
		case "sourceIp":
			o.SourceIP, ok = v.(string)
		case "tls":
			o.TLS, ok = v.(string)
		case "mxLookup":
			var b bool

			b, ok = v.(bool)
			o.MXLookup = &b
		case "port":
			n, _ := v.(json.Number)
			p, err := strconv.ParseUint(n.String(), 10, 16)
			o.Port, ok = uint16(p), err == nil && p > 0
		default:
			ok = false
		}

		if !ok {
			return o, fmt.Errorf("%w: route %s", hooks.ErrInvalid, k)
		}
	}

	o.Relaxed = relaxed && o.TLS != ""

	if _, ok := queuewire.DecodeRouteOverride(o.Encode()); !ok {
		return o, fmt.Errorf("%w: route properties", hooks.ErrInvalid)
	}

	return o, nil
}
