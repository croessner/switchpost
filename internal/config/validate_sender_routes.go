package config

import (
	"net"
	"net/netip"
	"strings"
)

// validateSenderRoutes checks the instances' route groups and sender routes
// (M12.1): every entry has one condition and one target, a catch-all ends
// the list, and every target can take an external recipient.
func validateSenderRoutes(c *Config, fail func(Code, Path, string, ...Source)) {
	archive := ArchiveRoutes(*c)

	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}

		target := func(route string, p Path) { validateSenderTarget(c, archive, route, p, fail) }

		for _, g := range sortedKeys(in.RouteGroups) {
			gp := ip.Child("smtp.route_groups").Child(g).Child("smtp.members")
			seen := map[Ref]bool{}

			for i, m := range in.RouteGroups[g].Members {
				target(string(m.RouteRef), gp.Index(i).Child("smtp.route_ref"))

				if seen[m.RouteRef] {
					fail(CodeConflict, gp.Index(i).Child("smtp.route_ref"), "each route once per group")
				}

				seen[m.RouteRef] = true
			}
		}

		for i, e := range in.SenderRoutes {
			validateSenderRoute(c, in, e, i, ip, target, fail)
		}
	}
}

func validateSenderRoute(c *Config, in Instance, e SenderRoute, i int, ip Path, target func(string, Path), fail func(Code, Path, string, ...Source)) {
	p := ip.Child("smtp.sender_routes").Index(i)
	conditions := count(e.EmptySender, e.SenderDomain != "", e.SenderMap != "")
	targets := count(e.RouteRef != "", e.GroupRef != "", e.SenderMap != "")

	switch {
	case conditions > 1:
		fail(CodeConflict, p, "one of smtp.empty_envelope_sender, smtp.sender_domain and smtp.sender_map_ref")
	case targets != 1:
		fail(CodeConflict, p, "one target: smtp.route_ref or smtp.route_group_ref; a smtp.sender_map_ref names the routes itself")
	case conditions == 0 && i < len(in.SenderRoutes)-1:
		fail(CodeConflict, p, "a condition: an entry without one takes every sender and must be the last")
	}

	if len(e.Routes) > 0 && e.SenderMap == "" {
		fail(CodeConflict, p.Child("smtp.route_allowlist_ref"), "smtp.sender_map_ref")
	}

	if e.RouteRef != "" {
		target(string(e.RouteRef), p.Child("smtp.route_ref"))
	}

	if e.GroupRef != "" {
		if _, ok := in.RouteGroups[e.GroupRef]; !ok {
			fail(CodeUnknownReference, p.Child("smtp.route_group_ref"), "the name of a smtp.route_groups entry of this instance")
		}
	}

	if e.SenderMap != "" {
		validateSenderMap(c, in, e, p, ip, target, fail)
	}
}

func count(set ...bool) int {
	n := 0

	for _, s := range set {
		if s {
			n++
		}
	}

	return n
}

func validateSenderMap(c *Config, in Instance, e SenderRoute, p, ip Path, target func(string, Path), fail func(Code, Path, string, ...Source)) {
	// The map follows the rules of a transport map searched by sender.
	as := RouteChoice{Use: "transport_map", MapRef: e.SenderMap, LookupKey: "sender", Routes: e.Routes}

	validateTransportMap(c, in, as, p, ip, func(code Code, at Path, expected string, related ...Source) {
		if len(at) > 0 && at[len(at)-1] == "smtp.map_ref" {
			at = p.Child("smtp.sender_map_ref")
		}

		fail(code, at, expected, related...)
	})
	mapRoutes(in, as, ip, p, func(route string, at Path) {
		if _, ok := c.Routes[route]; ok { // an unknown one is reported above
			target(route, at)
		}
	})
}

// validateSenderTarget refuses a route that cannot take a recipient at a
// foreign domain: relay authorization admitted it for the way out.
func validateSenderTarget(c *Config, archive map[string]bool, route string, p Path, fail func(Code, Path, string, ...Source)) {
	r, ok := c.Routes[route]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a routing.routes entry")
	case r.FinalDelivery, r.Transport == "discard", r.Transport == "lmtp", r.Transport == "srsmail", archive[route], r.DeliveryHeaders.XOriginalTo:
		fail(CodeConflict, p, "a route to other hosts: no final delivery, discard, lmtp, srsmail or archive route and none with smtp.x_original_to")
	}
}

// validateAllowedNetworks bounds routing.allowed_networks: a fixed TCP next
// hop whose certificate is verified, and no range that allows nearly
// everything.
func validateAllowedNetworks(r Route, p Path, fail func(Code, Path, string, ...Source)) {
	if len(r.AllowedNetworks) == 0 {
		return
	}

	p = p.Child("routing.allowed_networks")

	// A name is as good as an address: what it resolves to is checked when dialed.
	if _, _, err := net.SplitHostPort(r.NextHop); err != nil || strings.HasPrefix(r.NextHop, "unix:") || r.Transport != "smtp" && r.Transport != "lmtp" || r.TLSPolicy != "verify" {
		fail(CodeConflict, p, "a fixed host:port next hop over smtp or lmtp with smtp.tls_policy: verify")
	}

	for i, n := range r.AllowedNetworks {
		pfx, err := netip.ParsePrefix(n)
		if err != nil {
			continue // reported by the format check
		}

		if least := map[bool]int{true: 8, false: 16}[pfx.Addr().Is4()]; pfx.Bits() < least {
			fail(CodeOutOfRange, p.Index(i), "at least /8 for IPv4 and /16 for IPv6")
		}
	}
}
