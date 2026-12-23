package config

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// validateBudgets checks the egress budgets (M3.4 WP-8, ARCHITECTURE
// "Local delivery rates per source IP and recipient domain"): profile
// references, destination maps whose hits name profiles, source
// addresses as keys, a counter directory wherever a budget applies, and the address of the
// hold digest, which an instance may inherit.
func validateBudgets(c *Config, fail func(Code, Path, string, ...Source)) {
	maps := validateRouteBudgets(c, fail)

	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}
		limited := len(in.SourceIPLimits) > 0 || slices.ContainsFunc(sortedKeys(c.Routes), func(r string) bool { return c.Routes[r].DefaultDestinationLimit != "" })

		for _, m := range sortedKeys(in.Maps) {
			if !maps[m] {
				continue
			}

			limited = true

			validateDestinationMap(c, in, m, ip, fail)
		}

		for _, a := range sortedKeys(in.SourceIPLimits) {
			if p, err := netip.ParseAddr(a); err != nil || p.Zone() != "" || p.Is4In6() || p.String() != a {
				fail(CodeInvalidValue, ip.Child("smtp.source_ip_limits").Child(a), "a source address in canonical form")
			}
		}

		if in.HoldNotifyByMail && in.Postmaster == "" && c.Postmaster == "" {
			fail(CodeRequired, ip.Child("core.postmaster"), "an address, here or globally, for queue.hold_notify_by_mail_enabled")
		}

		if limited && in.RateStateDirectory == "" {
			fail(CodeRequired, ip.Child("smtp.rate_state_directory"), "a directory for the durable egress counters")
		}
	}
}

// validateDestinationMap requires that every hit names a rate profile. The
// value of a lookup service, or one a pattern substitutes, is checked when
// it is looked up (M10.5).
func validateDestinationMap(c *Config, in Instance, name string, ip Path, fail func(Code, Path, string, ...Source)) {
	m, mp := in.Maps[name], ip.Child("lookup.maps").Child(name)

	switch {
	case m.List():
		for _, ref := range knownMembers(in, m) {
			validateDestinationMap(c, in, ref, ip, fail)
		}

		return
	case m.Regexp():
		validatePatternValues(m, mp, true, func(v string) bool { _, ok := c.RateLimits[v]; return ok }, "the name of a smtp.rate_limits entry", fail)

		return
	case m.Dynamic():
		if m.ConnectionRef != "" && m.Service != "map" {
			fail(CodeConflict, mp.Child("lookup.service"), "map for destination limits")
		}

		return
	}

	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		v := m.Entries[k]

		// One domain in two spellings would pick a profile at random.
		// The spelling deliver counts in: A-labels, lower case, no
		// trailing dot.
		norm := strings.TrimSuffix(k, ".")
		if a, err := idna.Lookup.ToASCII(norm); err == nil {
			norm = a
		}

		// Trimmed after mapping too, which turns an IDNA full stop into
		// a dot, as deliver's budgetDomain does.
		norm = strings.ToLower(strings.TrimSuffix(norm, "."))
		if other, dup := seen[norm]; dup {
			fail(CodeConflict, mp.Child("lookup.entries").Child(k), "one entry per domain; "+other+" names the same domain")

			continue
		}

		seen[norm] = k

		if len(v) != 1 {
			fail(CodeInvalidValue, mp.Child("lookup.entries").Child(k), "exactly one smtp.rate_limits profile name")

			continue
		}

		if _, ok := c.RateLimits[v[0]]; !ok {
			fail(CodeUnknownReference, mp.Child("lookup.entries").Child(k), "the name of a smtp.rate_limits entry")
		}
	}
}

// validateRouteBudgets checks the routes' profile and map references and
// returns the names of the maps used as destination maps.
func validateRouteBudgets(c *Config, fail func(Code, Path, string, ...Source)) map[string]bool {
	maps := map[string]bool{}

	for _, name := range sortedKeys(c.Routes) {
		r, rp := c.Routes[name], Path{"routing.routes", name}

		if _, ok := c.RateLimits[string(r.DefaultDestinationLimit)]; r.DefaultDestinationLimit != "" && !ok {
			fail(CodeUnknownReference, rp.Child("smtp.default_destination_limit_ref"), "the name of a smtp.rate_limits entry")
		}

		if r.DestinationLimitMap == "" {
			continue
		}

		maps[r.DestinationLimitMap] = true

		if r.DefaultDestinationLimit == "" {
			fail(CodeRequired, rp.Child("smtp.default_destination_limit_ref"), "the profile for domains the destination map does not list")
		}

		// Every instance's deliver role compiles every route, so each
		// instance needs the map; a missing one would stop that role at
		// start instead of at load.
		for _, in := range sortedKeys(c.Instances) {
			if _, ok := c.Instances[in].Maps[r.DestinationLimitMap]; !ok {
				fail(CodeUnknownReference, rp.Child("smtp.destination_limit_map_ref"), "the name of a lookup.maps entry of every instance, since every instance delivers on every route; instance "+in+" lacks it")
			}
		}
	}

	return maps
}
