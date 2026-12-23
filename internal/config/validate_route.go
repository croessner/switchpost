package config

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/smtp"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// routeNameGrant is the outbound grant by which a scanner names a route
// of smtp.route_selection (MTA Hooks -03 §6.6; M3.4 WP-9a).
const routeNameGrant = "/envelope/to/*/route/name"

// routeTLSGrant and the other paths below routeGrants are the direct properties
// of a route (draft-03 §6.6, M14.3).
const (
	routeGrants   = "/envelope/to/*/route"
	routeTLSGrant = "/envelope/to/*/route/tls"
)

// validateRouteSelection checks smtp.route_selection: each entry one
// shape, static transport maps whose hits name routes, conditions with
// a route, hook entries naming a listed registration that may name
// routes, and every route-granting registration placed in the list,
// since its position decides its precedence (ARCHITECTURE "Selection
// for an unbound recipient").
func validateRouteSelection(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}
		lp := ip.Child("smtp.route_selection")
		hooked := map[string]bool{}

		for i, e := range in.RouteSelection {
			ep := lp.Index(i)

			switch routeShapes(e) {
			case 0:
				fail(CodeRequired, ep, "one of smtp.use with smtp.map_ref, smtp.when with smtp.route_ref, smtp.mta_hook_ref or smtp.lua_ref")

				continue
			case 1:
			default:
				fail(CodeConflict, ep, "one kind of entry: a transport map, a condition, a hook or a Lua binding")

				continue
			}

			if e.FinalRecipients && (e.HookRef != "" || e.LuaRef != "") {
				fail(CodeConflict, ep.Child("smtp.final_recipients"), "a transport map or a condition; a hook or Lua binding never chooses for a recipient on a final delivery route")
			}

			switch {
			case e.LuaRef != "":
				validateRouteLua(in, e.LuaRef, ep.Child("smtp.lua_ref"), fail)
			case e.Use != "" || e.MapRef != "":
				validateTransportMap(c, in, e, ep, ip, fail)
			case e.HookRef != "":
				if hooked[e.HookRef] {
					fail(CodeConflict, ep.Child("smtp.mta_hook_ref"), "each registration once")
				}

				hooked[e.HookRef] = true

				validateRouteHook(in, e.HookRef, ep.Child("smtp.mta_hook_ref"), fail)
			default:
				validateRouteWhen(c, e, ep, fail)
			}
		}

		validateRouteGrants(c, in, ip, hooked, fail)
		validateHookOrder(in, lp, fail)
	}
}

// validateRouteLua requires an outbound.route binding of the instance
// (M4.4 WP-3b); its route grants are checked with the binding.
func validateRouteLua(in Instance, name string, p Path, fail func(Code, Path, string, ...Source)) {
	b, ok := in.LuaBindings[name]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a lua.bindings entry of this instance")
	case b.Stage != "outbound.route":
		fail(CodeConflict, p, "a binding whose lua.stage is outbound.route")
	}
}

// validateHookOrder requires the hook entries in the order in which
// smtp.outbound_hooks calls their registrations, so that no scanner is
// offered a choice an entry before it decides later.
func validateHookOrder(in Instance, lp Path, fail func(Code, Path, string, ...Source)) {
	last, lastAt := -1, -1

	for i, e := range in.RouteSelection {
		if e.HookRef == "" {
			continue
		}

		pos := slices.Index(in.OutboundHooks, e.HookRef)
		if pos < 0 {
			continue // reported by validateRouteHook
		}

		if pos < last {
			fail(CodeConflict, lp.Index(i).Child("smtp.mta_hook_ref"), "hook entries in the order of smtp.outbound_hooks; it calls this registration before the one at entry "+strconv.Itoa(lastAt))
		}

		last, lastAt = pos, i
	}
}

// validateSelectionLoops refuses a route that route selection may
// choose, by a condition, a static map value, a route grant value or a
// Lua route allowlist entry,
// whose next hop is a listener of the same instance, as validateLoops
// does for the routes of served domains.
func validateSelectionLoops(c *Config, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}

		check := func(route string, p Path) {
			r, ok := c.Routes[route]
			if !ok {
				return
			}

			if hosts, port, ok := hopAddress(r.NextHop); ok {
				if lp, loop := listensOn(in, ip, hosts, port); loop {
					fail(CodeConflict, p, "a route whose next hop is not a listener of this instance", at(lp))
				}
			}
		}

		for i, e := range in.RouteSelection {
			selectionRoutes(in, e, ip, ip.Child("smtp.route_selection").Index(i), check)
		}

		for i, e := range in.SenderRoutes {
			sp := ip.Child("smtp.sender_routes").Index(i)
			check(string(e.RouteRef), sp.Child("smtp.route_ref"))

			if e.SenderMap != "" {
				mapRoutes(in, RouteChoice{MapRef: e.SenderMap, Routes: e.Routes}, ip, sp, check)
			}
		}

		for _, g := range sortedKeys(in.RouteGroups) {
			for i, m := range in.RouteGroups[g].Members {
				check(string(m.RouteRef), ip.Child("smtp.route_groups").Child(g).Child("smtp.members").Index(i).Child("smtp.route_ref"))
			}
		}
	}
}

// selectionRoutes calls check for every route entry e may choose, with
// the path that names it.
func selectionRoutes(in Instance, e RouteChoice, ip, ep Path, check func(string, Path)) {
	switch {
	case e.RouteRef != "":
		check(string(e.RouteRef), ep.Child("smtp.route_ref"))
	case e.MapRef != "":
		mapRoutes(in, e, ip, ep, check)
	case e.LuaRef != "":
		for ri, r := range in.LuaBindings[e.LuaRef].Routes {
			check(r, ip.Child("lua.bindings").Child(e.LuaRef).Child("lua.route_allowlist_ref").Index(ri))
		}
	case e.HookRef != "":
		for si, s := range in.HookRegistrations[e.HookRef].Subscriptions {
			for gi, g := range s.Grants {
				if g.Path != routeNameGrant {
					continue
				}

				for vi, v := range g.Values {
					check(v, ip.Child("hooks.registrations").Child(e.HookRef).Child("hooks.subscriptions").Index(si).Child("hooks.grants").Index(gi).Child("hooks.values").Index(vi))
				}
			}
		}
	}
}

// mapRoutes calls check for every route a transport map entry may
// choose: the allowlist of a map behind a connection, else the map's
// values.
func mapRoutes(in Instance, e RouteChoice, ip, ep Path, check func(string, Path)) {
	m, mp := in.Maps[e.MapRef], ip.Child("lookup.maps").Child(e.MapRef)

	switch {
	case m.Dynamic():
		for ri, r := range e.Routes {
			check(r, ep.Child("smtp.route_allowlist_ref").Index(ri))
		}
	case m.Regexp():
		for pi, p := range m.Patterns {
			for vi, v := range p.Values {
				check(v, mp.Child("lookup.patterns").Index(pi).Child("lookup.values").Index(vi))
			}
		}
	default:
		for _, k := range sortedKeys(m.Entries) {
			for _, v := range m.Entries[k] {
				check(v, mp.Child("lookup.entries").Child(k))
			}
		}
	}
}

// validateRouteGrants checks every route name grant of the instance's
// registrations, and that each such registration is placed in the list.
func validateRouteGrants(c *Config, in Instance, ip Path, hooked map[string]bool, fail func(Code, Path, string, ...Source)) {
	for _, reg := range sortedKeys(in.HookRegistrations) {
		h := in.HookRegistrations[reg]
		for si, s := range h.Subscriptions {
			for gi, g := range s.Grants {
				if below(g.Path, []string{routeGrants}) {
					validateRouteGrant(c, s, g, ip.Child("hooks.registrations").Child(reg).Child("hooks.subscriptions").Index(si).Child("hooks.grants").Index(gi), fail)
				}
			}
		}

		if grantsRoute(h) && !hooked[reg] {
			fail(CodeConflict, ip.Child("hooks.registrations").Child(reg), "an smtp.route_selection entry naming this registration: its position there decides its precedence")
		}
	}
}

func routeShapes(e RouteChoice) int {
	n := 0

	for _, set := range []bool{e.Use != "" || e.MapRef != "" || e.LookupKey != "" || len(e.Routes) > 0, e.When != (RouteWhen{}) || e.RouteRef != "", e.HookRef != "", e.LuaRef != ""} {
		if set {
			n++
		}
	}

	return n
}

// validateTransportMap requires a static map of the instance whose every
// hit names one route; keys compare in lower case (ARCHITECTURE
// "Transport map lookup order").
func validateTransportMap(c *Config, in Instance, e RouteChoice, ep, ip Path, fail func(Code, Path, string, ...Source)) {
	if e.Use == "" {
		fail(CodeRequired, ep.Child("smtp.use"), "transport_map")
	}

	if e.MapRef == "" {
		fail(CodeRequired, ep.Child("smtp.map_ref"), "the name of a lookup.maps entry of this instance")

		return
	}

	m, ok := in.Maps[e.MapRef]
	if !ok {
		fail(CodeUnknownReference, ep.Child("smtp.map_ref"), "the name of a lookup.maps entry of this instance")

		return
	}

	mp := ip.Child("lookup.maps").Child(e.MapRef)

	if refuseList(m, mp, "transport maps; list the maps as entries of smtp.route_selection", fail) {
		return
	}

	if m.Regexp() {
		validateRegexpTransport(c, m, e, ep, mp, fail)

		return
	}

	if m.Dynamic() {
		validateDynamicTransport(c, m, e, ep, mp, fail)

		return
	}

	if len(e.Routes) > 0 {
		fail(CodeConflict, ep.Child("smtp.route_allowlist_ref"), "a transport map behind a lookup connection; a static map names its routes itself")
	}

	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		kp := mp.Child("lookup.entries").Child(k)

		if doubledDot(k) {
			fail(CodeInvalidValue, kp, "a key whose domain ends in at most one dot")

			continue
		}

		if e.LookupKey == "sender" && !senderTransportKey(k) {
			fail(CodeInvalidValue, kp, "a sender key: an address, @domain, or <> for the null sender")

			continue
		}

		norm := transportKey(k)
		if other, dup := seen[norm]; dup {
			fail(CodeConflict, kp, "one entry per lookup key in lower case, domains as A-labels without a trailing dot; "+other+" is the same key")

			continue
		}

		seen[norm] = k

		if v := m.Entries[k]; len(v) != 1 {
			fail(CodeInvalidValue, kp, "exactly one route name")
		} else if _, ok := c.Routes[v[0]]; !ok {
			fail(CodeUnknownReference, kp, "the name of a routing.routes entry")
		}
	}
}

// validateDynamicTransport checks a transport map behind a lookup
// connection (M5): a map service, and the routes its results may name,
// none of them reserved for archive copies.
func validateDynamicTransport(c *Config, m LookupMap, e RouteChoice, ep, mp Path, fail func(Code, Path, string, ...Source)) {
	if m.Service != "map" {
		fail(CodeConflict, mp.Child("lookup.service"), "map for a transport map")
	}

	if len(e.Routes) == 0 {
		fail(CodeRequired, ep.Child("smtp.route_allowlist_ref"), "the routes the map may name")
	}

	archive := ArchiveRoutes(*c)

	for i, r := range e.Routes {
		if _, ok := c.Routes[r]; !ok {
			fail(CodeUnknownReference, ep.Child("smtp.route_allowlist_ref").Index(i), "the name of a routing.routes entry")
		} else if archive[r] {
			fail(CodeConflict, ep.Child("smtp.route_allowlist_ref").Index(i), "a route that does not serve archive copies")
		}
	}
}

// validateRegexpTransport checks a regexp transport map (M5, Postfix
// pcre transport tables): every pattern names exactly one known route,
// without substitutions, so that the routes it may choose are known at
// load.
func validateRegexpTransport(c *Config, m LookupMap, e RouteChoice, ep, mp Path, fail func(Code, Path, string, ...Source)) {
	if len(e.Routes) > 0 {
		fail(CodeConflict, ep.Child("smtp.route_allowlist_ref"), "a transport map behind a lookup connection; a regexp map names its routes itself")
	}

	for i, p := range m.Patterns {
		pp := mp.Child("lookup.patterns").Index(i).Child("lookup.values")

		switch {
		case len(p.Values) != 1:
			fail(CodeInvalidValue, pp, "exactly one route name")
		case strings.Contains(p.Values[0], "$"):
			fail(CodeInvalidValue, pp.Index(0), "a route name without substitutions")
		default:
			if _, ok := c.Routes[p.Values[0]]; !ok {
				fail(CodeUnknownReference, pp.Index(0), "the name of a routing.routes entry")
			}
		}
	}
}

// senderTransportKey reports a key of a sender transport map: a mailbox
// as SMTP parses it (RFC 5321 §4.1.2, quoted local parts included),
// @domain, or <> for the null sender.
func senderTransportKey(k string) bool {
	if d, ok := strings.CutPrefix(k, "@"); ok {
		return validHostname(DomainKey(d))
	}

	if k == "<>" {
		return true
	}

	// Delivery compares the domain without a trailing dot and as
	// A-labels, so the key is checked in that form.
	i := strings.LastIndexByte(k, '@')
	if i < 0 {
		return false
	}

	_, err := smtp.ParseMailbox(k[:i] + "@" + DomainKey(k[i+1:]))

	return err == nil
}

// doubledDot reports a key whose domain ends in two dots, IDNA full
// stops counted as dots: one trailing dot is the root, a second makes
// an empty label.
func doubledDot(k string) bool {
	d := k[strings.LastIndexByte(k, '@')+1:]
	d = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").Replace(d)

	return strings.HasSuffix(d, "..")
}

// transportKey is a static transport map key as delivery searches it:
// lower case, a quoted local part in its canonical spelling, the domain
// as A-labels without a trailing dot, so that two spellings of one key
// are refused before activation.
func transportKey(k string) string {
	switch {
	case k == "*", k == "<>":
		return k
	case strings.HasPrefix(k, "."):
		return "." + DomainKey(k[1:])
	}

	if i := strings.LastIndexByte(k, '@'); i >= 0 {
		return strings.ToLower(smtp.CanonicalLocal(k[:i])) + "@" + DomainKey(k[i+1:])
	}

	return DomainKey(k)
}

func validateRouteWhen(c *Config, e RouteChoice, ep Path, fail func(Code, Path, string, ...Source)) {
	if e.When == (RouteWhen{}) {
		fail(CodeRequired, ep.Child("smtp.when"), "smtp.envelope_sender, smtp.recipient_domain or both")
	}

	if s := e.When.EnvelopeSender; s != "" && (strings.Count(s, "@") != 1 || strings.HasPrefix(s, "@") || strings.HasSuffix(s, "@")) {
		fail(CodeInvalidValue, ep.Child("smtp.when").Child("smtp.envelope_sender"), "one envelope mailbox, local-part@domain")
	}

	if e.RouteRef == "" {
		fail(CodeRequired, ep.Child("smtp.route_ref"), "the route a matching recipient takes")
	} else if _, ok := c.Routes[string(e.RouteRef)]; !ok {
		fail(CodeUnknownReference, ep.Child("smtp.route_ref"), "the name of a routing.routes entry")
	}
}

// validateRouteHook requires a registration of smtp.outbound_hooks with a
// route grant.
func validateRouteHook(in Instance, name string, p Path, fail func(Code, Path, string, ...Source)) {
	h, ok := in.HookRegistrations[name]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a hooks.registrations entry of this instance")
	case !slices.Contains(in.OutboundHooks, name):
		fail(CodeConflict, p, "a registration listed in smtp.outbound_hooks")
	case !grantsRoute(h):
		fail(CodeConflict, p, "a registration whose route subscription requests a grant below "+routeGrants)
	}
}

func grantsRoute(h HookRegistration) bool {
	for _, s := range h.Subscriptions {
		for _, g := range s.Grants {
			if below(g.Path, []string{routeGrants}) {
				return true
			}
		}
	}

	return false
}

// validateRouteGrant checks a route name grant: at the route stage alone,
// with the routes it may name (§6.6: values restrict the names).
func validateRouteGrant(c *Config, s HookSub, g HookGrant, gp Path, fail func(Code, Path, string, ...Source)) {
	if !slices.Equal(s.Stages, []string{"route"}) {
		fail(CodeConflict, gp.Child("hooks.path"), "a route grant in a subscription for the route stage alone")
	}

	need := func(what string) {
		if len(g.Values) == 0 {
			fail(CodeRequired, gp.Child("hooks.values"), what)
		}
	}

	each := func(what string, ok func(string) bool) {
		for j, v := range g.Values {
			if !ok(v) {
				fail(CodeInvalidValue, gp.Child("hooks.values").Child(strconv.Itoa(j)), what)
			}
		}
	}

	switch g.Path {
	case routeNameGrant:
		need("the routes the scanner may name")

		for j, v := range g.Values {
			if _, ok := c.Routes[v]; !ok {
				fail(CodeUnknownReference, gp.Child("hooks.values").Child(strconv.Itoa(j)), "the name of a routing.routes entry")
			}
		}
	case "/envelope/to/*/route/nextHop":
		// A scanner that may name any host can send mail anywhere (§9.2).
		need("the hosts or domains the scanner may name, such as *.example.org")
		each("a host, a domain or an IP address, perhaps with *", func(v string) bool {
			return queuewire.ValidHop(strings.ReplaceAll(v, "*", "x")) && strings.Trim(v, "*.") != ""
		})
	case "/envelope/to/*/route/sourceIp":
		need("the local addresses the scanner may choose")
		each("an IP address of this host", func(v string) bool { a, err := netip.ParseAddr(v); return err == nil && a.Zone() == "" })
	case routeTLSGrant:
		each("none, opportunistic, required or verified (draft-03 §6.6)", func(v string) bool { return queuewire.TLSRank(v) >= 0 })
	}
}
