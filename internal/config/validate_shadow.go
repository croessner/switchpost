package config

import (
	"fmt"
	"sort"
	"strings"
)

// warnShadowedRoutes warns when an earlier smtp.route_selection entry
// provably selects for every recipient a later condition could match
// (ARCHITECTURE "Route selection diagnostics", confirmed warning policy).
// The proof uses static facts only: a condition's sender and domain and
// the keys of a static transport map. Hook entries and maps behind a
// connection are unknown and prove nothing. The warning concerns the
// route choice only; activation goes on.
func warnShadowedRoutes(d *decoder, in Instance, ip Path, at func(Path) Source) {
	lp := ip.Child("smtp.route_selection")

	for j, later := range in.RouteSelection {
		if later.RouteRef == "" || later.Use != "" || later.HookRef != "" || later.LuaRef != "" {
			continue
		}

		for i := range j {
			why, ok := covers(in, in.RouteSelection[i], later)
			if !ok {
				continue
			}

			p := lp.Index(j)
			d.diags = append(d.diags, Diagnostic{
				Level: LevelWarning, Code: CodeRouteShadowed, Path: p,
				Expected: fmt.Sprintf("a choice that entry %d (%s) leaves open: %s, so this entry can never select %s", i+1, lp.Index(i), why, later.RouteRef),
				Source:   at(p),
			})

			break
		}
	}
}

// covers reports whether entry e selects for every recipient the
// condition c matches, with the decisive fact.
func covers(in Instance, e, c RouteChoice) (string, bool) {
	dom := normDomain(c.When.RecipientDomain)

	switch {
	case e.HookRef != "" || e.LuaRef != "":
		return "", false
	case c.FinalRecipients && !e.FinalRecipients:
		// Recipients on a final delivery route pass e by and reach c
		// (smtp.final_recipients, M5.3).
		return "", false
	case e.Use == "transport_map" && e.LookupKey == "sender":
		// Sender keys prove nothing about a recipient domain.
		return "", false
	case e.Use == "transport_map":
		return mapCovers(in.Maps[e.MapRef], dom)
	case e.RouteRef != "":
		ed := normDomain(e.When.RecipientDomain)
		es := e.When.EnvelopeSender

		if (es == "" || sameSender(es, c.When.EnvelopeSender)) && (ed == "" || ed == dom) {
			return "its condition is at least as wide", true
		}
	}

	return "", false
}

// mapCovers reports whether a static transport map has a key that every
// recipient in dom (any recipient when dom is empty) hits.
func mapCovers(m LookupMap, dom string) (string, bool) {
	if m.ConnectionRef != "" {
		return "", false
	}

	keys := make([]string, 0, len(m.Entries))
	for k := range m.Entries {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	// Delivery looks map keys up literally but compares condition domains
	// as A-labels, so an internationalized domain proves nothing here.
	idn := !ascii(dom) || strings.Contains(dom, "xn--")

	for _, k := range keys {
		lk := strings.ToLower(k)

		switch {
		case lk == "*":
			return "its map entry * matches every recipient", true
		case idn || !ascii(lk) || strings.Contains(lk, "xn--"):
		case dom == "":
		case lk == dom:
			return "its map entry " + k + " matches every recipient in " + dom, true
		case strings.HasPrefix(lk, ".") && strings.HasSuffix(dom, lk):
			return "its map entry " + k + " matches every recipient below " + strings.TrimPrefix(lk, "."), true
		}
	}

	return "", false
}

func ascii(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}

	return true
}

func normDomain(d string) string { return strings.ToLower(strings.TrimSuffix(d, ".")) }

// sameSender compares two configured mailboxes like delivery does: the
// local part exactly, the domain without regard to case.
func sameSender(a, b string) bool {
	al, ad, _ := strings.Cut(a, "@")
	bl, bd, _ := strings.Cut(b, "@")

	return b != "" && al == bl && strings.EqualFold(ad, bd)
}
