package config

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// TestRoutesUsed: an instance needs the maps and counters of the routes its own
// settings name, wherever they do, and no others.
func TestRoutesUsed(t *testing.T) {
	c := Config{
		RoutingDefaults: RoutingDefaults{RelayHost: "hub"},
		Routes: map[string]Route{
			"hub": {}, "box": {}, "maps": {}, "grant": {}, "other": {}, "plain": {},
			"redirect": {SRSMail: SRSMailRoute{UnmarkedRoute: "plain"}},
		},
	}
	in := Instance{
		InboundDomains:    []InboundDomain{{Domain: "other.test", Route: "box"}, {Route: "redirect"}},
		Maps:              map[string]LookupMap{"other": {Entries: map[string][]string{"x.test": {"maps"}}}},
		HookRegistrations: map[string]HookRegistration{"h": {Subscriptions: []HookSub{{Grants: []HookGrant{{Path: "/envelope/to/*/route/name", Values: []string{"grant"}}}}}}},
	}

	if got := strings.Join(slices.Sorted(maps.Keys(RoutesUsed(c, in))), " "); got != "box direct-mx grant hub maps plain redirect" {
		t.Errorf("used: %s", got)
	}

	in.HookRegistrations["h"].Subscriptions[0].Grants[0].Values = nil
	if !RoutesUsed(c, in)["other"] {
		t.Error("a grant without values may name any route")
	}
}

// TestRoutesUsedOverride: a default the instance replaces is none of its routes.
func TestRoutesUsedOverride(t *testing.T) {
	c := Config{RoutingDefaults: RoutingDefaults{RelayHost: "hub", MailboxTransport: "box"}, Routes: map[string]Route{"hub": {}, "own": {}, "box": {}}}

	got := RoutesUsed(c, Instance{RoutingDefaults: RoutingDefaults{RelayHost: "own"}})
	if got["hub"] || !got["own"] || !got["box"] {
		t.Errorf("used: %v", got)
	}
}
