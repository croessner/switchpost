package deliver

import (
	"bytes"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestPreviewRoute (M3.6 WP-2): the preview walks smtp.route_selection
// with the chooser delivery uses, keeps a final route, stops at a hook
// as unknown and names a route the instance lacks as a deferral.
func TestPreviewRoute(t *testing.T) {
	c := config.Config{
		Routes: map[string]config.Route{
			"mailbox": {NextHop: "unix:/run/lmtp.sock", FinalDelivery: true},
			"relay":   {NextHop: "relay.example.test:25"},
			"hub":     {NextHop: "hub.example.test:25"},
			"box":     {NextHop: "box.example.test:25", DeliveryHeaders: config.DeliveryHeaders{XOriginalTo: true}},
			"vault":   {NextHop: "vault.example.test:25"},
			"forward": {Transport: "srsmail", NextHop: "unix:/run/srsmail/api.sock"},
		},
		Instances: map[string]config.Instance{"mx1": {
			InboundDomains: []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}, {Domain: "Example.ORG.", Route: "relay"}},
			BccRules:       []config.BccRule{{Source: "recipient", Key: "original", Archive: true, Route: "vault"}, {Source: "always", Route: "hub"}},
			Maps: map[string]config.LookupMap{
				"transports": {Entries: map[string][]string{"special@example.org": {"hub"}, "lost@example.org": {"gone"}, "boxed@example.org": {"box"}, "vaulted@example.org": {"vault"}, "xn--bcher-kva.example": {"hub"}}},
			},
			RouteSelection: []config.RouteChoice{
				{Use: "transport_map", MapRef: "transports"},
				{When: config.RouteWhen{EnvelopeSender: "billing@firma.example"}, RouteRef: "hub"},
				{HookRef: "router"},
			},
		}},
	}

	for _, tc := range []struct {
		sender, rcpt, route string
		want                Preview
	}{
		{"a@x.test", "user@example.test", "", Preview{Inbound: "mailbox", Route: "mailbox", NextHop: "unix:/run/lmtp.sock"}},
		{"a@x.test", "special@EXAMPLE.org", "", Preview{Inbound: "relay", Route: "hub", Entry: 1, NextHop: "hub.example.test:25"}},
		{"billing@firma.example", "ben@example.org", "", Preview{Inbound: "relay", Route: "hub", Entry: 2, NextHop: "hub.example.test:25"}},
		{"", "ben@example.org", "", Preview{Inbound: "relay", Entry: 3, Unknown: "router"}},
		{"a@x.test", "lost@example.org", "", Preview{Inbound: "relay", Route: "gone", Entry: 1, Deferred: reasonRouteUnknown}},
		{"a@x.test", "far@remote.test", "relay", Preview{Inbound: "relay", Entry: 3, Unknown: "router"}},
		// A U-label recipient hits the A-label key of its
		// domain, as conditions compare it.
		{"a@x.test", "u@bücher.example", "relay", Preview{Inbound: "relay", Route: "hub", Entry: 1, NextHop: "hub.example.test:25"}},
		{"a@x.test", "Special@Example.ORG", "", Preview{Inbound: "relay", Route: "hub", Entry: 1, NextHop: "hub.example.test:25"}},
		// A choice gaining X-Original-To is ignored (M4.1 WP-3).
		{"a@x.test", "boxed@example.org", "", Preview{Inbound: "relay", Route: "relay", Entry: 1, NextHop: "relay.example.test:25"}},
		// A choice of an archive route is ignored (M4.3 WP-2).
		{"a@x.test", "vaulted@example.org", "", Preview{Inbound: "relay", Route: "relay", Entry: 1, NextHop: "relay.example.test:25"}},
		// An srsmail recipient takes no part in selection (M6.1).
		{"a@x.test", "special@example.org", "forward", Preview{Inbound: "forward", Route: "forward", NextHop: "unix:/run/srsmail/api.sock"}},
	} {
		p, err := PreviewRoute(c, "mx1", tc.sender, tc.rcpt, tc.route, PreviewJob{})
		if err != nil {
			t.Fatalf("%s: %v", tc.rcpt, err)
		}

		p.Instance, p.Sender, p.Recipient, p.Why = "", "", "", ""
		if !reflect.DeepEqual(p, tc.want) {
			t.Errorf("%s: %+v, want %+v", tc.rcpt, p, tc.want)
		}
	}

	// smtp.final_recipients (M5.3): an entry with the flag chooses for a
	// recipient on a final route, a final route only; others pass it by.
	fc := config.Config{Routes: maps.Clone(c.Routes), Instances: map[string]config.Instance{}}
	fc.Routes["trash"] = config.Route{Transport: "discard"}
	in := c.Instances["mx1"]
	in.Maps = maps.Clone(in.Maps)
	in.Maps["final"] = config.LookupMap{Entries: map[string][]string{"trap@example.test": {"trash"}, "out@example.test": {"hub"}}}
	in.Maps["finalre"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^dsn-relay@`, Values: []string{"trash"}}}}
	in.Maps["dyn"] = config.LookupMap{ConnectionRef: "pfx", Name: "transport"}
	in.RouteSelection = append([]config.RouteChoice{
		{Use: "transport_map", MapRef: "final", FinalRecipients: true},
		{Use: "transport_map", MapRef: "finalre", FinalRecipients: true},
		{When: config.RouteWhen{EnvelopeSender: "spam@x.test"}, RouteRef: "trash", FinalRecipients: true},
		{Use: "transport_map", MapRef: "dyn", Routes: []string{"trash"}, FinalRecipients: true},
	}, in.RouteSelection...)
	fc.Instances["mx1"] = in

	for _, tc := range []struct {
		sender, rcpt string
		want         Preview
	}{
		{"a@x.test", "trap@example.test", Preview{Inbound: "mailbox", Route: "trash", Entry: 1}},
		{"a@x.test", "dsn-relay@example.test", Preview{Inbound: "mailbox", Route: "trash", Entry: 2}},
		{"spam@x.test", "user@example.test", Preview{Inbound: "mailbox", Route: "trash", Entry: 3}},
		{"a@x.test", "out@example.test", Preview{Inbound: "mailbox", Route: "mailbox", Entry: 1, NextHop: "unix:/run/lmtp.sock"}},
		// The flagged lookup entry decides at the attempt; the entries
		// without the flag never apply.
		{"a@x.test", "user@example.test", Preview{Inbound: "mailbox", Entry: 4, UnknownMap: "dyn"}},
	} {
		p, err := PreviewRoute(fc, "mx1", tc.sender, tc.rcpt, "", PreviewJob{})
		if err != nil {
			t.Fatalf("%s: %v", tc.rcpt, err)
		}

		p.Instance, p.Sender, p.Recipient, p.Why = "", "", "", ""
		if !reflect.DeepEqual(p, tc.want) {
			t.Errorf("%s: %+v, want %+v", tc.rcpt, p, tc.want)
		}
	}

	for _, bad := range [][2]string{{"far@remote.test", ""}, {"nodomain", ""}, {"far@remote.test", "nosuch"}, {"@example.org", ""}, {"a@@example.org", ""}} {
		if _, err := PreviewRoute(c, "mx1", "", bad[0], bad[1], PreviewJob{}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}

	if _, err := PreviewRoute(c, "mx1", "not a mailbox", "user@example.test", "", PreviewJob{}); err == nil {
		t.Error("malformed sender accepted")
	}

	if _, err := PreviewRoute(c, "mx2", "", "user@example.test", "", PreviewJob{}); err == nil {
		t.Error("unknown instance accepted")
	}

	var b bytes.Buffer

	p, _ := PreviewRoute(c, "mx1", "", "ben@example.org", "", PreviewJob{})
	if err := WritePreview(&b, p, false); err != nil || !strings.Contains(b.String(), "unknown (smtp.route_selection entry 3, hook router)") || !strings.Contains(b.String(), "sender:    <>") {
		t.Fatalf("text: %v %q", err, b.String())
	}
}

// TestPreviewRouteLua: a Lua entry decides at the attempt; the preview
// runs no script (M4.4 WP-3b).
func TestPreviewRouteLua(t *testing.T) {
	c := config.Config{
		Routes: map[string]config.Route{"relay": {NextHop: "relay.example.test:25"}},
		Instances: map[string]config.Instance{"mx1": {
			InboundDomains: []config.InboundDomain{{Domain: "example.org", Route: "relay"}},
			RouteSelection: []config.RouteChoice{{LuaRef: "pick"}, {HookRef: "router"}},
		}},
	}

	if p, err := PreviewRoute(c, "mx1", "a@x.test", "ben@example.org", "", PreviewJob{}); err != nil || p.Entry != 1 || p.UnknownLua != "pick" || p.Route != "" || !strings.Contains(p.Why, "Lua") {
		t.Fatalf("Lua entry: %+v %v", p, err)
	}

	// An observed binding never decides: the walk goes on.
	in := c.Instances["mx1"]
	in.LuaBindings = map[string]config.LuaBinding{"pick": {Mode: "observe"}}
	in.RouteSelection = []config.RouteChoice{{LuaRef: "pick"}, {When: config.RouteWhen{RecipientDomain: "example.org"}, RouteRef: "relay"}}
	c.Instances["mx1"] = in

	if p, err := PreviewRoute(c, "mx1", "a@x.test", "ben@example.org", "", PreviewJob{}); err != nil || p.Entry != 2 || p.Route != "relay" || p.UnknownLua != "" {
		t.Fatalf("observed Lua entry: %+v %v", p, err)
	}
}
