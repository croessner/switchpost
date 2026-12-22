package config

import (
	"strings"
	"testing"
)

// TestListMaps: a list map (M5.3) names 1 to 8 existing members that are
// no lists and no srsmail map; recipients, alias, access and canonical
// consumers check each member as their own map, the other consumers
// refuse a list.
func TestListMaps(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	maps := `
    lookup.maps:
      dir: {lookup.type: static, lookup.entries: {"anna@example.test": [u1]}}
      relay:
        lookup.type: regexp
        lookup.patterns:
          - {lookup.pattern: '^dsn-relay@example\.test$', lookup.values: [relay]}
      acc: {lookup.type: static, lookup.entries: {"anna@example.test": [REJECT]}}
      both: {lookup.type: list, lookup.maps_ref: [dir, relay]}
      accs: {lookup.type: list, lookup.maps_ref: [acc]}`
	use := `
    smtpd.rcpt_rules:
      - {smtpd.use: access_map, smtpd.map_ref: accs}`
	src := validWith(t, anchor, anchor+maps+use)
	src = strings.Replace(src, `      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox`, `      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox
        smtpd.recipients_map_ref: both`, 1)

	g := mustCompile(t, src)
	if m := g.model.Instances["mx.Kunde.example"].Maps["both"]; !m.List() || len(m.MapsRef) != 2 {
		t.Fatalf("list map %+v", m)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
	}{
		"unknown member": {"[dir, relay]", "[dir, nope]", CodeUnknownReference},
		"nested list":    {"lookup.maps_ref: [acc]}", "lookup.maps_ref: [both]}", CodeConflict},
		"twice":          {"[dir, relay]", "[dir, dir]", CodeConflict},
		"empty":          {"[dir, relay]", "[]", CodeRequired},
		"entries too":    {"lookup.maps_ref: [acc]}", "lookup.maps_ref: [acc], lookup.entries: {a: [b]}}", CodeConflict},
		"refs on static": {`acc: {lookup.type: static,`, `acc: {lookup.type: static, lookup.maps_ref: [dir],`, CodeConflict},
		"refs on regexp": {`relay:
        lookup.type: regexp`, `relay:
        lookup.maps_ref: [nope]
        lookup.type: regexp`, CodeConflict},
		"member value":    {"[REJECT]", "[MAYBE]", CodeInvalidValue},
		"account access":  {"smtpd.use: access_map", "smtpd.use: account_access", CodeValueNotImplemented},
		"recipient value": {`{"anna@example.test": [u1]}`, `{"anna": [u1]}`, CodeInvalidValue},
	} {
		bad := strings.Replace(src, tc.old, tc.new, 1)
		if bad == src {
			t.Fatalf("%s: pattern %q not found", name, tc.old)
		}

		_, diags := compileString(bad)

		found := false
		for _, d := range diags {
			found = found || d.Code == tc.code
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, tc.code)
		}
	}
}

// TestUnlistedSenderRule: unlisted_sender takes no map or action and needs
// an alias or recipients map to ask.
func TestUnlistedSenderRule(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	rule := "\n    smtpd.mail_from_rules:\n      - {smtpd.use: unlisted_sender}"
	dir := "\n    lookup.maps:\n      dir: {lookup.type: static, lookup.entries: {\"anna@example.test\": [u1]}}"
	withDir := func(src string) string {
		return strings.Replace(src, `      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox`, `      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox
        smtpd.recipients_map_ref: dir`, 1)
	}

	mustCompile(t, withDir(validWith(t, anchor, anchor+dir+rule)))

	for name, tc := range map[string]struct {
		src  string
		code Code
	}{
		"no map to ask": {validWith(t, anchor, anchor+rule), CodeRequired},
		"with a map":    {withDir(validWith(t, anchor, anchor+dir+rule[:len(rule)-1]+", smtpd.map_ref: dir}")), CodeConflict},
		"with action":   {withDir(validWith(t, anchor, anchor+dir+rule[:len(rule)-1]+", smtpd.action: reject}")), CodeConflict},
	} {
		_, diags := compileString(tc.src)

		found := false
		for _, d := range diags {
			found = found || d.Code == tc.code
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, tc.code)
		}
	}
}

// TestDiscardRouteConfig: a discard route (M5.3) takes no next hop, TLS,
// login, binding or EHLO name, is final, and has no egress identity;
// every other route still needs its next hop.
func TestDiscardRouteConfig(t *testing.T) {
	const anchor = "  \"relay.example.test\":\n"

	void := "  void:\n    routing.transport: discard\n"
	g := mustCompile(t, validWith(t, anchor, void+anchor))

	if r := g.model.Routes["void"]; r.Transport != "discard" || EgressIdentity("void", r, Instance{Hostname: "mx.example.test"}) != "" {
		t.Fatalf("route %+v", r)
	}

	for name, tc := range map[string]struct {
		add  string
		code Code
	}{
		"next hop": {"    smtp.next_hop: \"[2001:db8::25]:25\"\n", CodeConflict},
		"tls":      {"    smtp.tls_policy: encrypt\n", CodeConflict},
		"ehlo":     {"    smtp.ehlo_name: out.example.test\n", CodeConflict},
		"binding":  {"    smtp.bind_ipv4: disabled\n", CodeConflict},
		"smtp hop": {"", CodeRequired},
	} {
		src := void + tc.add
		if name == "smtp hop" {
			src = "  void:\n    routing.transport: smtp\n"
		}

		_, diags := compileString(validWith(t, anchor, src+anchor))

		found := false
		for _, d := range diags {
			found = found || d.Code == tc.code
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, tc.code)
		}
	}
}

// TestAliasForwardAnyConfig: lookup.alias_forward_any needs an alias map
// and a relay host and excludes a domain list.
func TestAliasForwardAnyConfig(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	if _, diags := compileString(validWith(t, anchor, anchor+"\n    lookup.alias_forward_any: true")); !hasDiag(diags, CodeConflict, "lookup.alias_forward_any") {
		t.Errorf("forward_any without alias map: %v", diags)
	}

	if _, diags := compileString(validWith(t, anchor, anchor+"\n    lookup.alias_forward_any: true\n    lookup.alias_forward_domains: [partner.test]")); !hasDiag(diags, CodeConflict, "lookup.alias_forward_domains") {
		t.Errorf("forward_any with domains: %v", diags)
	}
}
