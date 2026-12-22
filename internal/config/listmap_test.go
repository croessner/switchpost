package config

import (
	"os"
	"path/filepath"
	"slices"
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

// TestDomainMapConfig: an inbound domain entry names a domain or a
// domain map, never both or neither; the map exists, is no srsmail
// lookup and appears once, and its route delivers locally.
func TestDomainMapConfig(t *testing.T) {
	const (
		anchor = "      - smtpd.domain: \"relay.example.test\"\n        smtpd.route_ref: \"relay.example.test\"\n"
		entry  = "      - smtpd.domain_map_ref: hosted\n        smtpd.route_ref: mailbox\n"
		maps   = "    lookup.connections:\n      srs: {lookup.type: srsmail, lookup.endpoint: \"unix:/run/srsmail/api.sock\", lookup.token: \"${file:@TOKEN@}\"}\n" +
			"    lookup.maps:\n      hosted: {lookup.type: static, lookup.entries: {\"dyn.example\": [OK]}}\n      srsmap: {lookup.connection_ref: srs, lookup.name: srs_return}\n"
	)

	const returnRoute = "  back:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n" +
		"    forwarding.srsmail: {forwarding.mode: return, forwarding.token: \"${file:@TOKEN@}\", forwarding.instance: mx, forwarding.route: return}\n"

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ok := strings.Replace(validWith(t, anchor, anchor+entry), "    cleanup.staging:", maps+"    cleanup.staging:", 1)

	ok = strings.ReplaceAll(ok, "@TOKEN@", token)

	g := mustCompile(t, ok)
	if d := g.model.Instances["mx.Kunde.example"].InboundDomains[2]; d.DomainMap != "hosted" || d.Domain != "" {
		t.Fatalf("entry %+v", d)
	}

	in := "core.instances/mx.Kunde.example/smtpd.inbound_domains/2/"

	// An ordinary static domain may follow a map.
	if !strings.Contains(ok, anchor+entry) {
		t.Fatal("fixture order")
	}

	mustCompile(t, strings.Replace(ok, anchor+entry, entry+anchor, 1))

	// Two maps are two entries.
	mustCompile(t, strings.Replace(strings.Replace(ok, entry, entry+strings.Replace(entry, "hosted", "more", 1), 1),
		"      hosted: {", "      more: {lookup.type: static, lookup.entries: {\"other.example\": [OK]}}\n      hosted: {", 1))

	for name, c := range map[string]struct{ old, new, path string }{
		"both":                    {"      - smtpd.domain_map_ref: hosted\n", "      - smtpd.domain_map_ref: hosted\n        smtpd.domain: other.example\n", in + "smtpd.domain"},
		"neither":                 {"      - smtpd.domain_map_ref: hosted\n", "      - smtpd.recipients_map_ref: hosted\n", in + "smtpd.domain"},
		"unknown":                 {"smtpd.domain_map_ref: hosted", "smtpd.domain_map_ref: nope", in + "smtpd.domain_map_ref"},
		"srsmail":                 {"smtpd.domain_map_ref: hosted", "smtpd.domain_map_ref: srsmap", in + "smtpd.domain_map_ref"},
		"twice":                   {entry, entry + entry, "core.instances/mx.Kunde.example/smtpd.inbound_domains/3/smtpd.domain_map_ref"},
		"postmaster after map":    {"    smtpd.inbound_domains:\n", "    smtpd.inbound_domains:\n" + entry, "core.instances/mx.Kunde.example/smtpd.inbound_domains/1/smtpd.domain"},
		"return domain after map": {entry, entry + "      - smtpd.domain: srs.example.test\n        smtpd.recipients_map_ref: srsmap\n        smtpd.route_ref: back\n", "core.instances/mx.Kunde.example/smtpd.inbound_domains/3/smtpd.domain"},
		"return route":            {entry, "      - smtpd.domain_map_ref: hosted\n        smtpd.route_ref: back\n", in + "smtpd.route_ref"},
	} {
		src := strings.Replace(strings.Replace(ok, c.old, c.new, 1), "\ncore.instances:", strings.ReplaceAll(returnRoute, "@TOKEN@", token)+"\ncore.instances:", 1)
		if !strings.Contains(ok, c.old) {
			t.Fatalf("%s: fixture lacks %q", name, c.old)
		}

		if _, diags := compileString(src); len(diags) == 0 || !slices.ContainsFunc(diags, func(d Diagnostic) bool { return d.Path.String() == strings.TrimSuffix(c.path, "/") }) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
