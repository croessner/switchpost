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
		"account value":   {"[REJECT]", "[MAYBE]", CodeInvalidValue},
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

	// Two maps are two entries.
	mustCompile(t, strings.Replace(strings.Replace(ok, entry, entry+strings.Replace(entry, "hosted", "more", 1), 1),
		"      hosted: {", "      more: {lookup.type: static, lookup.entries: {\"other.example\": [OK]}}\n      hosted: {", 1))

	for name, c := range map[string]struct{ old, new, path string }{
		"both":             {"      - smtpd.domain_map_ref: hosted\n", "      - smtpd.domain_map_ref: hosted\n        smtpd.domain: other.example\n", in + "smtpd.domain"},
		"neither":          {"      - smtpd.domain_map_ref: hosted\n", "      - smtpd.recipients_map_ref: hosted\n", in + "smtpd.domain"},
		"unknown":          {"smtpd.domain_map_ref: hosted", "smtpd.domain_map_ref: nope", in + "smtpd.domain_map_ref"},
		"srsmail":          {"smtpd.domain_map_ref: hosted", "smtpd.domain_map_ref: srsmap", in + "smtpd.domain_map_ref"},
		"twice":            {entry, entry + entry, "core.instances/mx.Kunde.example/smtpd.inbound_domains/3/smtpd.domain_map_ref"},
		"static after map": {"      - smtpd.domain: \"relay.example.test\"\n", entry + "      - smtpd.domain: \"relay.example.test\"\n", "core.instances/mx.Kunde.example/smtpd.inbound_domains/2/smtpd.domain"},
		"return route":     {entry, "      - smtpd.domain_map_ref: hosted\n        smtpd.route_ref: back\n", in + "smtpd.route_ref"},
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

// TestRecipientServiceConfig (M17.2): an inbound domain entry may name a recipient
// service, alone, with a route and the routes the service may choose; no other use
// takes one.
func TestRecipientServiceConfig(t *testing.T) {
	const (
		anchor = "      - smtpd.domain: \"relay.example.test\"\n        smtpd.route_ref: \"relay.example.test\"\n"
		entry  = "      - smtpd.recipient_service_ref: people\n        smtpd.route_ref: mailbox\n        smtpd.route_allowlist_ref: [relay.example.test]\n"
		maps   = "    lookup.connections:\n      dir: {lookup.type: grpc, lookup.endpoint: \"unix:/run/lookup.sock\"}\n" +
			"    lookup.maps:\n      people: {lookup.connection_ref: dir, lookup.name: people, lookup.service: recipient}\n      plain: {lookup.type: static, lookup.entries: {\"a@dyn.example\": [OK]}}\n"
		in = "core.instances/mx.Kunde.example/smtpd.inbound_domains/2/"
	)

	ok := strings.Replace(validWith(t, anchor, anchor+entry), "    cleanup.staging:", maps+"    cleanup.staging:", 1)

	if _, diags := compileString(ok); slices.ContainsFunc(diags, func(d Diagnostic) bool { return strings.HasPrefix(d.Path.String(), in) }) {
		t.Fatalf("%v", diags)
	}

	service := "smtpd.recipient_service_ref: people\n"

	for name, c := range map[string]struct{ old, new, path string }{
		"with a domain":      {service, service + "        smtpd.domain: x.example\n", in + "smtpd.domain"},
		"unknown":            {service, "smtpd.recipient_service_ref: nobody\n", in + "smtpd.recipient_service_ref"},
		"a map":              {service, "smtpd.recipient_service_ref: plain\n", "core.instances/mx.Kunde.example/lookup.maps/plain/lookup.service"},
		"recipients map":     {service, service + "        smtpd.recipients_map_ref: plain\n", in + "smtpd.recipients_map_ref"},
		"aliases only":       {service, service + "        smtpd.recipient_class: virtual_alias\n", in + "smtpd.recipient_class"},
		"unknown route":      {"[relay.example.test]", "[relay.example.test, nowhere]", in + "smtpd.route_allowlist_ref/1"},
		"routes of a domain": {service, "smtpd.domain: x.example\n", in + "smtpd.route_allowlist_ref"},
		"as recipients map":  {anchor, anchor + "        smtpd.recipients_map_ref: people\n", "core.instances/mx.Kunde.example/lookup.maps/people/lookup.service"},
		"static after it":    {anchor + entry, entry + anchor, in + "smtpd.domain"},
	} {
		if !strings.Contains(ok, c.old) {
			t.Fatalf("%s: fixture lacks %q", name, c.old)
		}

		if _, diags := compileString(strings.Replace(ok, c.old, c.new, 1)); !slices.ContainsFunc(diags, func(d Diagnostic) bool { return d.Path.String() == c.path && d.Level == LevelError }) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestMapKinds (M10.5): sender logins, copies, account access, partner
// identities, destination limits and Lua take list and, where a key is no
// hash, regexp maps, each member checked for its use; static keys may be
// internationalized and meet their A-label form.
func TestMapKinds(t *testing.T) {
	compile := func(maps, use string) Diagnostics {
		t.Helper()

		src := validWith(t, "    core.hostname:", "    lookup.maps:"+maps+"\n"+use+"\n    core.hostname:")
		_, diags := compileString(src)

		return diags
	}

	const (
		login = "    smtpd.mail_from_rules: [{smtpd.use: sender_login, smtpd.map_ref: m}]"
		acct  = "    smtpd.rcpt_rules: [{smtpd.use: account_access, smtpd.map_ref: m}]"
		addr  = "    smtpd.rcpt_rules: [{smtpd.use: access_map, smtpd.map_ref: m}]"
		alias = "    lookup.alias_map_ref: m"
		canon = "    canonical.classes: [envelope_sender]\n    canonical.map_ref: m"
		bcc   = "    bcc.rules: [{bcc.id: c, bcc.source: sender, bcc.map_ref: m, bcc.allowed_domains: [example.test], bcc.route_ref: mailbox}]"
		list  = "\n      m: {lookup.type: list, lookup.maps_ref: [a, b]}"
	)

	pattern := func(name, value string) string {
		return "\n      " + name + ": {lookup.type: regexp, lookup.patterns: [{lookup.pattern: '^x', lookup.values: [\"" + value + "\"]}]}"
	}
	static := func(name, entry string) string {
		return "\n      " + name + ": {lookup.type: static, lookup.entries: {" + entry + "}}"
	}

	for name, tc := range map[string]struct {
		maps, use string
		code      Code
		path      string
	}{
		"logins":              {list + static("a", `"a@example.test": u1`) + pattern("b", "u-$1"), login, "", ""},
		"login value":         {list + static("a", `"a@example.test": u1`) + pattern("b", " u"), login, CodeInvalidValue, "lookup.maps/b/lookup.patterns/0/lookup.values/0"},
		"account access":      {list + static("a", "u1: REJECT") + pattern("b", "DEFER"), acct, "", ""},
		"copies":              {list + static("a", `"@example.test": copy@example.test`) + pattern("b", "copy@example.test"), bcc, "", ""},
		"copy outside":        {list + static("a", `"@example.test": copy@example.test`) + pattern("b", "copy@other.test"), bcc, CodeConflict, "lookup.maps/b/lookup.patterns/0/lookup.values/0"},
		"login key":           {static("m", `"jörg@bücher.test": u1`), login, "", ""},
		"login key twice":     {static("m", `"a@bücher.test": u1, "A@xn--bcher-kva.test": u2`), login, CodeConflict, "lookup.maps/m/lookup.entries/a@bücher.test"},
		"alias key":           {static("m", `"team@bücher.test": a@example.test`), alias, "", ""},
		"alias key twice":     {static("m", `"team@bücher.test": a@example.test, "Team@BÜCHER.test": b@example.test`), alias, CodeConflict, "lookup.maps/m/lookup.entries/team@bücher.test"},
		"alias target":        {static("m", `"team@example.test": a@bücher.test`), alias, CodeInvalidValue, "lookup.maps/m/lookup.entries/team@example.test/0"},
		"access domain":       {static("m", `"bücher.test": REJECT, "ä@bücher.test": DUNNO`), addr, "", ""},
		"access domain twice": {static("m", `"bücher.test": REJECT, "XN--BCHER-KVA.test.": DUNNO`), addr, CodeConflict, "lookup.maps/m/lookup.entries/bücher.test"},
		"canonical domain":    {static("m", `"@bücher.test": "@example.test"`), canon, "", ""},
		"no IDNA domain":      {static("m", `"a@\u2028.test": u1`), login, CodeInvalidValue, "lookup.maps/m/lookup.entries/a@\u2028.test"},
		"space in local part": {static("m", `"ä b@example.test": u1`), login, CodeInvalidValue, "lookup.maps/m/lookup.entries/\"ä b@example.test\""},
	} {
		diags := compile(tc.maps, tc.use)
		if ok := tc.code == "" && !diags.HasErrors() || tc.code != "" && hasDiag(diags, tc.code, tc.path); !ok {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestLimitMaps (M10.5): destination limits take every kind of map; a value
// known at load names a profile.
func TestLimitMaps(t *testing.T) {
	c := &Config{RateLimits: map[string]RateProfile{"std": {}}}
	in := Instance{Maps: map[string]LookupMap{
		"list": {Type: "list", MapsRef: []string{"re", "file", "static"}}, "re": {Type: "regexp", Patterns: []MapPattern{{Expr: "a", Values: []string{"std"}}, {Expr: "(b)", Values: []string{"$1"}}}},
		"file": {Type: "lmdb", Path: "/m"}, "static": {Entries: map[string][]string{"example.test": {"std"}}}, "service": {ConnectionRef: "c", Service: "map"},
		"bad": {Type: "regexp", Patterns: []MapPattern{{Expr: "a", Values: []string{"other"}}}}, "sender": {ConnectionRef: "c", Service: "sender"}, "wrong": {Type: "list", MapsRef: []string{"bad"}},
	}}

	for name, want := range map[string]int{"list": 0, "re": 0, "file": 0, "static": 0, "service": 0, "bad": 1, "sender": 1, "wrong": 1} {
		n := 0

		validateDestinationMap(c, in, name, Path{"x"}, func(Code, Path, string, ...Source) { n++ })

		if n != want {
			t.Errorf("%s: %d diagnostics, want %d", name, n, want)
		}
	}
}
