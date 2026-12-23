package config

import (
	"strings"
	"testing"
)

// routingBase is a configuration with every routing default, a change to its
// instance, and its compilation.
func routingBase(t *testing.T) (string, func(src, add string) string, func(src string) (Instance, Config, Diagnostics)) {
	t.Helper()

	base := strings.Replace(validWith(t, "        smtpd.route_ref: mailbox\n", ""), "logging.format: json", `logging.format: json
dns.profiles: {r: {dns.servers: [127.0.0.1], dns.transport: udp}}
routing.defaults:
  routing.relayhost_ref: relay.example.test
  routing.mailbox_transport_ref: mailbox
  routing.relay_transport_ref: relay.example.test`, 1)

	instance := func(src, add string) string {
		return strings.Replace(src, "    smtp.ehlo_name:", add+"    smtp.ehlo_name:", 1)
	}

	return base, instance, func(src string) (Instance, Config, Diagnostics) {
		g, diags := compileString(src)
		if g == nil {
			return Instance{}, Config{}, diags
		}

		return g.model.Instances["mx.Kunde.example"], g.model, diags
	}
}

// TestRoutingDefaults (M12.1): an explicit null relay host clears the
// inherited one and delivers by MX, a served domain without a route takes
// the default of its class, and neither falls back to the other.
func TestRoutingDefaults(t *testing.T) {
	base, instance, compile := routingBase(t)

	in, _, diags := compile(base)
	if diags.HasErrors() || in.InboundDomains[0].Route != "mailbox" || in.RoutingDefaults.RelayHost != "relay.example.test" {
		t.Fatalf("defaults: %+v %v", in.InboundDomains, diags)
	}

	in, _, diags = compile(strings.Replace(base, "smtpd.domain: ", "smtpd.recipient_class: relay\n        smtpd.domain: ", 1))
	if diags.HasErrors() || in.InboundDomains[0].Route != "relay.example.test" {
		t.Errorf("a relay domain: %+v %v", in.InboundDomains, diags)
	}

	in, c, diags := compile(instance(base, "    dns.profile_ref: r\n    smtp.sts_state_directory: /var/lib/sp/sts\n    routing.defaults: {routing.relayhost_ref: null}\n"))
	if diags.HasErrors() || in.RoutingDefaults.RelayHost != DirectMX || c.Routes[DirectMX].NextHop != "mx" || in.InboundDomains[0].Route != "mailbox" {
		t.Errorf("null relay host: %+v %v", in.RoutingDefaults, diags)
	}

	if _, _, diags = compile(instance(base, "    routing.defaults: {routing.relayhost_ref: null}\n")); !hasDiag(diags, CodeRequired, "core.instances/mx.Kunde.example/dns.profile_ref") {
		t.Errorf("MX without a resolver: %v", diags)
	}

	if _, _, diags = compile(instance(base, "    routing.defaults: {routing.mailbox_transport_ref: null}\n")); !hasDiag(diags, CodeRequired, "core.instances/mx.Kunde.example/smtpd.inbound_domains/0/smtpd.route_ref") {
		t.Errorf("a cleared mailbox transport: %v", diags)
	}
}

// TestSenderRouteChecks: each entry has one condition and one target that
// takes external recipients.
func TestSenderRouteChecks(t *testing.T) {
	base, instance, compile := routingBase(t)

	const at = "core.instances/mx.Kunde.example/"

	group := "    smtp.route_groups: {g: {smtp.members: [{smtp.route_ref: relay.example.test, smtp.weight: 1}]}}\n"

	for name, tc := range map[string]struct {
		add  string
		code Code
		path string
	}{
		"fine":            {group + "    smtp.sender_routes: [{smtp.empty_envelope_sender: true, smtp.route_ref: relay.example.test}, {smtp.route_group_ref: g}]\n", "", ""},
		"unknown member":  {strings.Replace(group, "relay.example.test", "nobody", 1), CodeUnknownReference, "smtp.route_groups/g/smtp.members/0/smtp.route_ref"},
		"final member":    {strings.Replace(group, "relay.example.test", "mailbox", 1), CodeConflict, "smtp.route_groups/g/smtp.members/0/smtp.route_ref"},
		"weight 0":        {strings.Replace(group, "weight: 1", "weight: 0", 1), CodeOutOfRange, "smtp.route_groups/g/smtp.members/0/smtp.weight"},
		"no members":      {"    smtp.route_groups: {g: {smtp.members: []}}\n", CodeEmptyList, "smtp.route_groups/g/smtp.members"},
		"route and group": {group + "    smtp.sender_routes: [{smtp.route_ref: relay.example.test, smtp.route_group_ref: g}]\n", CodeConflict, "smtp.sender_routes/0"},
		"two conditions":  {"    smtp.sender_routes: [{smtp.empty_envelope_sender: true, smtp.sender_domain: a.test, smtp.route_ref: relay.example.test}]\n", CodeConflict, "smtp.sender_routes/0"},
		"early catch-all": {"    smtp.sender_routes: [{smtp.route_ref: relay.example.test}, {smtp.sender_domain: a.test, smtp.route_ref: relay.example.test}]\n", CodeConflict, "smtp.sender_routes/0"},
		"unknown group":   {"    smtp.sender_routes: [{smtp.route_group_ref: h}]\n", CodeUnknownReference, "smtp.sender_routes/0/smtp.route_group_ref"},
		"unknown map":     {"    smtp.sender_routes: [{smtp.sender_map_ref: m}]\n", CodeUnknownReference, "smtp.sender_routes/0/smtp.sender_map_ref"},
	} {
		_, _, diags := compile(instance(base, tc.add))
		if tc.code == "" && diags.HasErrors() || tc.code != "" && !hasDiag(diags, tc.code, at+tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestAllowedNetworksChecks: only a verified fixed next hop, and no range
// that allows nearly everything.
func TestAllowedNetworksChecks(t *testing.T) {
	const relay = "\"[2001:db8::25]:2525\""

	base, _, compile := routingBase(t)

	for name, tc := range map[string]struct {
		add  string
		code Code
		path string
	}{
		"verified":   {"\n    smtp.tls_policy: verify\n    routing.allowed_networks: [\"2001:db8::/32\"]", "", ""},
		"by name":    {"\n    smtp.tls_policy: verify\n    routing.allowed_networks: [\"2001:db8::/32\"]", "", ""},
		"unverified": {"\n    routing.allowed_networks: [\"2001:db8::/32\"]", CodeConflict, "routing.allowed_networks"},
		"unbounded":  {"\n    smtp.tls_policy: verify\n    routing.allowed_networks: [\"0.0.0.0/0\"]", CodeOutOfRange, "routing.allowed_networks/0"},
	} {
		src := strings.Replace(base, relay, relay+tc.add, 1)
		if name == "by name" {
			src = strings.Replace(src, "[2001:db8::25]:2525", "relay.example.test:2525", 1)
		}

		_, _, diags := compile(src)
		if tc.code == "" && diags.HasErrors() || tc.code != "" && !hasDiag(diags, tc.code, "routing.routes/relay.example.test/"+tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestPolicyMapChecks (M12.2): a policy map stands alone on a fixed next hop,
// every instance has it, and its values name profiles whose pins and
// certificates fit their policy.
func TestPolicyMapChecks(t *testing.T) {
	const relay = "\"[2001:db8::25]:2525\""

	base, instance, compile := routingBase(t)
	pin := strings.Repeat("ab", 32)
	profile := "    smtp.tls_profiles: {p: {smtp.tls_policy: fingerprint, smtp.spki_sha256: [" + pin + "]}}\n"
	maps := "    lookup.maps: {m: {lookup.type: static, lookup.entries: {\"[2001:db8::25]:2525\": p}}}\n"
	route := "\n    smtp.policy_map_ref: m"

	const at = "core.instances/mx.Kunde.example/"

	for name, tc := range map[string]struct {
		route, add string
		code       Code
		path       string
	}{
		"fine":             {route, profile + maps, "", ""},
		"no map":           {route, profile, CodeUnknownReference, "routing.routes/relay.example.test/smtp.policy_map_ref"},
		"second policy":    {route + "\n    smtp.tls_policy: verify", profile + maps, CodeConflict, "routing.routes/relay.example.test/smtp.policy_map_ref"},
		"unknown profile":  {route, maps, CodeUnknownReference, at + "lookup.maps/m/lookup.entries/[2001:db8::25]:2525"},
		"DANE for a hop":   {route, "    smtp.tls_profiles: {p: {smtp.tls_policy: dane_only}}\n" + maps, CodeConflict, at + "lookup.maps/m/lookup.entries/[2001:db8::25]:2525"},
		"short pin":        {"", strings.Replace(profile, pin, "abcd", 1), CodeInvalidValue, at + "smtp.tls_profiles/p/smtp.spki_sha256/0"},
		"pins and verify":  {"", strings.Replace(profile, "fingerprint", "verify", 1), CodeConflict, at + "smtp.tls_profiles/p/smtp.spki_sha256"},
		"pins without any": {"", "    smtp.tls_profiles: {p: {smtp.tls_policy: fingerprint}}\n", CodeConflict, at + "smtp.tls_profiles/p/smtp.spki_sha256"},
	} {
		_, _, diags := compile(instance(strings.Replace(base, relay, relay+tc.route, 1), tc.add))
		if tc.code == "" && diags.HasErrors() || tc.code != "" && !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
