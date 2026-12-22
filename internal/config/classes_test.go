package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRelayDefaultAndClasses (M10.2): relaying by default needs listeners
// nobody anonymous reaches, a certificate alone permits nobody, and an
// alias domain has aliases only.
func TestRelayDefaultAndClasses(t *testing.T) {
	const in = "core.instances/mx.Kunde.example/"

	base := strings.Replace(readFixture(t, "valid.yaml"), "    smtpd.inbound_domains:\n", `    routing.defaults:
      routing.relayhost_ref: "relay.example.test"
    smtpd.relay_default: permit
    smtpd.inbound_domains:
`, 1)

	if g, diags := compileString(base); g == nil {
		t.Fatalf("loopback listener: %v", diags)
	}

	rules := func(add string) string { return strings.Replace(base, "    smtpd.relay_default: permit\n", add, 1) }

	for name, tc := range map[string]struct {
		src  string
		code Code
		path string
	}{
		"open relay":         {strings.Replace(base, `["127.0.0.1", "::1"]`, `["127.0.0.1", "192.0.2.1"]`, 1), CodeConflict, "smtpd.relay_default"},
		"every address":      {strings.Replace(base, `["127.0.0.1", "::1"]`, `["0.0.0.0"]`, 1), CodeConflict, "smtpd.relay_default"},
		"certificate alone":  {rules("    smtpd.relay_rules:\n      - smtpd.when: {smtpd.tls_client_cert_verified: true}\n        smtpd.action: permit\n"), CodeConflict, "smtpd.relay_rules/0/smtpd.when"},
		"alias class":        {strings.Replace(base, "        smtpd.route_ref: mailbox\n", "        smtpd.route_ref: mailbox\n        smtpd.recipient_class: virtual_alias\n", 1), CodeConflict, "smtpd.inbound_domains/0/smtpd.recipient_class"},
		"zones without use":  {rules("    smtpd.rcpt_rules:\n      - smtpd.action: reject\n        smtpd.dnsbl_zones: [bl.example.test]\n"), CodeConflict, "smtpd.rcpt_rules/0/smtpd.dnsbl_zones"},
		"list without zones": {rules("    smtpd.rcpt_rules:\n      - smtpd.use: dnsbl\n"), CodeConflict, "smtpd.rcpt_rules/0/smtpd.dnsbl_zones"},
		"list without DNS":   {rules("    smtpd.rcpt_rules:\n      - smtpd.use: dnsbl\n        smtpd.dnsbl_zones: [bl.example.test]\n"), CodeRequired, "smtpd.dns_profile_ref"},
		"kind too early":     {rules("    smtpd.before_data_rules:\n      - smtpd.when: {smtpd.message_kind_in: [dsn]}\n        smtpd.action: reject\n"), CodeConflict, "smtpd.before_data_rules/0/smtpd.when/smtpd.message_kind_in"},
	} {
		if tc.src == base {
			t.Fatalf("%s: the fixture did not change", name)
		}

		if _, diags := compileString(tc.src); !hasDiag(diags, tc.code, in+tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestListenerCeilings (M10.3): smtpd.extensions keeps what the replies and
// the listeners need, and smtpd.postmaster_target must be a mailbox the
// instance takes mail for.
func TestListenerCeilings(t *testing.T) {
	at := func(add string) string {
		return validWith(t, "    core.hostname:", add+"    core.hostname:")
	}

	for name, tc := range map[string]struct {
		src  string
		code Code
		path string
	}{
		"small ceiling":      {at("    smtpd.extensions: [SIZE, ENHANCEDSTATUSCODES]\n"), "", ""},
		"no SIZE":            {at("    smtpd.extensions: [PIPELINING, ENHANCEDSTATUSCODES]\n"), CodeConflict, "smtpd.extensions"},
		"no enhanced codes":  {at("    smtpd.extensions: [SIZE]\n"), CodeConflict, "smtpd.extensions"},
		"later":              {at("    smtpd.extensions: [SIZE, ENHANCEDSTATUSCODES, CHUNKING, BINARYMIME]\n"), CodeValueNotImplemented, "smtpd.extensions/3"},
		"postmaster":         {at("    smtpd.postmaster_target: ops@example.test\n"), "", ""},
		"foreign notices":    {strings.Replace(at("    smtpd.postmaster_target: ops@example.test\n"), "core.postmaster: \"postmaster@example.test\"", "core.postmaster: \"postmaster@elsewhere.test\"", 1), CodeConflict, "core.postmaster"},
		"foreign postmaster": {at("    smtpd.postmaster_target: ops@elsewhere.test\n"), CodeConflict, "smtpd.postmaster_target"},
		"header too large":   {validWith(t, "      smtpd.max_message_bytes: 1048576\n", "      smtpd.max_header_bytes: 2097152\n"), CodeOutOfRange, "smtpd.max_header_bytes"},
	} {
		_, diags := compileBytes("test.yaml", []byte(tc.src), Options{Getenv: noEnv})
		if ok := tc.code == "" && !diags.HasErrors() || tc.code != "" && hasDiag(diags, tc.code, tc.path); !ok {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestSNINames (M10.4): the names of tls.sni are host names, unique without
// case, beside a default certificate.
func TestSNINames(t *testing.T) {
	file := filepath.Join(t.TempDir(), "x.pem")
	if err := os.WriteFile(file, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}

	cert := "tls.certificates: [{tls.chain: \"${file:" + file + "}\", tls.private_key: \"${file:" + file + "}\"}]"

	for name, tc := range map[string]struct {
		profile string
		code    Code
		path    string
	}{
		"valid":         {cert + ", tls.reload: {tls.check_interval: 10s}, tls.sni: {smtp.customer.test: {" + cert + "}}", "", ""},
		"no host name":  {cert + ", tls.sni: {\"*.customer.test\": {" + cert + "}}", CodeInvalidValue, "tls.sni/*.customer.test"},
		"twice":         {cert + ", tls.sni: {a.test: {" + cert + "}, A.test: {" + cert + "}}", CodeConflict, "tls.sni/a.test"},
		"no default":    {"tls.sni: {a.test: {" + cert + "}}", CodeConflict, "tls.certificates"},
		"empty name":    {cert + ", tls.sni: {a.test: {tls.certificates: []}}", CodeEmptyList, "tls.sni/a.test/tls.certificates"},
		"short recheck": {cert + ", tls.reload: {tls.check_interval: 10ms}", CodeOutOfRange, "tls.check_interval"},
	} {
		_, diags := compileBytes("test.yaml", []byte(readFixture(t, "valid.yaml")+"\ntls.profiles:\n  p: {"+tc.profile+"}\n"), Options{Getenv: noEnv})
		if ok := tc.code == "" && !diags.HasErrors() || tc.code != "" && hasDiag(diags, tc.code, tc.path); !ok {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestPartnerConfig (M10.4): an identity map needs verified certificates and
// entries from a key to one name, and smtpd.partner a listener with a map.
func TestPartnerConfig(t *testing.T) {
	key := strings.Repeat("a1", 32)
	file := filepath.Join(t.TempDir(), "x.pem")

	if err := os.WriteFile(file, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := func(auth, listener, entries, partner string) string {
		s := validWith(t, "        smtpd.max_connections: 20\n", "        smtpd.max_connections: 20\n        smtpd.tls_mode: starttls_required\n        smtpd.tls_profile_ref: p\n"+listener)
		s = strings.Replace(s, "    core.hostname:", "    lookup.maps: {partners: {lookup.type: static, lookup.entries: {"+entries+"}}}\n    routing.defaults: {routing.relayhost_ref: mailbox}\n    smtpd.relay_rules: [{smtpd.when: {smtpd.partner: "+partner+"}, smtpd.action: permit}]\n    core.hostname:", 1)

		return s + "\ntls.profiles:\n  p: {tls.certificates: [{tls.chain: \"${file:" + file + "}\", tls.private_key: \"${file:" + file + "}\"}], tls.client_auth: " + auth + ", tls.client_ca_file: " + file + "}\n"
	}

	const ref = "        smtpd.identity_map_ref: partners\n"

	for name, tc := range map[string]struct {
		src  string
		code Code
		path string
	}{
		"valid":         {src("require_and_verify", ref, key+": north", "north"), "", ""},
		"no map asked":  {src("require_and_verify", "", key+": north", "north"), CodeConflict, "smtpd.partner"},
		"unknown map":   {src("require_and_verify", "        smtpd.identity_map_ref: other\n", key+": north", "north"), CodeUnknownReference, "smtpd.identity_map_ref"},
		"no key":        {src("require_and_verify", ref, "north: north", "north"), CodeInvalidValue, "lookup.entries/north"},
		"two partners":  {src("require_and_verify", ref, key+": [north, south]", "north"), CodeInvalidValue, "lookup.entries/" + key},
		"same key":      {src("require_and_verify", ref, key+": north, "+strings.ToUpper(key)+": south", "north"), CodeConflict, "lookup.entries/" + key},
		"partner name":  {src("require_and_verify", ref, key+": north", "\"no rth\""), CodeInvalidValue, "smtpd.partner"},
		"no client CAs": {strings.Replace(src("request", ref, key+": north", "north"), ", tls.client_ca_file: "+file, "", 1), CodeConflict, "smtpd.identity_map_ref"},
	} {
		_, diags := compileBytes("test.yaml", []byte(tc.src), Options{Getenv: noEnv})
		if ok := tc.code == "" && !diags.HasErrors() || tc.code != "" && hasDiag(diags, tc.code, tc.path); !ok {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestMailPolicyConfig (M10.4): a MAIL rule takes a policy entry like the
// other stages, alone and with its own extras only, and a tenant is a
// Nauthilus tenant name of a configured password path.
func TestMailPolicyConfig(t *testing.T) {
	src := func(rule string) string {
		return validWith(t, "    core.hostname:", "    policy.services: {rate: {policy.endpoint: \"unix:/run/p.sock\"}}\n    smtpd.mail_from_rules: [{"+rule+"}]\n    core.hostname:")
	}
	tenant := func(v string) string {
		return readFixture(t, "valid.yaml") + "\nnauthilus.profiles: {a: {nauthilus.password: {" + v + "}}}\n"
	}

	for name, tc := range map[string]struct {
		src  string
		code Code
		path string
	}{
		"policy":        {src("smtpd.policy_service_ref: rate, smtpd.on_error: continue, smtpd.overrides: {smtpd.reject: defer}"), "", ""},
		"unknown":       {src("smtpd.policy_service_ref: other"), CodeUnknownReference, "smtpd.policy_service_ref"},
		"unknown https": {src("smtpd.nauthilus_ref: other"), CodeUnknownReference, "smtpd.nauthilus_ref"},
		"with action":   {src("smtpd.policy_service_ref: rate, smtpd.action: permit"), CodeConflict, "smtpd.action"},
		"with use":      {src("smtpd.policy_service_ref: rate, smtpd.use: unlisted_sender"), CodeConflict, "smtpd.use"},
		"extras alone":  {src("smtpd.action: permit, smtpd.on_error: continue"), CodeConflict, "smtpd.policy_service_ref"},
		"tenant alone":  {tenant("nauthilus.tenant: acme"), CodeRequired, "nauthilus.endpoint"},
		"tenant name":   {tenant("nauthilus.tenant: Acme, nauthilus.endpoint: \"auth.test:9444\""), CodeInvalidValue, "nauthilus.tenant"},
	} {
		_, diags := compileBytes("test.yaml", []byte(tc.src), Options{Getenv: noEnv})
		if ok := tc.code == "" && !diags.HasErrors() || tc.code != "" && hasDiag(diags, tc.code, tc.path); !ok {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
