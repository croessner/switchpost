package config

import (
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
