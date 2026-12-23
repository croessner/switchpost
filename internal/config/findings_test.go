package config

import (
	"strings"
	"testing"
)

// TestFindingsConfig (M17.4): a rule on an authentication result needs a filter
// that reports it before the rule, and a signing key belongs to a domain.
func TestFindingsConfig(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	eom, sign := in+"smtpd.end_of_message_rules/", in+"cleanup.signing/"

	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    milter.filters:
      scan:
        milter.endpoint: "unix:/run/scan.sock"
        milter.permissions:
          milter.add_headers: true
      mute:
        milter.endpoint: "unix:/run/mute.sock"
    smtpd.finding_sources:
      - smtpd.milter_ref: scan
        smtpd.checks: [dkim, dmarc]
    smtpd.end_of_message_rules:
      - smtpd.milter_ref: scan
      - smtpd.when:
          smtpd.findings:
            - smtpd.check: dmarc
              smtpd.result_in: [fail]
        smtpd.action: reject
    cleanup.signing:
      cleanup.domains:
        example.test:
          cleanup.keys:
            - cleanup.dkim_selector: s1
              cleanup.private_key: "${file:`+dir+`/k.pem}"
            - cleanup.dkim_selector: s2
              cleanup.private_key: "${file:`+dir+`/k.pem}"
      cleanup.arc_domain: example.test
    smtpd.inbound_domains:
`, 1)

	if g, diags := compileString(fx); g == nil {
		t.Fatalf("fixture: %v", diags)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown filter":     {"smtpd.finding_sources:\n      - smtpd.milter_ref: scan", "smtpd.finding_sources:\n      - smtpd.milter_ref: nope", CodeUnknownReference, in + "smtpd.finding_sources/0/smtpd.milter_ref"},
		"filter may not add": {"smtpd.finding_sources:\n      - smtpd.milter_ref: scan", "smtpd.finding_sources:\n      - smtpd.milter_ref: mute", CodeConflict, in + "smtpd.finding_sources/0/smtpd.milter_ref"},
		"check not taken":    {"smtpd.check: dmarc", "smtpd.check: spf", CodeRequired, eom + "1/smtpd.when/smtpd.findings/0"},
		"filter only observed": {"    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: scan\n", "    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: scan\n        smtpd.mode: observe\n",
			CodeRequired, eom + "1/smtpd.when/smtpd.findings/0"},
		"filter elsewhere": {"    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: scan\n", "    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: mute\n", CodeRequired, eom + "1/smtpd.when/smtpd.findings/0"},
		"too early": {"    smtpd.end_of_message_rules:\n", "    smtpd.before_data_rules:\n      - smtpd.when:\n          smtpd.findings:\n            - smtpd.check: dmarc\n              smtpd.result_in: [fail]\n        smtpd.action: reject\n    smtpd.end_of_message_rules:\n",
			CodeConflict, in + "smtpd.before_data_rules/0/smtpd.when/smtpd.findings"},
		"two words as name":   {"    smtpd.finding_sources:\n", "    smtpd.authserv_id: \"mx one\"\n    smtpd.finding_sources:\n", CodeInvalidValue, in + "smtpd.authserv_id"},
		"selector twice":      {"cleanup.dkim_selector: s2", "cleanup.dkim_selector: s1", CodeConflict, sign + "cleanup.domains/example.test/cleanup.keys/1/cleanup.dkim_selector"},
		"upper case":          {"        example.test:\n          cleanup.keys", "        Example.test:\n          cleanup.keys", CodeInvalidValue, sign + "cleanup.domains/Example.test"},
		"foreign ARC domain":  {"cleanup.arc_domain: example.test", "cleanup.arc_domain: other.test", CodeUnknownReference, sign + "cleanup.arc_domain"},
		"ARC without results": {"    smtpd.finding_sources:\n      - smtpd.milter_ref: scan\n        smtpd.checks: [dkim, dmarc]\n", "", CodeRequired, in + "smtpd.finding_sources"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
