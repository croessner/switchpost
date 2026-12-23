package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestJMAPSubmitConfig (M17.1): the native submission service needs its whole
// identity, a client CA, a way to know the users and a rule for their sender
// addresses; while it is off none of them is asked for.
func TestJMAPSubmitConfig(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	j := in + "jmap.submit/"

	ca := filepath.Join(dir, "client-ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    jmap.submit:
      jmap.enabled: true
      jmap.listen: "127.0.0.1:9445"
      jmap.tls_profile_ref: jmap
      jmap.service_id: shardpost
      jmap.authorized_san: shardpost.example.test
      jmap.account_domains: [example.test]
    smtpd.mail_from_rules:
      - smtpd.when:
          smtpd.ingress_in: [jmap]
        smtpd.use: sender_login
        smtpd.map_ref: logins
    lookup.maps:
      logins:
        lookup.entries:
          "a@example.test": a
    smtpd.inbound_domains:
`, 1)
	fx = strings.Replace(fx, "tls.profiles:\n", `tls.profiles:
  jmap:
    tls.client_auth: require_and_verify
    tls.client_ca_file: "`+ca+`"
    tls.certificates:
      - tls.chain: "${file:`+dir+`/c.pem}"
        tls.private_key: "${file:`+dir+`/k.pem}"
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("fixture: %v", diags)
	}

	s := g.model.Instances["mx.Kunde.example"].JMAPSubmit
	if s.ReplayWindow.Std() != 7*24*time.Hour || s.Timeout.Std() != 10*time.Second || s.MaxActive != 20 {
		t.Fatalf("defaults %+v", s)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no listen":        {"      jmap.listen: \"127.0.0.1:9445\"\n", "", CodeRequired, j + "jmap.listen"},
		"no service":       {"      jmap.service_id: shardpost\n", "", CodeRequired, j + "jmap.service_id"},
		"no name":          {"      jmap.authorized_san: shardpost.example.test\n", "", CodeRequired, j + "jmap.authorized_san"},
		"no domains":       {"      jmap.account_domains: [example.test]\n", "", CodeRequired, j + "jmap.account_domains"},
		"no client CA":     {"jmap.tls_profile_ref: jmap", "jmap.tls_profile_ref: mail", CodeConflict, j + "jmap.tls_profile_ref"},
		"short window":     {"      jmap.service_id", "      jmap.replay_window: 24h\n      jmap.service_id", CodeOutOfRange, j + "jmap.replay_window"},
		"no sender rule":   {"smtpd.ingress_in: [jmap]", "smtpd.ingress_in: [submission]", CodeRequired, in + "smtpd.mail_from_rules"},
		"observed rule":    {"        smtpd.use: sender_login", "        smtpd.mode: observe\n        smtpd.use: sender_login", CodeRequired, in + "smtpd.mail_from_rules"},
		"listener name":    {"    smtpd.listeners:\n", "    smtpd.listeners:\n      jmap:\n        smtpd.protocol: smtp\n        smtpd.addresses: [\"127.0.0.1\"]\n        smtpd.port: 2599\n", CodeConflict, in + "smtpd.listeners/jmap"},
		"a port in use":    {"127.0.0.1:9445", "127.0.0.1:4650", CodeConflict, j + "jmap.listen"},
		"unknown listener": {"      jmap.enabled: true\n", "      jmap.enabled: false\n", CodeUnknownReference, in + "smtpd.mail_from_rules/1/smtpd.when/smtpd.listener_in_ref/0"},
	} {
		src := fx
		if name == "unknown listener" {
			src = strings.Replace(src, "    lookup.maps:\n", "      - smtpd.when:\n          smtpd.listener_in_ref: [jmap]\n        smtpd.action: reject\n    lookup.maps:\n", 1)
		}

		if !strings.Contains(src, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(src, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	off := strings.Replace(fx, "      jmap.enabled: true\n      jmap.listen: \"127.0.0.1:9445\"\n", "", 1)
	if g, diags := compileString(strings.Replace(off, "smtpd.ingress_in: [jmap]", "smtpd.ingress_in: [submission]", 1)); g == nil {
		t.Errorf("switched off: %v", diags)
	}
}
