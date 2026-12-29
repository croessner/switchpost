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

	const further = "\n      jmap.account_domains: [example.test]"

	more, diags := compileString(strings.Replace(fx, further, further+"\n      jmap.further_services:\n        calendar: {jmap.authorized_san: c.example.test, jmap.account_domains: [other.test]}", 1))
	if more == nil {
		t.Fatalf("further service: %v", diags)
	}

	if all := more.model.Instances["mx.Kunde.example"].JMAPSubmit.Producers(); len(all) != 2 || all["calendar"].AccountDomains[0] != "other.test" || all["shardpost"].AuthorizedSAN != "shardpost.example.test" {
		t.Errorf("services %+v", all)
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
		"same service":     {further, further + "\n      jmap.further_services:\n        shardpost: {jmap.authorized_san: c.example.test, jmap.account_domains: [example.test]}", CodeConflict, j + "jmap.further_services/shardpost"},
		"same certificate": {further, further + "\n      jmap.further_services:\n        calendar: {jmap.authorized_san: SHARDPOST.example.test, jmap.account_domains: [example.test]}", CodeConflict, j + "jmap.further_services/calendar/jmap.authorized_san"},
		"further domains":  {further, further + "\n      jmap.further_services:\n        calendar: {jmap.authorized_san: c.example.test}", CodeRequired, j + "jmap.further_services/calendar/jmap.account_domains"},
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

// TestJMAPService (M20): the load checks of the JMAP submission server.
func TestJMAPService(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pair := `
    tls.certificates:
      - tls.chain: "${file:` + secret + `}"
        tls.private_key: "${file:` + secret + `}"`

	valid := strings.Replace(readFixture(t, "valid.yaml"), "logging.format: json", `logging.format: json
tls.profiles:
  client:
    tls.ca_file: "/etc/switchpost/ca.pem"
  server:`+pair+`
postgresql.profiles:
  jmap:
    postgresql.endpoint: "/run/postgresql/.s.PGSQL.5432"
    postgresql.database: jmap
    postgresql.username: jmap
nauthilus.profiles:
  users:
    nauthilus.password:
      nauthilus.endpoint: "auth.example.test:9444"
      nauthilus.tls_profile_ref: client
      nauthilus.service_auth:
        nauthilus.method: bearer
        nauthilus.token: "${file:`+secret+`}"
jmap.service:
  jmap.listen: "127.0.0.1:9447"
  jmap.metrics_listen: "127.0.0.1:9470"
  jmap.tls_profile_ref: server
  jmap.trusted_proxies: ["192.0.2.1/32"]
  jmap.public_url: "https://mail.example.test"
  jmap.authentication:
    jmap.nauthilus_profile_ref: users
  jmap.storage_profile_ref: jmap
  jmap.mail_store:
    jmap.session_url: "https://store.example.test/.well-known/jmap"
    jmap.tls_profile_ref: client
  jmap.handoff:
    jmap.endpoint: "submission.example.test:9445"
    jmap.instance: submission
    jmap.tls_profile_ref: server
  jmap.limits:
    jmap.max_concurrent: 8`, 1)

	g := mustCompile(t, valid)

	svc := g.View("jmap").JMAPService
	if svc.MaxDelay.Std().Hours() != 168 || svc.Limits.PerAccount != 4 || svc.Authentication.EffectiveAddressAttributes()[0] != "mail" || len(g.View("jmap").Nauthilus) != 1 {
		t.Fatalf("defaults: %+v", svc)
	}

	if g.View("receive").JMAPService.Listen != "" || len(g.View("mcp").Nauthilus) != 0 {
		t.Fatal("another role sees the server or its profiles")
	}

	const at = "jmap.service/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no address":              {`  jmap.listen: "127.0.0.1:9447"` + "\n", "", CodeRequired, at + "jmap.listen"},
		"taken address":           {`"127.0.0.1:9470"`, `"127.0.0.1:9447"`, CodeConflict, at + "jmap.metrics_listen"},
		"no TLS":                  {"  jmap.tls_profile_ref: server\n  jmap.trusted", "  jmap.trusted", CodeRequired, at + "jmap.tls_profile_ref"},
		"listener without a key":  {"  jmap.tls_profile_ref: server\n  jmap.trusted", "  jmap.tls_profile_ref: client\n  jmap.trusted", CodeConflict, at + "jmap.tls_profile_ref"},
		"public URL with a path":  {`"https://mail.example.test"`, `"https://mail.example.test/x"`, CodeInvalidValue, at + "jmap.public_url"},
		"plain mail store":        {`"https://store.`, `"http://store.`, CodeInvalidValue, at + "jmap.mail_store/jmap.session_url"},
		"no mail store":           {`    jmap.session_url: "https://store.example.test/.well-known/jmap"` + "\n", "", CodeRequired, at + "jmap.mail_store/jmap.session_url"},
		"unknown storage":         {"jmap.storage_profile_ref: jmap", "jmap.storage_profile_ref: other", CodeUnknownReference, at + "jmap.storage_profile_ref"},
		"unknown users":           {"nauthilus_profile_ref: users", "nauthilus_profile_ref: other", CodeUnknownReference, at + "jmap.authentication/jmap.nauthilus_profile_ref"},
		"handoff without a key":   {"    jmap.instance: submission\n    jmap.tls_profile_ref: server", "    jmap.instance: submission\n    jmap.tls_profile_ref: client", CodeConflict, at + "jmap.handoff/jmap.tls_profile_ref"},
		"no instance":             {"    jmap.instance: submission\n", "", CodeRequired, at + "jmap.handoff/jmap.instance"},
		"more per account":        {"jmap.max_concurrent: 8", "jmap.max_concurrent: 2", CodeConflict, at + "jmap.limits/jmap.max_concurrent_per_account"},
		"a message over the room": {"jmap.max_concurrent: 8", "jmap.max_pending_bytes_per_account: 1048576", CodeConflict, at + "jmap.limits/jmap.max_pending_bytes_per_account"},
	} {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
