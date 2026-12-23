package config

import (
	"strings"
	"testing"
	"time"
)

// TestDKIM2Daemon: dkim2.daemon with originator signing (M3.5 WP-7c2):
// a loopback endpoint, a daemon tenant and the sign capability.
func TestDKIM2Daemon(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	p := in + "dkim2.daemon/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: "http://127.0.0.1:9080"
      dkim2.tenant: main
      dkim2.sign: true
      dkim2.sign_capability: "${file:`+dir+`/pass}"
      dkim2.timeout: "2s"
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("dkim2.daemon refused: %v", diags)
	}

	d := g.model.Instances["mx.Kunde.example"].DKIM2
	if !d.Enabled || !d.Sign || d.Tenant != "main" || d.Endpoint != "http://127.0.0.1:9080" || d.SignCapability.FilePath() != dir+"/pass" || d.Timeout.Std() != 2*time.Second {
		t.Fatalf("dkim2.daemon: %+v", d)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"remote endpoint":            {"http://127.0.0.1:9080", "http://192.0.2.1:9080", CodeInvalidValue, p + "dkim2.endpoint"},
		"host name":                  {"http://127.0.0.1:9080", "http://localhost:9080", CodeInvalidValue, p + "dkim2.endpoint"},
		"https":                      {"http://127.0.0.1:9080", "https://127.0.0.1:9080", CodeInvalidValue, p + "dkim2.endpoint"},
		"name without https":         {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.server_name: dkim2d\n", CodeConflict, p + "dkim2.tls_profile_ref"},
		"private without a name":     {"http://127.0.0.1:9080", "https://10.0.0.2:8443", CodeRequired, p + "dkim2.server_name"},
		"private without a CA":       {"http://127.0.0.1:9080", "https://10.0.0.2:8443", CodeRequired, p + "dkim2.tls_profile_ref"},
		"private and reports":        {"http://127.0.0.1:9080\"\n", "https://10.0.0.2:8443\"\n      dkim2.sign_reports: true\n", CodeConflict, p + "dkim2.sign_reports"},
		"private in cleartext":       {"http://127.0.0.1:9080", "http://10.0.0.2:8443", CodeInvalidValue, p + "dkim2.endpoint"},
		"null sender without sign":   {"      dkim2.sign: true\n", "      dkim2.null_sender_accounts: [mailbox]\n", CodeConflict, p + "dkim2.null_sender_accounts"},
		"alias return without map":   {"    dkim2.daemon:\n", "    lookup.alias_forward_return: back\n    dkim2.daemon:\n", CodeConflict, in + "lookup.alias_forward_return"},
		"alias return not an atom":   {"    dkim2.daemon:\n", "    lookup.alias_forward_return: \"a b\"\n    dkim2.daemon:\n", CodeInvalidValue, in + "lookup.alias_forward_return"},
		"path":                       {"http://127.0.0.1:9080", "http://127.0.0.1:9080/v1", CodeInvalidValue, p + "dkim2.endpoint"},
		"no port":                    {"http://127.0.0.1:9080", "http://127.0.0.1", CodeInvalidValue, p + "dkim2.endpoint"},
		"port zero":                  {"http://127.0.0.1:9080", "http://127.0.0.1:0", CodeInvalidValue, p + "dkim2.endpoint"},
		"mapped loopback":            {"http://127.0.0.1:9080", "http://[::ffff:127.0.0.1]:9080", CodeInvalidValue, p + "dkim2.endpoint"},
		"user information":           {"http://127.0.0.1:9080", "http://u@127.0.0.1:9080", CodeInvalidValue, p + "dkim2.endpoint"},
		"tenant":                     {"dkim2.tenant: main", "dkim2.tenant: Main", CodeInvalidValue, p + "dkim2.tenant"},
		"no tenant":                  {"      dkim2.tenant: main\n", "", CodeInvalidValue, p + "dkim2.tenant"},
		"no operation":               {"dkim2.sign: true", "dkim2.sign: false", CodeConflict, p + "dkim2.sign"},
		"verify without capability":  {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.verify: true\n", CodeRequired, p + "dkim2.process_capability"},
		"shared capability":          {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.verify: true\n      dkim2.process_capability: \"${file:" + dir + "/pass}\"\n", CodeConflict, p + "dkim2.process_capability"},
		"forward without capability": {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.forward: true\n      dkim2.forward_return: fwd\n", CodeRequired, p + "dkim2.revise_capability"},
		"forward bad return":         {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.forward: true\n      dkim2.forward_return: \"a..b\"\n      dkim2.revise_capability: \"${file:" + dir + "/cid}\"\n", CodeInvalidValue, p + "dkim2.forward_return"},
		"batch without forward":      {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.batch_revise_capability: \"${file:" + dir + "/csecret}\"\n", CodeConflict, p + "dkim2.batch_revise_capability"},
		"batch capability shared":    {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.forward: true\n      dkim2.forward_return: fwd\n      dkim2.revise_capability: \"${file:" + dir + "/cid}\"\n      dkim2.batch_revise_capability: \"${file:" + dir + "/cid}\"\n", CodeConflict, p + "dkim2.batch_revise_capability"},
		"revise capability shared":   {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.forward: true\n      dkim2.forward_return: fwd\n      dkim2.revise_capability: \"${file:" + dir + "/pass}\"\n", CodeConflict, p + "dkim2.revise_capability"},
		"reports without capability": {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.sign_reports: true\n", CodeRequired, p + "dkim2.dsn_capability"},
		"report capability shared":   {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.sign_reports: true\n      dkim2.dsn_capability: \"${file:" + dir + "/pass}\"\n", CodeConflict, p + "dkim2.dsn_capability"},
		"authserv-id":                {"      dkim2.sign: true\n", "      dkim2.sign: true\n      dkim2.authserv_id: \"bad id\"\n", CodeInvalidValue, p + "dkim2.authserv_id"},
		"no capability":              {"      dkim2.sign_capability: \"${file:" + dir + "/pass}\"\n", "", CodeRequired, p + "dkim2.sign_capability"},
		"short timeout":              {"\"2s\"", "\"10ms\"", CodeOutOfRange, p + "dkim2.timeout"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	// A disabled daemon is not checked, and IPv6 loopback is a loopback.
	for _, v := range []string{"dkim2.enabled: false\n      dkim2.endpoint: \"http://192.0.2.1:1\"", "dkim2.enabled: true\n      dkim2.endpoint: \"http://[::1]:9080\""} {
		s := strings.Replace(fx, "dkim2.enabled: true\n      dkim2.endpoint: \"http://127.0.0.1:9080\"", v, 1)
		if _, diags := compileString(s); diags.HasErrors() {
			t.Errorf("%s: %v", v, diags)
		}
	}
}

// TestDKIM2VerifyOnly: verification alone, with its own capability
// file and authserv-id (M3.5 WP-7c3).
func TestDKIM2VerifyOnly(t *testing.T) {
	dir := t.TempDir()
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: "http://127.0.0.1:9080"
      dkim2.tenant: main
      dkim2.sign: true
      dkim2.sign_capability: "${file:`+dir+`/pass}"
    smtpd.inbound_domains:
`, 1)

	verify := strings.Replace(fx, "      dkim2.sign: true\n      dkim2.sign_capability: \"${file:"+dir+"/pass}\"\n",
		"      dkim2.verify: true\n      dkim2.process_capability: \"${file:"+dir+"/cid}\"\n      dkim2.authserv_id: mx.example.test\n", 1)

	if verify == fx {
		t.Fatal("fixture lacks the sign keys")
	}

	if g, diags := compileString(verify); g == nil || diags.HasErrors() {
		t.Fatalf("verify only: %v", diags)
	} else if d := g.model.Instances["mx.Kunde.example"].DKIM2; !d.Verify || d.Sign || d.AuthservID != "mx.example.test" || d.ProcessCapability.FilePath() != dir+"/cid" {
		t.Fatalf("verify only: %+v", d)
	}
}

// TestDKIM2ReportsOnly: report signing alone, with its own capability
// file (M3.5 WP-7c4a).
func TestDKIM2ReportsOnly(t *testing.T) {
	dir := t.TempDir()
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: "http://127.0.0.1:9080"
      dkim2.tenant: main
      dkim2.sign_reports: true
      dkim2.dsn_capability: "${file:`+dir+`/cid}"
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("reports only: %v", diags)
	}

	if d := g.model.Instances["mx.Kunde.example"].DKIM2; !d.SignReports || d.Sign || d.Verify || d.DSNCapability.FilePath() != dir+"/cid" {
		t.Fatalf("reports only: %+v", d)
	}
}

// TestDKIM2WorkingSet: the working set holds one copy of the largest
// message at least.
func TestDKIM2WorkingSet(t *testing.T) {
	dir := t.TempDir()
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: "http://127.0.0.1:9080"
      dkim2.tenant: main
      dkim2.sign: true
      dkim2.sign_capability: "${file:`+dir+`/pass}"
      dkim2.message_bytes: 1048576
      dkim2.working_set_bytes: 4194304
    smtpd.inbound_domains:
`, 1)

	if g, diags := compileString(fx); g == nil || diags.HasErrors() || g.model.Instances["mx.Kunde.example"].DKIM2.MessageBytes != 1<<20 {
		t.Fatalf("four copies: %v", diags)
	}

	if _, diags := compileString(strings.Replace(fx, "4194304", "4194303", 1)); !hasDiag(diags, CodeConflict, "dkim2.daemon/dkim2.working_set_bytes") {
		t.Errorf("too small: %v", diags)
	}
}

// limitFixture is the submission configuration with a signing daemon
// whose limit equals the message limit.
func limitFixture(t *testing.T, dir string) string {
	t.Helper()

	return strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: "http://127.0.0.1:9080"
      dkim2.tenant: main
      dkim2.sign: true
      dkim2.sign_capability: "${file:`+dir+`/pass}"
      dkim2.message_bytes: 1048576
      dkim2.working_set_bytes: 4194304
    smtpd.inbound_domains:
`, 1)
}

// TestDKIM2ForwardOnly: forwarding alone is a valid operation and warns
// about a daemon limit below the message limit (M3.5 WP-7c4b).
func TestDKIM2ForwardOnly(t *testing.T) {
	dir := t.TempDir()
	lower := strings.Replace(limitFixture(t, dir), "dkim2.message_bytes: 1048576", "dkim2.message_bytes: 1048575", 1)

	forward := strings.Replace(lower, "      dkim2.sign: true\n      dkim2.sign_capability: \"${file:"+dir+"/pass}\"\n",
		"      dkim2.forward: true\n      dkim2.forward_return: fwd\n      dkim2.revise_capability: \"${file:"+dir+"/pass}\"\n", 1)

	if g, diags := compileString(forward); forward == lower || g == nil || diags.HasErrors() || !hasDiag(diags, CodeSigningLimit, "dkim2.daemon/dkim2.message_bytes") {
		t.Errorf("forward, lower limit: %v", diags)
	} else if d := g.model.Instances["mx.Kunde.example"].DKIM2; !d.Forward || d.ForwardReturn != "fwd" || d.Sign {
		t.Errorf("forward only: %+v", d)
	}

	batch := strings.Replace(forward, "      dkim2.forward: true\n", "      dkim2.forward: true\n      dkim2.batch_revise_capability: \"${file:"+dir+"/csecret}\"\n", 1)
	if g, diags := compileString(batch); batch == forward || g == nil || diags.HasErrors() || g.model.Instances["mx.Kunde.example"].DKIM2.BatchReviseCapability.FilePath() != dir+"/csecret" {
		t.Errorf("forward with batch: %v", diags)
	}
}

// TestDKIM2SigningLimit: a signing limit below the message limit warns,
// because larger submitted mail is accepted and then bounces.
func TestDKIM2SigningLimit(t *testing.T) {
	dir := t.TempDir()
	fx := limitFixture(t, dir)

	if _, diags := compileString(fx); hasDiag(diags, CodeSigningLimit, "dkim2.message_bytes") {
		t.Errorf("equal limits warned: %v", diags)
	}

	lower := strings.Replace(fx, "dkim2.message_bytes: 1048576", "dkim2.message_bytes: 1048575", 1)

	g, diags := compileString(lower)
	if g == nil || diags.HasErrors() || !hasDiag(diags, CodeSigningLimit, "dkim2.daemon/dkim2.message_bytes") {
		t.Errorf("lower limit: %v", diags)
	}

	// Verification alone warns too: a larger message is refused.
	verify := strings.Replace(lower, "      dkim2.sign: true\n      dkim2.sign_capability: \"${file:"+dir+"/pass}\"\n",
		"      dkim2.verify: true\n      dkim2.process_capability: \"${file:"+dir+"/pass}\"\n", 1)

	if g, diags := compileString(verify); verify == lower || g == nil || diags.HasErrors() || !hasDiag(diags, CodeSigningLimit, "dkim2.daemon/dkim2.message_bytes") {
		t.Errorf("verify, lower limit: %v", diags)
	}
}

// TestDKIM2CapabilitiesAcrossInstances: instances may share one route's
// capability file, never one file for two routes, so deliver of one
// instance never reads the DSN capability of another.
func TestDKIM2CapabilitiesAcrossInstances(t *testing.T) {
	daemon := func(edit func(*DKIM2Daemon)) Instance {
		d := DKIM2Daemon{Enabled: true, Endpoint: "http://127.0.0.1:9080", Tenant: "main", MessageBytes: 1, WorkingSetBytes: 4}
		edit(&d)

		return Instance{DKIM2: d}
	}
	reports := daemon(func(d *DKIM2Daemon) { d.SignReports, d.DSNCapability = true, SecretFile("/run/a") })

	for _, tc := range []struct {
		name  string
		other Instance
		want  int
	}{
		{"same route", daemon(func(d *DKIM2Daemon) { d.SignReports, d.DSNCapability = true, SecretFile("/run/a") }), 0},
		{"other route", daemon(func(d *DKIM2Daemon) { d.Sign, d.SignCapability = true, SecretFile("/run/a") }), 1},
		{"other file", daemon(func(d *DKIM2Daemon) { d.Sign, d.SignCapability = true, SecretFile("/run/b") }), 0},
	} {
		var got []Path

		validateDKIM2(&Config{Instances: map[string]Instance{"a": reports, "b": tc.other}}, func(_ Code, p Path, _ string, _ ...Source) { got = append(got, p) })

		if len(got) != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
