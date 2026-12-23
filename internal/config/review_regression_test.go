package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func validWith(t *testing.T, old, repl string) string {
	t.Helper()

	src := readFixture(t, "valid.yaml")
	if !strings.Contains(src, old) {
		t.Fatalf("fixture lacks %q", old)
	}

	return strings.Replace(src, old, repl, 1)
}

func hasDiag(diags Diagnostics, code Code, pathSuffix string) bool {
	for _, d := range diags {
		if d.Code == code && strings.HasSuffix(d.Path.String(), pathSuffix) {
			return true
		}
	}

	return false
}

// S1: a Generation never prints its model, whatever the verb.
func TestGenerationPrintsSummaryOnly(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	var logged bytes.Buffer

	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "generation", g)

	for _, s := range []string{fmt.Sprint(g), fmt.Sprintf("%v %+v %#v %s %q", g, g, g, g, g), logged.String()} {
		if strings.Contains(s, "example.test") || strings.Contains(s, "switchpost-test") {
			t.Fatalf("generation rendered its model: %s", s)
		}
	}

	if s := fmt.Sprintf("%v %+v %#v", *g, *g, *g); strings.Contains(s, "example.test") {
		t.Fatalf("generation value rendered its model: %s", s)
	}
}

// R1: a Secret reached through unexported fields of a consumer's own
// type never prints its path.
func TestSecretBehindUnexportedFields(t *testing.T) {
	type inner struct{ k Secret }

	type outer struct {
		s  inner
		ps *inner
		m  map[string]Secret
		l  []Secret
	}

	sec := newSecret("/run/" + marker)
	v := outer{s: inner{k: sec}, ps: &inner{k: sec}, m: map[string]Secret{"a": sec}, l: []Secret{sec}}

	for _, s := range []string{fmt.Sprintf("%v %+v %#v", v, v, v), fmt.Sprintf("%v %+v %#v", &v, &v, &v)} {
		if strings.Contains(s, marker) {
			t.Fatalf("secret path rendered: %s", s)
		}
	}

	if sec.FilePath() != "/run/"+marker || (Secret{}).FilePath() != "" || (Secret{}).IsSet() {
		t.Fatal("accessors")
	}
}

// S2: overlapping bindings, including wildcards. An SMTP listener on "::" takes no
// IPv4 (receive's listenNetwork), so both wildcards go together.
func TestOverlappingListenerBindings(t *testing.T) {
	conflicts := []string{
		`["0.0.0.0", "127.0.0.1"]`,
		`["::", "::1"]`,
		`["127.0.0.1", "::ffff:127.0.0.1"]`,
	}

	for _, addrs := range conflicts {
		_, diags := compileString(validWith(t, `["127.0.0.1", "::1"]`, addrs))
		if !hasDiag(diags, CodeConflict, "smtpd.addresses/1") {
			t.Errorf("%s: no conflict: %v", addrs, diags)
		}
	}

	for _, addrs := range []string{`["127.0.0.1", "::1"]`, `["0.0.0.0", "::1"]`, `["0.0.0.0", "::"]`, `["::", "127.0.0.1"]`, `["127.0.0.1", "127.0.0.2"]`} {
		if _, diags := compileString(validWith(t, `["127.0.0.1", "::1"]`, addrs)); hasDiag(diags, CodeConflict, "smtpd.addresses/1") {
			t.Errorf("%s: %v", addrs, diags)
		}
	}
}

// S3 and S5: listener and postmaster values inherited from the instance or
// the top level are effective and shown with their origin.
func TestInheritedValues(t *testing.T) {
	src := validWith(t, "        smtpd.max_connections: 20\n", "")
	src = strings.Replace(src, "    core.hostname:", "    smtpd.max_connections: 50\n    core.hostname:", 1)
	g := mustCompile(t, src)

	in := g.model.Instances["mx.Kunde.example"]
	if in.Listeners["test"].MaxConnections != 50 || in.Postmaster != "postmaster@example.test" {
		t.Fatalf("not inherited: %+v %q", in.Listeners["test"], in.Postmaster)
	}

	if g.View("receive").Instances["mx.Kunde.example"].Postmaster == "" {
		t.Fatal("receive view lacks the effective postmaster")
	}

	out := showText(t, g, ShowOptions{Provenance: true})
	for _, want := range []string{
		"core.instances/mx.Kunde.example/core.postmaster = \"postmaster@example.test\"  # reload next_session, inherited from core.postmaster test.yaml:2:18",
		"smtpd.listeners/test/smtpd.max_connections = 50  # reload next_session, inherited from smtpd.max_connections test.yaml:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// S4: keys that do not look like names are not echoed.
func TestOddKeysAreNotEchoed(t *testing.T) {
	for _, src := range []string{
		validWith(t, "    queue.retry:\n      queue.initial_interval: \"1m\"", "    queue.retry: {queue.max_age:"+marker+"}"),
		"logging.x" + strings.Repeat("y", 80) + ": 1\n",
		"core.instances:\n  \"bad\\u0007name\": {}\n",
	} {
		_, diags := compileString(src)

		var b bytes.Buffer

		_ = diags.WriteText(&b)
		if strings.Contains(b.String(), marker) || strings.Contains(b.String(), "yyyyyyyy") || strings.Contains(b.String(), "\a") {
			t.Errorf("key echoed: %s", b.String())
		}

		if !strings.Contains(b.String(), placeholderKey) {
			t.Errorf("no placeholder: %s", b.String())
		}
	}
}

// S6: next hop forms.
func TestNextHopForms(t *testing.T) {
	good := []string{"mx.example.test:25", "192.0.2.1:25", "[2001:db8::1]:2525", "unix:/run/x.sock", "h:65535"}
	bad := []string{
		"host:+25", "host:025", "host:0", "host:65536", "[::1%eth0]:25", "[1.2.3.4]:25", "[::ffff:1.2.3.4]:25",
		"999.1.1.1:25", "1.2.3:25", "host", ":25", "unix:rel", "unix:/a/../b", "host:25:26", "2001:db8::1:25",
	}

	for _, h := range good {
		if !validNextHop(h) {
			t.Errorf("%q refused", h)
		}
	}

	for _, h := range bad {
		if validNextHop(h) {
			t.Errorf("%q accepted", h)
		}
	}
}

// S7: duration bounds.
func TestDurationBounds(t *testing.T) {
	cases := map[string]Code{
		`queue.initial_interval: "500ms"`: CodeOutOfRange,
		`queue.initial_interval: "25h"`:   CodeOutOfRange,
		`queue.initial_interval: "1s"`:    "",
	}

	for repl, code := range cases {
		_, diags := compileString(validWith(t, `queue.initial_interval: "1m"`, repl))

		switch {
		case code == "" && diags.HasErrors():
			t.Errorf("%s: %v", repl, diags)
		case code != "" && !hasDiag(diags, code, "queue.initial_interval"):
			t.Errorf("%s: %v", repl, diags)
		}
	}

	if _, diags := compileString(validWith(t, `queue.initial_interval: "1m"`, `queue.initial_interval: "25h"`)); !strings.Contains(diags[0].Expected, "1s to 24h0m0s") {
		t.Errorf("expected text: %v", diags)
	}
}

// S8: JSON values are typed.
func TestJSONValuesAreTyped(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	var b bytes.Buffer
	if err := WriteJSON(&b, g, nil, ShowOptions{}, true); err != nil {
		t.Fatal(err)
	}

	var out struct {
		Values []struct {
			Path  []string `json:"path"`
			Value any      `json:"value"`
		} `json:"values"`
	}

	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"smtpd.port":             float64(2525),
		"smtp.final_delivery":    true,
		"core.hostname":          "mx.example.test",
		"smtpd.addresses":        []any{"127.0.0.1", "::1"},
		"queue.initial_interval": "1m0s",
	}

	for _, v := range out.Values {
		key := v.Path[len(v.Path)-1]
		if w, ok := want[key]; ok {
			if fmt.Sprint(w) != fmt.Sprint(v.Value) || fmt.Sprintf("%T", w) != fmt.Sprintf("%T", v.Value) {
				t.Errorf("%s: %#v, want %#v", key, v.Value, w)
			}

			delete(want, key)
		}
	}

	if len(want) > 0 {
		t.Errorf("missing values %v", want)
	}
}

// S9: an unknown role panics instead of returning an empty view.
func TestUnknownRolePanics(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()

	_ = g.View("receiver")
}

func TestNestedModuleEdgeCases(t *testing.T) {
	if _, diags := compileString(validWith(t, "logging.format: json", "logging:")); !hasDiag(diags, CodeWrongType, "logging") {
		t.Errorf("null nested module: %v", diags)
	}

	if _, diags := compileString(validWith(t, "logging.format: json", "logging: 5")); !hasDiag(diags, CodeWrongType, "logging") {
		t.Errorf("scalar nested module: %v", diags)
	}

	src := readFixture(t, "valid-nested.yaml")
	src = strings.Replace(src, "core:\n", "core:\n  patch:\n    - core: {op: replace, path: [logging.format], value: text}\n", 1)

	if g, diags := compileString(src); g == nil || g.model.LogFormat != "text" {
		t.Errorf("nested loader key: %v", diags)
	}
}

func TestListIndexesSortNumerically(t *testing.T) {
	var domains strings.Builder
	for i := range 12 {
		fmt.Fprintf(&domains, "      - smtpd.domain: \"d%d.example.test\"\n        smtpd.route_ref: mailbox\n", i)
	}

	src := validWith(t, "      - smtpd.domain: \"example.test\"\n", domains.String()+"      - smtpd.domain: \"example.test\"\n")
	out := showText(t, mustCompile(t, src), ShowOptions{})

	if strings.Index(out, "inbound_domains/2/") > strings.Index(out, "inbound_domains/10/") {
		t.Fatal("index 10 sorted before 2")
	}
}

func TestNonLoopbackListenerWarns(t *testing.T) {
	g, diags := compileString(validWith(t, `["127.0.0.1", "::1"]`, `["192.0.2.25"]`))
	if g == nil || diags.HasErrors() || !hasDiag(diags, CodeListenerNotRestricted, "smtpd.addresses/0") || diags[0].Level != LevelWarning {
		t.Fatalf("diagnostics %v", diags)
	}
}

// TestPublicTLSListenerQuiet: a listener reachable from other hosts with
// TLS draws no warning, the unspecified address included.
func TestPublicTLSListenerQuiet(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"c.pem", "k.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	src := validWith(t, `["127.0.0.1", "::1"]`, `["0.0.0.0"]`)
	src = strings.Replace(src, "        smtpd.addresses: [\"0.0.0.0\"]\n", "        smtpd.addresses: [\"0.0.0.0\"]\n        smtpd.tls_mode: starttls\n        smtpd.tls_profile_ref: default\n", 1)
	src = strings.Replace(src, "logging.format: json", "logging.format: json\ntls.profiles: {default: {tls.certificates: [{tls.chain: \"${file:"+dir+"/c.pem}\", tls.private_key: \"${file:"+dir+"/k.pem}\"}]}}", 1)

	g, diags := compileString(src)
	if g == nil || hasDiag(diags, CodeListenerNotRestricted, "smtpd.addresses/0") {
		t.Fatalf("diagnostics %v", diags)
	}
}

// TestSubmissionPorts: the two submission ports have one TLS mode each (RFC 8314
// §3.3).
func TestSubmissionPorts(t *testing.T) {
	for port, modes := range map[int64]map[string]bool{465: {"implicit": true, "starttls_required": false}, 587: {"implicit": false, "starttls_required": true}, 2525: {"implicit": true, "starttls_required": true}} {
		for mode, want := range modes {
			ok := true

			validateListenerTLS(Listener{Protocol: "submission", Port: port, TLSMode: mode}, Path{}, nil, func(_ Code, p Path, _ string, _ ...Source) {
				ok = ok && !strings.HasSuffix(p.String(), "smtpd.tls_mode")
			})

			if ok != want {
				t.Errorf("port %d with %s: accepted %t", port, mode, ok)
			}
		}
	}
}

// TestCappedWarnings: findings left out make a configuration invalid only when one of
// them is an error.
func TestCappedWarnings(t *testing.T) {
	var ds Diagnostics
	for i := range MaxDiagnostics + 5 {
		ds = append(ds, Diagnostic{Level: LevelWarning, Code: CodeConflict, Path: Path{fmt.Sprintf("a%03d", i)}})
	}

	if out := ds.sorted(false); out.HasErrors() || len(out) != MaxDiagnostics+1 {
		t.Errorf("warnings alone: %v", out[MaxDiagnostics:])
	}

	ds[MaxDiagnostics+2].Level = LevelError
	if out := ds.sorted(false); !out.HasErrors() {
		t.Error("an error among them is lost")
	}
}

// TestPatchedSecret: a protected file is checked however its reference got into the
// configuration.
func TestPatchedSecret(t *testing.T) {
	src := readFixture(t, "valid.yaml") + `
tls.profiles:
  p: {tls.certificates: [{tls.chain: "${file:` + filepath.Join(t.TempDir(), "none") + `}", tls.private_key: "${file:/nonexistent/key}"}]}
`
	if _, diags := compileString(src); !hasDiag(diags, CodeFileRefMissing, "tls.private_key") {
		t.Fatalf("in the file: %v", diags)
	}

	patched := strings.Replace(src, "/nonexistent/key", os.Args[0], 1) + `core.patch:
  - {core.op: replace, core.path: [tls.profiles, p, tls.certificates, 0, tls.private_key], core.value: "${file:/nonexistent/key}"}
`
	if _, diags := compileString(patched); !hasDiag(diags, CodeFileRefMissing, "tls.private_key") {
		t.Errorf("by a patch: %v", diags)
	}
}

// TestDeliveryBounds: bounds that contradict each other are refused before they reach
// a role, and the hold digest takes the global address.
func TestDeliveryBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		add, path string
	}{
		"per hop":   {"    queue.concurrency: {queue.max_active_deliveries: 30, queue.max_per_next_hop: 31}\n", "queue.concurrency"},
		"total":     {"    queue.concurrency: {queue.max_active_deliveries: 5}\n", ""},
		"probes":    {"    queue.concurrency: {queue.max_active_deliveries: 5}\n    smtp.target_outage: {smtp.max_probes: 6}\n", "smtp.max_probes"},
		"reserve":   {"    smtp.timeouts: {smtp.attempt: 1795s}\n", "smtp.attempt"},
		"no digest": {"    queue.hold_notify_by_mail_enabled: true\n", "core.postmaster"},
	} {
		src := validWith(t, "    core.hostname:", tc.add+"    core.hostname:")
		src = regexp.MustCompile(`(?m)^ *core.postmaster:.*\n`).ReplaceAllString(src, "")

		if _, diags := compileString(src); (tc.path != "" || diags.HasErrors()) && !hasDiag(diags, CodeConflict, tc.path) && !hasDiag(diags, CodeRequired, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}

		if name == "no digest" {
			if _, diags := compileString("core.postmaster: pm@example.test\n" + src); diags.HasErrors() {
				t.Errorf("a global address: %v", diags)
			}
		}
	}
}

// TestDualStackBindings: "::" of a socket that takes both families conflicts with an
// IPv4 address, that of an SMTP listener does not.
func TestDualStackBindings(t *testing.T) {
	v4, any6 := netip.MustParseAddr("192.0.2.1"), netip.IPv6Unspecified()

	for want, pair := range map[bool][2]binding{true: {{addr: any6, dual: true}, {addr: v4}}, false: {{addr: any6}, {addr: v4, dual: true}}} {
		if pair[0].overlaps(pair[1]) != want || pair[1].overlaps(pair[0]) != want {
			t.Errorf("%+v: %t", pair, !want)
		}
	}
}
