package config

import (
	"bytes"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

func TestPatchOrderAndProvenance(t *testing.T) {
	g, diags := compileTree(t, map[string]string{
		"main.yaml": base(t) + `logging.format: text
core.includes: {core.required: [a.yaml]}
core.patch:
  - core.op: replace
    core.path: [logging.format]
    core.value: json
`,
		"a.yaml": `core.patch:
  - {core.op: replace, core.path: [logging.format], core.value: text}
  - core.op: replace
    core.path: [core.instances, mx.Kunde.example, queue.retry]
    core.value:
      queue: {initial_interval: "2m"}
`,
	}, "")
	if g == nil {
		t.Fatalf("compile: %v", diags)
	}

	if g.model.LogFormat != "json" || g.model.Instances["mx.Kunde.example"].Retry.InitialInterval.Std().String() != "2m0s" {
		t.Fatalf("model %q %+v", g.model.LogFormat, g.model.Instances["mx.Kunde.example"].Retry)
	}

	l := value(t, g, "logging.format")
	if l.Origin != "patch core.patch/0 replace" || l.Source.File != "main.yaml" || len(l.Displaced) != 2 ||
		l.Displaced[0].File != "main.yaml" || l.Displaced[1].File != "a.yaml" {
		t.Fatalf("provenance %+v", l)
	}

	out := showText(t, g, ShowOptions{Provenance: true, Prefix: Path{"logging.format"}})
	if !strings.Contains(out, "patch core.patch/0 replace main.yaml:") || !strings.Contains(out, "replaces a.yaml:2:") {
		t.Fatalf("show:\n%s", out)
	}
}

func TestPatchOperations(t *testing.T) {
	ok := map[string]func(*Generation) bool{
		"add route": func(g *Generation) bool { _, ok := g.model.Routes["extra"]; return ok },
		"remove domain": func(g *Generation) bool {
			return len(g.model.Instances["mx.Kunde.example"].InboundDomains) == 1
		},
		"replace list element": func(g *Generation) bool {
			return g.model.Instances["mx.Kunde.example"].Listeners["test"].Addresses[1] == "127.0.0.2"
		},
		"remove field with default": func(g *Generation) bool { return g.model.Instances["mx.Kunde.example"].MaxConnections == 100 },
	}
	ops := map[string]string{
		"add route":                 `{core.op: add, core.path: [routing.routes, extra], core.value: {routing.transport: smtp, smtp.next_hop: "mx.example.test:25"}}`,
		"remove domain":             `{core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, 1]}`,
		"replace list element":      `{core.op: replace, core.path: [core.instances, mx.Kunde.example, smtpd.listeners, test, smtpd.addresses, 1], core.value: "127.0.0.2"}`,
		"remove field with default": `{core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.max_connections]}`,
	}

	src := strings.Replace(base(t), "    core.hostname:", "    smtpd.max_connections: 300\n    core.hostname:", 1)

	for name, op := range ops {
		g, diags := compileString(src + "core.patch:\n  - " + op + "\n")
		if g == nil || !ok[name](g) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

func TestPatchFailures(t *testing.T) {
	cases := []struct {
		name, op string
		code     Code
		path     string
	}{
		{"add existing", `{core.op: add, core.path: [routing.routes, mailbox], core.value: {routing.transport: lmtp, smtp.next_hop: "unix:/x"}}`, CodePatchTargetExists, "routing.routes/mailbox"},
		{"replace missing", `{core.op: replace, core.path: [routing.routes, absent, routing.transport], core.value: smtp}`, CodePatchTargetMissing, "routing.routes/absent/routing.transport"},
		{"remove missing", `{core.op: remove, core.path: [logging.level]}`, CodePatchTargetMissing, "logging.level"},
		{"remove out of range", `{core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, 7]}`, CodePatchTargetMissing, "smtpd.inbound_domains/7"},
		{"add to list", `{core.op: add, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, 2], core.value: {smtpd.domain: x.example.test, smtpd.route_ref: mailbox}}`, CodeInvalidValue, "core.patch/0/core.op"},
		{"no op", `{core.path: [logging.format], core.value: json}`, CodeRequired, "core.patch/0/core.op"},
		{"mixed spelling", `{core.op: replace, core: {path: [logging.format]}, core.value: json}`, CodeMixedSpelling, "core.patch/0/core"},
		{"null list", `{}`, CodeWrongType, "core.patch"},
		{"index shifts", "{core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, 0]}\n  - {core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, 1]}", CodePatchTargetMissing, "smtpd.inbound_domains/1"},
		{"bad op", `{core.op: move, core.path: [logging.format], core.value: json}`, CodeInvalidValue, "core.patch/0/core.op"},
		{"unknown segment", `{core.op: replace, core.path: [logging.colour], core.value: red}`, CodeUnknownReference, "core.patch/0/core.path/0"},
		{"loader key target", `{core.op: replace, core.path: [core.includes], core.value: {}}`, CodeUnknownReference, "core.patch/0/core.path/0"},
		{"index into map", `{core.op: replace, core.path: [core.instances, mx.Kunde.example, smtpd.inbound_domains, x], core.value: {}}`, CodeUnknownReference, "core.patch/0/core.path/3"},
		{"path too long", `{core.op: replace, core.path: [logging.format, x], core.value: json}`, CodeUnknownReference, "core.patch/0/core.path/1"},
		{"empty path", `{core.op: replace, core.path: [], core.value: json}`, CodeWrongType, "core.patch/0/core.path"},
		{"value for remove", `{core.op: remove, core.path: [logging.format], core.value: json}`, CodeInvalidValue, "core.patch/0/core.value"},
		{"no value", `{core.op: replace, core.path: [logging.format]}`, CodeRequired, "core.patch/0/core.value"},
		{"invalid value", `{core.op: replace, core.path: [logging.format], core.value: xml}`, CodeInvalidValue, "logging.format"},
		{"null value", `{core.op: replace, core.path: [logging.format], core.value: ~}`, CodeNullNotAllowed, "logging.format"},
		{"unknown field", `{core.op: replace, core.path: [logging.format], core.value: json, core.note: x}`, CodeUnknownField, "core.patch/0/core.note"},
		{"remove required", `{core.op: remove, core.path: [core.instances, mx.Kunde.example, core.hostname]}`, CodeRequired, "mx.Kunde.example/core.hostname"},
		{"dangling reference", `{core.op: remove, core.path: [routing.routes, mailbox]}`, CodeUnknownReference, "smtpd.route_ref"},
	}

	for _, tc := range cases {
		list := "core.patch:\n  - " + tc.op + "\n"
		if tc.op == "{}" {
			list = "core.patch:\n"
		}

		_, diags := compileString(base(t) + "logging.format: text\n" + list)
		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: want %s at %s, got %v", tc.name, tc.code, tc.path, diags)
		}
	}
}

// A patch value is checked like any other value, with the patch file's
// position, and an invalid value is an error even where a later
// operation would replace it.
func TestPatchValueChecks(t *testing.T) {
	_, diags := compileTree(t, map[string]string{
		"main.yaml": base(t) + "logging.format: text\ncore.includes: {core.required: [a.yaml]}\n" +
			"core.patch: [{core.op: replace, core.path: [logging.format], core.value: json}]\n",
		"a.yaml": "core.patch:\n  - {core.op: replace, core.path: [logging.format], core.value: {x: " + marker + "}}\n",
	}, "")

	var b bytes.Buffer

	_ = diags.WriteText(&b)
	if !hasDiag(diags, CodeWrongType, "logging.format") || !strings.Contains(b.String(), "a.yaml:2:") || strings.Contains(b.String(), marker) {
		t.Fatalf("%s", b.String())
	}
}

func TestPatchLimit(t *testing.T) {
	var b strings.Builder

	b.WriteString(base(t) + "core.patch:\n")

	for range MaxPatches + 1 {
		b.WriteString("  - {core.op: replace, core.path: [core.postmaster], core.value: \"p@example.test\"}\n")
	}

	if _, diags := compileBytes("test.yaml", []byte(b.String()), Options{Getenv: noEnv, Limits: yamlsrc.Limits{MaxNodes: 1 << 20}}); !hasDiag(diags, CodeTooManyPatches, "core.patch/1024") {
		t.Fatalf("%v", diags[:min(len(diags), 3)])
	}
}

// Removed, element-replaced and subtree-replaced values still name the
// positions they displaced.
func TestPatchProvenanceCases(t *testing.T) {
	src := strings.Replace(base(t), "    core.hostname:", "    smtpd.max_connections: 300\n    core.hostname:", 1) + `core.patch:
  - {core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.max_connections]}
  - {core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.listeners, test, smtpd.max_connections]}
  - {core.op: replace, core.path: [core.instances, mx.Kunde.example, smtpd.listeners, test, smtpd.addresses, 1], core.value: "127.0.0.9"}
  - {core.op: replace, core.path: [core.instances, mx.Kunde.example, queue.store], core.value: {queue.type: file, queue.directory: /var/spool/sp-test/q}}
`
	g := mustCompile(t, src)
	in := "core.instances/mx.Kunde.example/"

	for key, want := range map[string]string{
		in + "smtpd.max_connections":                      "default, removed by patch core.patch/0 at test.yaml:",
		in + "smtpd.listeners/test/smtpd.max_connections": "inherited from smtpd.max_connections, removed by patch core.patch/1 at test.yaml:",
		in + "smtpd.listeners/test/smtpd.addresses":       "patch core.patch/2 replace",
		in + "queue.store/queue.directory":                "patch core.patch/3 replace",
	} {
		l := value(t, g, key)
		if !strings.HasPrefix(l.Origin, want) || len(l.Displaced) == 0 {
			t.Errorf("%s: %q %v", key, l.Origin, l.Displaced)
		}
	}
}

func TestListPatchNamesPatchPosition(t *testing.T) {
	src := base(t) + `core.patch:
  - {core.op: replace, core.path: [core.instances, mx.Kunde.example, smtpd.listeners, test, smtpd.addresses, 0], core.value: "127.0.0.9"}
  - {core.op: remove, core.path: [core.instances, mx.Kunde.example, smtpd.listeners, test, smtpd.addresses, 1]}
`
	lines := strings.Count(base(t), "\n")
	l := value(t, mustCompile(t, src), "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.addresses")

	if l.Origin != "patch core.patch/1 remove" || l.Source.Line != lines+3 || len(l.Displaced) < 2 || l.Displaced[0].Line >= lines || l.Displaced[1].Line != lines+2 {
		t.Fatalf("%+v", l)
	}
}
