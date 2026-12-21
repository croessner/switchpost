package config

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// tree writes files below a temporary directory and returns the path of
// main.yaml.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return filepath.Join(dir, "main.yaml")
}

func compileTree(t *testing.T, files map[string]string, env string) (*Generation, Diagnostics) {
	t.Helper()

	return Compile(Options{Path: tree(t, files), Getenv: func(k string) string {
		if k == EnvVariable {
			return env
		}

		return ""
	}})
}

// base is a valid configuration without logging.format, so layers can
// set it.
func base(t *testing.T) string {
	t.Helper()

	return strings.Replace(readFixture(t, "valid.yaml"), "logging.format: json\n", "", 1)
}

func value(t *testing.T, g *Generation, key string) Leaf {
	t.Helper()

	for _, l := range g.Leaves("") {
		if l.Path.String() == key {
			return l
		}
	}

	t.Fatalf("no value %s", key)

	return Leaf{}
}

func TestIncludeOrderAndProvenance(t *testing.T) {
	g, diags := compileTree(t, map[string]string{
		"main.yaml": `core.env_ref: nord
core.includes:
  core.required: [conf.d/basis.yaml]
  core.optional: [absent.yaml, lokal.yaml]
  core.env:
    nord:
      core.required: ["sites/nord.yaml"]
    sued:
      core.required: ["sites/sued.yaml"]
logging.level: warn
`,
		"conf.d/basis.yaml":  "core.includes: {core.required: [common.yaml]}\nlogging.format: text\n",
		"conf.d/common.yaml": base(t) + "logging.level: debug\n",
		"lokal.yaml":         "logging.format: json\n",
		"sites/nord.yaml":    "logging.format: text\n",
		"sites/sued.yaml":    "logging: {format: ]\n", // never read
	}, "")
	if g == nil {
		t.Fatalf("compile: %v", diags)
	}

	if g.model.LogFormat != "text" || g.model.LogLevel != "warn" {
		t.Fatalf("model %q %q", g.model.LogFormat, g.model.LogLevel)
	}

	want := []string{"main.yaml", "conf.d/basis.yaml", "conf.d/common.yaml", "lokal.yaml", "sites/nord.yaml"}
	if !slices.Equal(g.Files(), want) {
		t.Fatalf("files %v", g.Files())
	}

	l := value(t, g, "logging.format")
	if l.Source.File != "sites/nord.yaml" || l.Source.Via != "main.yaml" || len(l.Displaced) != 2 ||
		l.Displaced[0].File != "conf.d/basis.yaml" || l.Displaced[0].Via != "main.yaml" || l.Displaced[1].File != "lokal.yaml" {
		t.Fatalf("provenance %+v", l)
	}

	if s := value(t, g, "core.instances/mx.Kunde.example/core.hostname").Source; s.Via != "main.yaml > conf.d/basis.yaml" {
		t.Fatalf("nested chain %+v", s)
	}

	out := showText(t, g, ShowOptions{Provenance: true, Prefix: Path{"logging.format"}})
	if !strings.Contains(out, `logging.format = "text"  # reload `) ||
		!strings.Contains(out, "file sites/nord.yaml:1:17 (via main.yaml), replaces conf.d/basis.yaml:2:17 (via main.yaml), replaces lokal.yaml:1:17 (via main.yaml)") {
		t.Fatalf("show:\n%s", out)
	}
}

func TestUndeclaredEnvironment(t *testing.T) {
	files := map[string]string{
		"main.yaml": base(t) + "core.includes: {core.env: {nord: {core.required: []}}}\n",
	}

	// The variable names an undeclared environment while files declare
	// others: the intended layer would be missing.
	if g, diags := compileTree(t, files, "west"); g != nil || !hasDiag(diags, CodeUnknownEnvironment, "core.env_ref") ||
		!strings.Contains(diags[0].Expected, EnvVariable) {
		t.Fatalf("variable: %v", diags)
	}

	// Without any declared environment the variable is only noted.
	g, diags := compileTree(t, map[string]string{"main.yaml": base(t)}, "west")
	if g == nil || len(diags) != 1 || diags[0].Level != LevelWarning || !strings.Contains(diags[0].Expected, EnvVariable) {
		t.Fatalf("single file: %v", diags)
	}

	if _, diags := compileTree(t, files, "a/b"); !hasDiag(diags, CodeInvalidValue, "core.env_ref") {
		t.Fatalf("bad variable: %v", diags)
	}
}

func TestEnvironmentSelection(t *testing.T) {
	files := map[string]string{
		"main.yaml": base(t) + `core.includes:
  core.env:
    nord: {core.required: [nord.yaml]}
    sued: {core.required: [sued.yaml]}
`,
		"nord.yaml": "logging.format: text\n",
		"sued.yaml": "logging.format: json\n",
	}

	for env, want := range map[string]string{"nord": "text", "sued": "json", "": "text"} {
		g, diags := compileTree(t, files, env)
		if g == nil {
			t.Fatalf("%q: %v", env, diags)
		}

		if env != "" && g.model.LogFormat != want {
			t.Errorf("%q: format %q", env, g.model.LogFormat)
		}

		if env == "" && slices.Contains(g.Files(), "nord.yaml") {
			t.Errorf("no environment selected, but nord.yaml read")
		}
	}

	// The main file's selector wins over the variable.
	files["main.yaml"] += "core.env_ref: sued\n"
	if g, _ := compileTree(t, files, "nord"); g == nil || g.model.LogFormat != "json" {
		t.Fatal("selector did not win")
	}
}

func TestIncludeFailures(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		code  Code
		file  string
	}{
		{"missing required", map[string]string{"main.yaml": "core.includes: {core.required: [a.yaml]}\n"}, CodeIncludeMissing, "main.yaml"},
		{"cycle", map[string]string{
			"main.yaml":  "core.includes: {core.required: [a.yaml]}\n",
			"a.yaml":     "core.includes: {core.required: [sub/b.yaml]}\n",
			"sub/b.yaml": "core.includes: {core.required: [../a.yaml]}\n",
		}, CodeIncludeCycle, "sub/b.yaml"},
		{"self", map[string]string{"main.yaml": "core.includes: {core.required: [main.yaml]}\n"}, CodeIncludeCycle, "main.yaml"},
		{"repeated", map[string]string{
			"main.yaml": "core.includes: {core.required: [a.yaml, b.yaml]}\n",
			"a.yaml":    "logging.format: text\n",
			"b.yaml":    "core.includes: {core.required: [a.yaml]}\n",
		}, CodeIncludeRepeated, "b.yaml"},
		{"invalid include", map[string]string{
			"main.yaml": "core.includes: {core.optional: [a.yaml]}\n",
			"a.yaml":    "logging.format: [\n",
		}, "", "a.yaml"},
		{"selector outside main", map[string]string{
			"main.yaml": "core.includes: {core.required: [a.yaml]}\n",
			"a.yaml":    "core.env_ref: nord\n",
		}, CodeSelectorNotInMain, "a.yaml"},
		{"directory", map[string]string{
			"main.yaml": "core.includes: {core.required: [d]}\n",
			"d/x.yaml":  "",
		}, CodeFileRefNotRegular, "main.yaml"},
		{"empty entry", map[string]string{"main.yaml": "core.includes: {core.required: [\"\"]}\n"}, CodeInvalidValue, "main.yaml"},
		{"unknown key in include", map[string]string{
			"main.yaml": "core.includes: {core.required: [a.yaml]}\n",
			"a.yaml":    "logging.colour: red\n",
		}, CodeUnknownField, "a.yaml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, diags := compileTree(t, tc.files, "")
			if g != nil {
				t.Fatal("compiled")
			}

			for _, d := range diags {
				if (tc.code == "" || d.Code == tc.code) && d.Source.File == tc.file {
					return
				}
			}

			t.Fatalf("want %s in %s, got %v", tc.code, tc.file, diags)
		})
	}
}

func TestIncludeLimits(t *testing.T) {
	deep := map[string]string{}

	for i := range MaxIncludeDepth + 1 {
		name := "main.yaml"
		if i > 0 {
			name = "f" + string(rune('a'+i)) + ".yaml"
		}

		deep[name] = "core.includes: {core.required: [f" + string(rune('a'+i+1)) + ".yaml]}\n"
	}

	deep["f"+string(rune('a'+MaxIncludeDepth+1))+".yaml"] = ""
	if _, diags := compileTree(t, deep, ""); !hasDiag(diags, CodeIncludeDepth, "core.required/0") ||
		!strings.HasPrefix(diags[0].Source.String(), "fi.yaml:") {
		t.Fatalf("depth: %v", diags)
	}

	// Exactly MaxIncludeDepth nested levels are allowed.
	deep["fi.yaml"] = base(t)
	if g, diags := compileTree(t, deep, ""); g == nil || len(g.Files()) != MaxIncludeDepth+1 {
		t.Fatalf("boundary: %v", diags)
	}

	many := map[string]string{}

	var list []string

	for i := range MaxFiles {
		name := "f" + strings.Repeat("x", i%3) + string(rune('0'+i/10)) + string(rune('0'+i%10)) + ".yaml"
		many[name] = ""
		list = append(list, name)
	}

	many["main.yaml"] = "core.includes: {core.required: [" + strings.Join(list, ", ") + "]}\n"
	if _, diags := compileTree(t, many, ""); !hasDiag(diags, CodeIncludeCount, "core.required/63") {
		t.Fatalf("count: %v", diags)
	}
}

func TestIncludeSymlinkCycle(t *testing.T) {
	main := tree(t, map[string]string{
		"main.yaml": "core.includes: {core.required: [link.yaml]}\n",
		"a.yaml":    "core.includes: {core.required: [main.yaml]}\n",
	})
	if err := os.Symlink(filepath.Join(filepath.Dir(main), "a.yaml"), filepath.Join(filepath.Dir(main), "link.yaml")); err != nil {
		t.Skip(err)
	}

	if _, diags := Compile(Options{Getenv: noEnv, Path: main}); !hasDiag(diags, CodeIncludeCycle, "core.required/0") {
		t.Fatalf("%v", diags)
	}
}

// Diagnostics of included files name the file and chain, and never the
// main file's directory.
func TestIncludeDiagnosticsArePortable(t *testing.T) {
	main := tree(t, map[string]string{
		"main.yaml":  "core.includes: {core.required: [sub/a.yaml]}\n",
		"sub/a.yaml": "logging.format: xml\n",
	})

	_, diags := Compile(Options{Getenv: noEnv, Path: main})

	var b bytes.Buffer

	_ = diags.WriteText(&b)
	if strings.Contains(b.String(), filepath.Dir(main)) || !strings.Contains(b.String(), "sub/a.yaml:1:17 (via main.yaml)") {
		t.Fatalf("%s", b.String())
	}
}

// Every file is value-checked on its own, so an invalid value cannot hide
// behind a later layer (or depend on the selected environment).
func TestDisplacedLayersAreChecked(t *testing.T) {
	cases := map[string]Code{
		"logging.format: [1, 2]":                                          CodeWrongType,
		"logging.format: xml":                                             CodeInvalidValue,
		`logging.format: "${env:FOO}"`:                                    CodeUnsupportedSubst,
		"logging.format: {bogus.key: " + marker + "}":                     CodeWrongType,
		"logging.format: ~":                                               CodeNullNotAllowed,
		"core.instances: {x: {queue.retry: {queue.initial_interval: 5}}}": CodeQuoteValue,
	}

	for body, code := range cases {
		_, diags := compileTree(t, map[string]string{
			"main.yaml": base(t) + "core.includes: {core.required: [a.yaml]}\nlogging.format: text\n",
			"a.yaml":    body + "\n",
		}, "")

		found := false

		for _, d := range diags {
			found = found || (d.Code == code && d.Source.File == "a.yaml")
		}

		var b bytes.Buffer

		_ = diags.WriteText(&b)
		if !found || strings.Contains(b.String(), marker) {
			t.Errorf("%s: %s", body, b.String())
		}
	}

	// Required fields apply to the merged result only.
	if g, diags := compileTree(t, map[string]string{
		"main.yaml": base(t) + "core.includes: {core.required: [a.yaml]}\n",
		"a.yaml":    "logging.format: text\n",
	}, ""); g == nil {
		t.Fatalf("partial layer refused: %v", diags)
	}
}

func TestHardLinkedIncludeIsRepeated(t *testing.T) {
	main := tree(t, map[string]string{
		"main.yaml": base(t) + "core.includes: {core.required: [a.yaml, hard.yaml]}\n",
		"a.yaml":    "logging.format: text\n",
	})
	dir := filepath.Dir(main)

	if err := os.Link(filepath.Join(dir, "a.yaml"), filepath.Join(dir, "hard.yaml")); err != nil {
		t.Skip(err)
	}

	if _, diags := Compile(Options{Getenv: noEnv, Path: main}); !hasDiag(diags, CodeIncludeRepeated, "core.required/1") || diags[0].Related[0].File != "a.yaml" {
		t.Fatalf("%v", diags)
	}
}

func TestEnvironmentNames(t *testing.T) {
	_, diags := compileTree(t, map[string]string{
		"main.yaml": base(t) + "core.includes: {core.env: {\"we ird\": {core.required: []}}}\n",
	}, "")
	if !hasDiag(diags, CodeInvalidValue, "core.env/"+placeholderKey) {
		t.Fatalf("%v", diags)
	}

	// A broken include list is reported once, without a follow-up about
	// the selected environment.
	_, diags = compileTree(t, map[string]string{
		"main.yaml": base(t) + "core.env_ref: nord\ncore.includes: {core.env: 5}\n",
	}, "")
	if len(diags) != 1 || diags[0].Code != CodeWrongType {
		t.Fatalf("%v", diags)
	}
}

func TestRequiredFieldNamesEveryLayer(t *testing.T) {
	_, diags := compileTree(t, map[string]string{
		"main.yaml": strings.Replace(base(t), "core.instances:\n", "core.instances:\n  x:\n    smtp.ehlo_name: \"x.example.test\"\n", 1) +
			"core.includes: {core.required: [a.yaml]}\n",
		"a.yaml": "core.instances:\n  x:\n    smtp.ehlo_name: \"y.example.test\"\n",
	}, "")

	for _, d := range diags {
		if d.Code == CodeRequired && d.Path.String() == "core.instances/x/core.hostname" {
			if d.Source.File != "main.yaml" || len(d.Related) != 1 || d.Related[0].File != "a.yaml" {
				t.Fatalf("%v", d)
			}

			return
		}
	}

	t.Fatalf("no required diagnostic: %v", diags)
}

// Maps merge key by key, so an empty map in one layer is no error; the
// merged map still has to meet its minimum.
func TestEmptyMapOverlay(t *testing.T) {
	for _, overlay := range []string{
		"core.instances: {}\n",
		"core.instances: {\"mx.Kunde.example\": {smtpd.listeners: {}}}\n",
	} {
		for _, order := range []bool{false, true} {
			files := map[string]string{
				"main.yaml": overlay + "core.includes: {core.required: [a.yaml]}\n",
				"a.yaml":    base(t),
			}
			if order {
				files = map[string]string{
					"main.yaml": base(t) + "core.includes: {core.required: [a.yaml]}\n",
					"a.yaml":    overlay,
				}
			}

			if g, diags := compileTree(t, files, ""); g == nil {
				t.Errorf("%q order %v: %v", overlay, order, diags)
			}
		}
	}

	if _, diags := compileTree(t, map[string]string{"main.yaml": "core.postmaster: \"p@example.test\"\ncore.instances: {}\n"}, ""); !hasDiag(diags, CodeEmptyList, "core.instances") {
		t.Fatalf("merged minimum: %v", diags)
	}
}
