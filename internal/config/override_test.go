package config

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestOverridePrecedence(t *testing.T) {
	src := []byte(readFixture(t, "valid.yaml") + `core.patch:
  - {core.op: replace, core.path: [logging.format], core.value: text}
`)

	cases := []struct {
		env    map[string]string
		set    map[string]string
		want   string
		origin string
	}{
		{nil, nil, "text", "patch core.patch/0 replace"},
		{map[string]string{"SWITCHPOST_LOGGING_FORMAT": "json"}, nil, "json", "environment SWITCHPOST_LOGGING_FORMAT"},
		{map[string]string{"SWITCHPOST_LOGGING_FORMAT": ""}, nil, "text", "patch core.patch/0 replace"},
		{map[string]string{"SWITCHPOST_LOGGING_FORMAT": "json"}, map[string]string{"logging.format": "text"}, "text", "option --log-format"},
	}

	for i, tc := range cases {
		g, diags := compileBytes("test.yaml", src, Options{Getenv: envOf(tc.env), Set: tc.set})
		if g == nil {
			t.Fatalf("%d: %v", i, diags)
		}

		l := value(t, g, "logging.format")
		if g.model.LogFormat != tc.want || l.Origin != tc.origin {
			t.Errorf("%d: %q %q", i, g.model.LogFormat, l.Origin)
		}
	}

	// The display names the winner and every displaced layer.
	g, _ := compileBytes("test.yaml", src, Options{
		Getenv: envOf(map[string]string{"SWITCHPOST_LOGGING_FORMAT": "json"}),
		Set:    map[string]string{"logging.format": "text"},
	})

	out := showText(t, g, ShowOptions{Provenance: true, Prefix: Path{"logging.format"}})
	if !strings.HasSuffix(out, "\n"+`logging.format = "text"  # reload restart, option --log-format, replaces test.yaml:3:17, `+
		`replaces test.yaml:39:65, replaces environment SWITCHPOST_LOGGING_FORMAT`+"\n") {
		t.Fatalf("%s", out)
	}

	var raw, b bytes.Buffer
	if err := WriteJSON(&raw, g, nil, ShowOptions{Provenance: true}, true); err != nil {
		t.Fatal(err)
	}

	if err := json.Compact(&b, raw.Bytes()); err != nil || strings.Contains(b.String(), "{}") ||
		!strings.Contains(b.String(), `{"label":"environment SWITCHPOST_LOGGING_FORMAT"}`) {
		t.Fatalf("json %v %s", err, b.String())
	}

	// Defaults are overridable too.
	g, diags := compileString(readFixture(t, "valid.yaml"))
	if g == nil {
		t.Fatal(diags)
	}

	if g, _ := compileBytes("test.yaml", []byte(readFixture(t, "valid.yaml")), Options{Getenv: envOf(map[string]string{"SWITCHPOST_LOGGING_LEVEL": "debug"})}); g == nil || g.model.LogLevel != "debug" {
		t.Fatal("level from environment")
	}
}

func TestInvalidOverride(t *testing.T) {
	_, diags := compileBytes("test.yaml", []byte(readFixture(t, "valid.yaml")), Options{
		Getenv: envOf(map[string]string{"SWITCHPOST_LOGGING_FORMAT": marker}),
	})

	var b bytes.Buffer

	_ = diags.WriteText(&b)
	if !hasDiag(diags, CodeInvalidValue, "logging.format") || !strings.Contains(b.String(), "environment SWITCHPOST_LOGGING_FORMAT") ||
		strings.Contains(b.String(), marker) {
		t.Fatalf("%s", b.String())
	}

	_, diags = compileBytes("test.yaml", []byte(readFixture(t, "valid.yaml")), Options{Getenv: noEnv, Set: map[string]string{"logging.level": "loud"}})
	if !hasDiag(diags, CodeInvalidValue, "logging.level") || diags[0].Source.String() != "option --log-level" {
		t.Fatalf("%v", diags)
	}

	// Only permitted keys have options.
	defer func() {
		if recover() == nil {
			t.Fatal("unpermitted option accepted")
		}
	}()

	compileBytes("test.yaml", []byte(readFixture(t, "valid.yaml")), Options{Getenv: noEnv, Set: map[string]string{"core.postmaster": "x@example.test"}})
}

func TestOverrideList(t *testing.T) {
	got := Overrides()
	if len(got) != 2 || got[0] != (Override{"logging.format", "SWITCHPOST_LOGGING_FORMAT", "log-format"}) ||
		got[1] != (Override{"logging.level", "SWITCHPOST_LOGGING_LEVEL", "log-level"}) {
		t.Fatalf("%v", got)
	}
}

func TestOverrideSchemaRules(t *testing.T) {
	for _, typ := range []any{
		struct {
			S Secret `cfg:"tls.key,env,reload=restart"`
		}{},
		struct {
			N struct {
				X string `cfg:"logging.x,env,reload=restart"`
			} `cfg:"logging.n,reload=restart"`
		}{},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%T accepted", typ)
				}
			}()

			buildSpec(reflect.TypeOf(typ))
		}()
	}
}

// A value a patch removed keeps its history when an override sets it.
func TestOverrideAfterRemoval(t *testing.T) {
	src := readFixture(t, "valid.yaml") + "core.patch: [{core.op: remove, core.path: [logging.format]}]\n"

	g, diags := compileBytes("test.yaml", []byte(src), Options{Getenv: envOf(map[string]string{"SWITCHPOST_LOGGING_FORMAT": "text"})})
	if g == nil {
		t.Fatal(diags)
	}

	if l := value(t, g, "logging.format"); len(l.Displaced) != 1 || l.Displaced[0].Line != 3 {
		t.Fatalf("%+v", l)
	}
}
