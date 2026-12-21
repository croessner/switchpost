package yamlsrc

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// marker stands for a credential in a configuration line. It must never
// appear in an error.
const marker = "Zq7xSecretMarker"

func codes(errs []Error) []Code {
	out := make([]Code, 0, len(errs))
	for _, e := range errs {
		out = append(out, e.Code)
	}

	return out
}

func mustParse(t *testing.T, src string) *Node {
	t.Helper()

	root, errs := Parse([]byte(src), Limits{})
	if len(errs) > 0 {
		t.Fatalf("parse %q: %v", src, errs)
	}

	return root
}

func TestParseTreeAndPositions(t *testing.T) {
	root := mustParse(t, "core.hostname: mail.example.org\nlist:\n  - a\n  - \"b\"\nnested:\n  x: ~\n")

	if root.Kind != Mapping || len(root.Keys) != 3 {
		t.Fatalf("root %+v", root)
	}

	if k := root.Keys[0]; k.Value != "core.hostname" || k.Pos != (Pos{1, 1}) {
		t.Fatalf("key %+v", k)
	}

	if v := root.Values[0]; v.Kind != Scalar || v.Value != "mail.example.org" || !v.Plain || v.Pos != (Pos{1, 16}) {
		t.Fatalf("value %+v", v)
	}

	list := root.Values[1]
	if list.Kind != Sequence || len(list.Items) != 2 || list.Items[1].Plain || list.Items[1].Pos != (Pos{4, 5}) {
		t.Fatalf("list %+v", list)
	}

	if x := root.Values[2].Values[0]; x.Kind != Null {
		t.Fatalf("null %+v", x)
	}
}

func TestScalarStylesAndNull(t *testing.T) {
	cases := []struct {
		src   string
		kind  Kind
		plain bool
		tag   string
	}{
		{"k:\n", Null, true, "!!null"},
		{"k: ~\n", Null, true, "!!null"},
		{"k: null\n", Null, true, "!!null"},
		{"k: \"null\"\n", Scalar, false, "!!str"},
		{"k: 'x'\n", Scalar, false, "!!str"},
		{"k: |\n  x\n", Scalar, false, "!!str"},
		{"k: no\n", Scalar, true, "!!str"}, // YAML 1.2 core schema: "no" is a string
		{"k: true\n", Scalar, true, "!!bool"},
		{"k: 0o14\n", Scalar, true, "!!int"},
		{"k: 1e3\n", Scalar, true, "!!float"},
		{"k: 2026-01-01\n", Scalar, true, "!!timestamp"},
	}

	for _, tc := range cases {
		v := mustParse(t, tc.src).Values[0]
		if v.Kind != tc.kind || v.Plain != tc.plain || v.Tag != tc.tag {
			t.Errorf("%q: kind=%v plain=%v tag=%q", tc.src, v.Kind, v.Plain, v.Tag)
		}
	}
}

func TestEmptyDocument(t *testing.T) {
	for _, src := range []string{"", "# only a comment\n", "---\n"} {
		root, errs := Parse([]byte(src), Limits{})
		if len(errs) > 0 {
			t.Errorf("%q: %v", src, errs)
		}

		if root != nil && root.Kind != Null {
			t.Errorf("%q: root %+v", src, root)
		}
	}
}

func TestRejectedConstructs(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code Code
		at   Pos
	}{
		{"anchor", "a: &x 1\n", CodeAnchor, Pos{1, 4}},
		{"alias", "a: 1\nb: *x\n", CodeSyntax, Pos{}}, // unknown anchor is a library error
		{"anchor and alias", "a: &x 1\nb: *x\n", CodeAnchor, Pos{1, 4}},
		{"merge key", "base: {x: 1}\nc:\n  <<: {x: 2}\n", CodeMergeKey, Pos{3, 3}},
		{"explicit tag", "a: !!str 1\n", CodeTag, Pos{1, 4}},
		{"custom tag", "a: !secret x\n", CodeTag, Pos{1, 4}},
		{"non-specific tag", "a: ! 1\n", CodeTag, Pos{1, 4}},
		{"non-specific tag on flow", "a: ! [1]\n", CodeTag, Pos{1, 4}},
		{"YAML directive", "%YAML 1.1\n---\na: 1\n", CodeDirective, Pos{1, 1}},
		{"TAG directive after comment", "# c\n%TAG ! tag:x,2026:\n---\na: 1\n", CodeDirective, Pos{2, 1}},
		{"line separator", "a: x\u2028y\n", CodeLineSeparator, Pos{1, 5}},
		{"next line", "a: 1\nb: \u0085\n", CodeLineSeparator, Pos{2, 4}},
		{"mapping key", "? {a: 1}\n: x\n", CodeNonScalarKey, Pos{1, 3}},
		{"null key", "~: x\n", CodeNonScalarKey, Pos{1, 1}},
		{"duplicate key", "a: 1\nb: 2\na: 3\n", CodeDuplicateKey, Pos{3, 1}},
		{"duplicate quoted and plain", "a: 1\n\"a\": 2\n", CodeDuplicateKey, Pos{2, 1}},
		{"two documents", "a: 1\n---\nb: 2\n", CodeMultipleDocs, Pos{2, 1}},
		{"syntax", "a: [1, 2\n", CodeSyntax, Pos{}},
		{"tab indentation", "a:\n\tb: 1\n", CodeSyntax, Pos{}},
	}

	for _, tc := range cases {
		root, errs := Parse([]byte(tc.src), Limits{})
		if root != nil || len(errs) == 0 {
			t.Errorf("%s: accepted", tc.name)

			continue
		}

		if errs[0].Code != tc.code {
			t.Errorf("%s: codes %v, want %s", tc.name, codes(errs), tc.code)
		}

		if tc.at != (Pos{}) && errs[0].Pos != tc.at {
			t.Errorf("%s: at %v, want %v", tc.name, errs[0].Pos, tc.at)
		}

		if tc.code == CodeSyntax && errs[0].Pos.Line == 0 {
			t.Errorf("%s: syntax error without line", tc.name)
		}
	}
}

func TestDuplicateKeyNamesFirstOccurrence(t *testing.T) {
	_, errs := Parse([]byte("a: 1\nb: 2\na: 3\n"), Limits{})
	if len(errs) != 1 || len(errs[0].Related) != 1 || errs[0].Related[0] != (Pos{1, 1}) {
		t.Fatalf("errors %+v", errs)
	}
}

func TestQuotedMergeKeyIsLiteral(t *testing.T) {
	root := mustParse(t, "names:\n  \"<<\": x\n")
	if k := root.Values[0].Keys[0]; k.Value != "<<" || k.Plain {
		t.Fatalf("key %+v", k)
	}
}

func TestLimits(t *testing.T) {
	if _, errs := Parse([]byte("a: 12345"), Limits{MaxBytes: 4}); len(errs) != 1 || errs[0].Code != CodeTooLarge {
		t.Fatalf("size: %v", errs)
	}

	deep := strings.Repeat("[", 10) + strings.Repeat("]", 10)
	if _, errs := Parse([]byte(deep), Limits{MaxDepth: 10}); len(errs) != 0 {
		t.Fatalf("depth 10: %v", errs)
	}

	deep = strings.Repeat("[", 11) + strings.Repeat("]", 11)
	if _, errs := Parse([]byte(deep), Limits{MaxDepth: 10}); len(errs) != 1 || errs[0].Code != CodeTooDeep {
		t.Fatalf("depth 11: %v", errs)
	}

	// Far beyond any limit: must fail without exhausting the stack.
	deep = strings.Repeat("[", 200000)
	if _, errs := Parse([]byte(deep), Limits{}); len(errs) != 1 {
		t.Fatalf("very deep: %v", errs)
	}

	if _, errs := Parse([]byte("[1, 2, 3]"), Limits{MaxNodes: 3}); len(errs) != 1 || errs[0].Code != CodeTooManyNodes {
		t.Fatalf("nodes: %v", errs)
	}

	var many strings.Builder
	for i := range 100 {
		fmt.Fprintf(&many, "a%d: &x%d 1\n", i, i)
	}

	if _, errs := Parse([]byte(many.String()), Limits{MaxErrors: 5}); len(errs) != 6 || errs[5].Code != CodeTooManyErrors {
		t.Fatalf("error cap: %v", codes(errs))
	}
}

func TestInvalidUTF8(t *testing.T) {
	_, errs := Parse([]byte("a: 1\nb: x\xff\n"), Limits{})
	if len(errs) != 1 || errs[0].Code != CodeNotUTF8 || errs[0].Pos != (Pos{2, 5}) {
		t.Fatalf("errors %+v", errs)
	}
}

// TestErrorsNeverContainSource feeds broken documents that hold the marker
// and checks every rendering of every error.
func TestErrorsNeverContainSource(t *testing.T) {
	docs := []string{
		"password: " + marker + "\n  bad: [\n",
		"password: \"" + marker + "\n",
		"password: &" + marker + " x\n",
		"password: *" + marker + "\n",
		"password: !" + marker + " x\n",
		marker + ": 1\n" + marker + ": 2\n",
		"a: " + marker + "\n---\nb: " + marker + "\n",
		"? [" + marker + "]\n: x\n",
		"a: '" + marker + "\x00'\n",
		"a: " + marker + "\xff\n",
		"\t" + marker + ": x\n",
	}

	for _, src := range docs {
		_, errs := Parse([]byte(src), Limits{})
		if len(errs) == 0 {
			t.Errorf("%q: accepted", src)
		}

		for _, e := range errs {
			for _, s := range []string{e.Error(), fmt.Sprintf("%v %+v %#v", e, e, e)} {
				if strings.Contains(s, marker) || strings.Contains(s, marker[:6]) {
					t.Errorf("%q: error exposes source: %s", src, s)
				}
			}
		}
	}
}

var errorFormat = regexp.MustCompile(`^yaml [a-z_0-9]+ at ([0-9]+:[0-9]+|unknown position)$`)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"a: 1\n", "a: &x 1\nb: *x\n", "a: [1, {b: c}]\n", "<<: x\n", "a: !!str x\n",
		"a: 1\na: 2\n", "---\na: 1\n---\n", "? [a]\n: b\n", "a: \"\\u0000\"\n", "a:\n\t- b\n",
	} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		root, errs := Parse(data, Limits{MaxBytes: 1 << 16, MaxDepth: 16, MaxNodes: 2000})
		if root != nil && len(errs) > 0 {
			t.Fatal("root and errors")
		}

		if len(errs) > 51 {
			t.Fatalf("%d errors", len(errs))
		}

		for _, e := range errs {
			if !errorFormat.MatchString(e.Error()) {
				t.Fatalf("error text %q", e.Error())
			}
		}
	})
}

func TestPercentInsideDocumentIsData(t *testing.T) {
	root := mustParse(t, "a: |\n  %not a directive\nb: \"%x\"\n")
	if root.Values[0].Value != "%not a directive\n" || root.Values[1].Value != "%x" {
		t.Fatalf("values %+v %+v", root.Values[0], root.Values[1])
	}
}

func TestUnknownPositionText(t *testing.T) {
	if s := (Error{Code: CodeSyntax}).Error(); s != "yaml yaml_syntax at unknown position" {
		t.Fatal(s)
	}
}
