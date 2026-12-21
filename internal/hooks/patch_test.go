package hooks

import (
	"errors"
	"testing"
)

func mustValue(t *testing.T, s string) any {
	t.Helper()

	v, err := decodeValue([]byte(s))
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}

	return v
}

func TestPointer(t *testing.T) {
	// RFC 6901 §5.
	doc := mustValue(t, `{"foo":["bar","baz"],"":0,"a/b":1,"c%d":2,"e^f":3,"g|h":4,"i\\j":5,"k\"l":6," ":7,"m~n":8}`)

	for ptr, want := range map[string]string{
		"": "", "/foo": `["bar","baz"]`, "/foo/0": `"bar"`, "/": "0", "/a~1b": "1", "/c%d": "2",
		"/e^f": "3", "/g|h": "4", "/i\\j": "5", "/k\"l": "6", "/ ": "7", "/m~0n": "8",
	} {
		p, err := ParsePointer(ptr)
		if err != nil {
			t.Fatalf("%q: %v", ptr, err)
		}

		if p.String() != ptr {
			t.Errorf("%q encodes as %q", ptr, p.String())
		}

		got, ok := Get(doc, p)
		if !ok {
			t.Fatalf("%q: not found", ptr)
		}

		if want != "" && !Equal(got, mustValue(t, want)) {
			t.Errorf("%q: %v", ptr, got)
		}
	}

	for _, bad := range []string{"foo", "/~2", "/a~"} {
		if _, err := ParsePointer(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}

	for _, bad := range []string{"/foo/01", "/foo/2", "/foo/-", "/foo/x"} {
		p, _ := ParsePointer(bad)
		if _, ok := Get(doc, p); ok {
			t.Errorf("%q found", bad)
		}
	}
}

// TestPatchRFC6902 runs the examples of RFC 6902 Appendix A.
func TestPatchRFC6902(t *testing.T) {
	for name, tc := range map[string]struct{ doc, patch, want string }{
		"A.1":  {`{"foo":"bar"}`, `[{"op":"add","path":"/baz","value":"qux"}]`, `{"baz":"qux","foo":"bar"}`},
		"A.2":  {`{"foo":["bar","baz"]}`, `[{"op":"add","path":"/foo/1","value":"qux"}]`, `{"foo":["bar","qux","baz"]}`},
		"A.3":  {`{"baz":"qux","foo":"bar"}`, `[{"op":"remove","path":"/baz"}]`, `{"foo":"bar"}`},
		"A.4":  {`{"foo":["bar","qux","baz"]}`, `[{"op":"remove","path":"/foo/1"}]`, `{"foo":["bar","baz"]}`},
		"A.5":  {`{"baz":"qux","foo":"bar"}`, `[{"op":"replace","path":"/baz","value":"boo"}]`, `{"baz":"boo","foo":"bar"}`},
		"A.6":  {`{"foo":{"bar":"baz","waldo":"fred"},"qux":{"corge":"grault"}}`, `[{"op":"move","from":"/foo/waldo","path":"/qux/thud"}]`, `{"foo":{"bar":"baz"},"qux":{"corge":"grault","thud":"fred"}}`},
		"A.7":  {`{"foo":["all","grass","cows","eat"]}`, `[{"op":"move","from":"/foo/1","path":"/foo/3"}]`, `{"foo":["all","cows","eat","grass"]}`},
		"A.8":  {`{"baz":"qux","foo":["a",2,"c"]}`, `[{"op":"test","path":"/baz","value":"qux"},{"op":"test","path":"/foo/1","value":2}]`, `{"baz":"qux","foo":["a",2,"c"]}`},
		"A.10": {`{"foo":"bar"}`, `[{"op":"add","path":"/child","value":{"grandchild":{}}}]`, `{"foo":"bar","child":{"grandchild":{}}}`},
		"A.11": {`{"foo":"bar"}`, `[{"op":"add","path":"/baz","value":"qux","xyz":123}]`, `{"foo":"bar","baz":"qux"}`},
		"A.14": {`{"/":9,"~1":10}`, `[{"op":"test","path":"/~01","value":10}]`, `{"/":9,"~1":10}`},
		"A.16": {`{"foo":["bar"]}`, `[{"op":"add","path":"/foo/-","value":["abc","def"]}]`, `{"foo":["bar",["abc","def"]]}`},
		"copy": {`{"a":{"b":1}}`, `[{"op":"copy","from":"/a","path":"/c"},{"op":"replace","path":"/c/b","value":2}]`, `{"a":{"b":1},"c":{"b":2}}`},
		"root": {`{"a":1}`, `[{"op":"replace","path":"","value":[1]}]`, `[1]`},
		"num":  {`{"a":1}`, `[{"op":"test","path":"/a","value":1.0}]`, `{"a":1}`},
	} {
		p, err := ParsePatch([]byte(tc.patch))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		doc := mustValue(t, tc.doc)

		got, err := p.Apply(doc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !Equal(got, mustValue(t, tc.want)) {
			t.Errorf("%s: %v", name, got)
		}

		if !Equal(doc, mustValue(t, tc.doc)) {
			t.Errorf("%s: original changed", name)
		}
	}
}

func TestPatchFailures(t *testing.T) {
	for name, tc := range map[string]struct{ doc, patch string }{
		"A.9":          {`{"baz":"qux"}`, `[{"op":"test","path":"/baz","value":"bar"}]`},
		"A.12":         {`{"foo":"bar"}`, `[{"op":"add","path":"/baz/bat","value":"qux"}]`},
		"A.15":         {`{"/":9,"~1":10}`, `[{"op":"test","path":"/~01","value":"10"}]`},
		"remove miss":  {`{"a":1}`, `[{"op":"remove","path":"/b"}]`},
		"replace miss": {`{"a":1}`, `[{"op":"replace","path":"/b","value":1}]`},
		"index range":  {`{"a":[1]}`, `[{"op":"add","path":"/a/2","value":1}]`},
		"own child":    {`{"a":{"b":1}}`, `[{"op":"move","from":"/a","path":"/a/c"}]`},
		"half":         {`{"a":1}`, `[{"op":"replace","path":"/a","value":2},{"op":"remove","path":"/x"}]`},
	} {
		p, err := ParsePatch([]byte(tc.patch))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		doc := mustValue(t, tc.doc)
		if _, err := p.Apply(doc); err == nil {
			t.Errorf("%s: applied", name)
		}

		if !Equal(doc, mustValue(t, tc.doc)) {
			t.Errorf("%s: original changed", name)
		}
	}
}

func TestPatchParse(t *testing.T) {
	for name, bad := range map[string]string{
		"A.13 duplicate op": `[{"op":"add","path":"/baz","value":"qux","op":"remove"}]`,
		"no value":          `[{"op":"add","path":"/a"}]`,
		"no path":           `[{"op":"remove"}]`,
		"unknown op":        `[{"op":"merge","path":"/a"}]`,
		"no from":           `[{"op":"copy","path":"/a"}]`,
		"not an array":      `{"op":"remove","path":"/a"}`,
		"trailing":          `[] []`,
	} {
		p, err := ParsePatch([]byte(bad))
		// A.13: the last op wins in Go's decoder, which makes the
		// operation a remove of a missing member: it must not apply.
		if err == nil && name == "A.13 duplicate op" {
			if _, err = p.Apply(mustValue(t, `{"foo":"bar"}`)); err == nil {
				t.Errorf("%s: applied", name)
			}

			continue
		}

		if err == nil || !errors.Is(err, errPatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
