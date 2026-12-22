package mapfile

import (
	"bytes"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/lmdb"
)

func TestRead(t *testing.T) {
	const src = "# access\n\nAnna@example.test\tOK\r\nben@example.test  REJECT  no\n   mail here\n  # a comment\n\tplease\n\"anna b\\\"\\\\@x.test\" DUNNO\nlist a@x.test, b@x.test"

	es, err := Read(strings.NewReader(src), false)
	if err != nil {
		t.Fatal(err)
	}

	want := [][2]string{
		{"Anna@example.test", "OK"},
		{"ben@example.test", "REJECT  no   mail here\tplease"},
		{`anna b"\@x.test`, "DUNNO"},
		{"list", "a@x.test, b@x.test"},
	}

	if len(es) != len(want) {
		t.Fatalf("%d entries", len(es))
	}

	var again bytes.Buffer

	for i, e := range es {
		if string(e.Key) != want[i][0] || string(e.Value) != want[i][1] {
			t.Errorf("entry %d: %q %q", i, e.Key, e.Value)
		}

		if err := Write(&again, e.Key, e.Value); err != nil {
			t.Fatal(err)
		}
	}

	back, err := Read(&again, false)
	if err != nil || len(back) != len(es) {
		t.Fatalf("read again: %d %v", len(back), err)
	}

	for i := range es {
		if !equal(back[i], es[i]) {
			t.Errorf("entry %d after Write: %q %q", i, back[i].Key, back[i].Value)
		}
	}

	if es, err = Read(strings.NewReader("Anna@Example.test OK\n"), true); err != nil || string(es[0].Key) != "anna@example.test" {
		t.Errorf("folded: %v %v", es, err)
	}
}

// TestWriteRefuses: what would read back as another entry is an error.
func TestWriteRefuses(t *testing.T) {
	for _, v := range []string{"", " OK", "OK ", "OK\t", "OK\r", "a\nb"} {
		if err := Write(&bytes.Buffer{}, []byte("k"), []byte(v)); err == nil {
			t.Errorf("%q written", v)
		}
	}
}

func equal(a, b lmdb.Entry) bool {
	return bytes.Equal(a.Key, b.Key) && bytes.Equal(a.Value, b.Value)
}

func TestReadRefuses(t *testing.T) {
	for src, want := range map[string]string{
		"a 1\nb\n":     "line 2: a key without a value",
		"  a 1\n":      "line 1: continues no line",
		"a 1\n\nA 2\n": "line 3: the key of line 1 again",
		"\"a b 1\n":    "line 1: a quoted key without its closing quote",
		"\"a\"@x 1\n":  "line 1: no blank after the closing quote",
		"\"a b\"\n":    "line 1: a key without a value",
	} {
		if _, err := Read(strings.NewReader(src), true); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q: %v", src, err)
		}
	}
}
