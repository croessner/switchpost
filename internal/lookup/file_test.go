package lookup

import (
	"path/filepath"
	"testing"

	"github.com/croessner/switchpost/internal/lmdb"
	"github.com/croessner/switchpost/internal/mapfile"
)

// TestFilesOneVersion: the consumers of one generation read one version of
// a map even when a new file is published between their opens; the file
// closes with the last of them, and another generation sees the new one.
func TestFilesOneVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.lmdb")

	publish := func(v string) {
		t.Helper()

		if err := lmdb.Build(p, []lmdb.Entry{{Key: []byte("k"), Value: []byte(v)}}, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	get := func(m *File) string {
		t.Helper()

		r := m.Lookup(t.Context(), "k")
		if r.Kind != Hit {
			t.Fatalf("%v %s", r.Kind, r.Detail)
		}

		return string(r.Value)
	}

	open := func(f *Files) *File {
		t.Helper()

		m, err := f.Open(mapfile.LMDB, p)
		if err != nil {
			t.Fatal(err)
		}

		return m
	}

	publish("a")

	gen := &Files{}
	rules := open(gen)

	publish("b")

	lua := open(gen)
	next := open(&Files{})

	if get(rules) != "a" || get(lua) != "a" || get(next) != "b" {
		t.Fatalf("%s %s %s", get(rules), get(lua), get(next))
	}

	rules.Close()

	if get(lua) != "a" {
		t.Error("closed with the first user")
	}

	lua.Close()

	if r := lua.Lookup(t.Context(), "k"); !r.Failed() {
		t.Errorf("after the last close: %v", r.Kind)
	}

	next.Close()
}
