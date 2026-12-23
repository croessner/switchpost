package luahost

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/croessner/switchpost/internal/luaapi"
)

// TestSourceStore (M16.3): a configuration runs the script it was compiled with, also
// once another one lies on disk, and a script this process never read is not taken
// for it.
func TestSourceStore(t *testing.T) {
	dir := t.TempDir()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = root.Close() }()

	write := func(text string) string {
		t.Helper()

		if err := os.WriteFile(filepath.Join(dir, "a.lua"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}

		return luaapi.Digest([]byte(text))
	}

	var s sourceStore

	read := func(want string) string {
		t.Helper()

		text, err := s.read(root, "a.lua", 1000, want)
		if err != nil {
			t.Fatal(err)
		}

		return string(text)
	}

	one := write("return 1")
	if read(one) != "return 1" {
		t.Error("the first source")
	}

	two := write("return 2")
	if read(two) != "return 2" || read(one) != "return 1" || read("") != "return 2" {
		t.Error("a rollback does not run its own source")
	}

	three := luaapi.Digest([]byte("return 3"))
	if _, err := s.read(root, "a.lua", 1000, three); !errors.Is(err, errReplaced) {
		t.Errorf("a source nobody read: %v", err)
	}

	for i := range keepSources + 1 {
		s.keep([]byte{byte(i), byte(i >> 8), 1})
	}

	if len(s.texts) != keepSources || len(s.recent) != keepSources {
		t.Errorf("%d sources kept", len(s.texts))
	}
}
