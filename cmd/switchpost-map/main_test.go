package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/cli"
)

func run(args ...string) (int, string) {
	var out bytes.Buffer

	return cli.Run(newRoot(), args, &out, &out), out.String()
}

// TestCommands builds a map, reads it with every command and keeps it when
// the next source is wrong.
func TestCommands(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "access"), filepath.Join(dir, "access.lmdb")

	write := func(s string) {
		if err := os.WriteFile(src, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("Ben@example.test REJECT\nanna@example.test OK\n")

	if code, out := run("build", "--fold", src, dst); code != 0 || out != dst+": 2 entries\n" {
		t.Fatalf("build: %d %s", code, out)
	}

	write("anna@example.test\n")

	if code, out := run("build", src, dst); code == 0 || !strings.Contains(out, "line 1") {
		t.Errorf("wrong source: %d %s", code, out)
	}

	for want, args := range map[string][]string{
		dst + ": 2 entries\n": {"check", dst},
		"REJECT\n":            {"get", dst, "ben@example.test"},
		"anna@example.test\tOK\nben@example.test\tREJECT\n": {"dump", dst},
	} {
		if code, out := run(args...); code != 0 || out != want {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}

	for _, args := range [][]string{{"get", dst, "carl@example.test"}, {"check", src}, {"build", src}, {}} {
		if code, out := run(args...); code == 0 {
			t.Errorf("%v succeeded: %s", args, out)
		}
	}
}
