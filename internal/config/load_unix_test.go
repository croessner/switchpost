//go:build unix

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSpecialFiles(t *testing.T) {
	main := tree(t, map[string]string{
		"main.yaml": base(t) + "core.includes: {core.optional: [fifo.yaml, dangling.yaml]}\n",
	})
	dir := filepath.Dir(main)

	if err := syscall.Mkfifo(filepath.Join(dir, "fifo.yaml"), 0o600); err != nil {
		t.Skip(err)
	}

	done := make(chan Diagnostics, 1)

	go func() {
		_, diags := Compile(Options{Getenv: noEnv, Path: main})
		done <- diags
	}()

	select {
	case diags := <-done:
		if !hasDiag(diags, CodeFileRefNotRegular, "core.optional/0") {
			t.Fatalf("fifo include: %v", diags)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a FIFO include")
	}

	go func() {
		_, diags := Compile(Options{Getenv: noEnv, Path: filepath.Join(dir, "fifo.yaml")})
		done <- diags
	}()

	select {
	case diags := <-done:
		if len(diags) != 1 || diags[0].Code != CodeFileRefNotRegular {
			t.Fatalf("fifo main: %v", diags)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a FIFO main file")
	}

	// A dangling link is a broken deployment, not an absent file.
	if err := os.Remove(filepath.Join(dir, "fifo.yaml")); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(filepath.Join(dir, "nowhere.yaml"), filepath.Join(dir, "dangling.yaml")); err != nil {
		t.Fatal(err)
	}

	if _, diags := Compile(Options{Getenv: noEnv, Path: main}); !hasDiag(diags, CodeFileUnreadable, "core.optional/1") {
		t.Fatalf("dangling: %v", diags)
	}
}
