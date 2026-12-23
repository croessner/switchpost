package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestConformance: every test and path the comparison of architecture and program
// names exists.
func TestConformance(t *testing.T) {
	root := filepath.Join("..", "..")

	raw, err := os.ReadFile(filepath.Join(root, "docs", "developers", "conformance.md"))
	if err != nil {
		t.Fatal(err)
	}

	defined := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func (Test\w+)\(`)

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return err
		}

		src, err := os.ReadFile(p)
		for _, m := range decl.FindAllSubmatch(src, -1) {
			defined[string(m[1])] = true
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}

	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(string(raw), -1) {
		name := m[1]

		switch {
		case strings.HasPrefix(name, "Test"):
			if !defined[name] {
				t.Errorf("no test %s", name)
			}
		case strings.HasPrefix(name, "make "):
			if !strings.Contains("\n"+string(makefile), "\n"+strings.TrimPrefix(name, "make ")+":") {
				t.Errorf("no target %s", name)
			}
		case regexp.MustCompile(`^(internal|cmd|smtp|tools|scripts)\b`).MatchString(name):
			if _, err := os.Stat(filepath.Join(root, name)); err != nil {
				t.Errorf("no path %s", name)
			}
		}
	}
}
