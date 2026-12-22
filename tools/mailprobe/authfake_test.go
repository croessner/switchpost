package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAuthfakeFiles reads the service credential and the identities and
// refuses incomplete ones.
func TestAuthfakeFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}

		return p
	}

	if u, p, err := serviceCredential(write("svc", "svc-user:pa:ss\r\nignored\n")); err != nil || u != "svc-user" || p != "pa:ss" {
		t.Fatalf("service credential %q %q %v", u, p, err)
	}

	for _, bad := range []string{"", "user", ":pass", "user:\n"} {
		if _, _, err := serviceCredential(write("svc", bad)); err == nil {
			t.Errorf("service file %q accepted", bad)
		}
	}

	ids, err := identities(write("ids", `{"alice@example.test": {"password": "p1", "account": "alice"}}`))
	if err != nil || len(ids) != 1 || ids["alice@example.test"].Account != "alice" || ids["alice@example.test"].Password != "p1" {
		t.Fatalf("identities %v %v", ids, err)
	}

	for _, bad := range []string{`{"a": {"password": "p"}}`, `{"a": {"account": "a"}}`, `{"": {"password": "p", "account": "a"}}`, `[]`} {
		if _, err := identities(write("ids", bad)); err == nil {
			t.Errorf("identities %s accepted", bad)
		}
	}
}
