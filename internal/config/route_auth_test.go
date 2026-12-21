package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRouteAuthValid: a complete smtp.auth on a fixed TCP relay with
// verify compiles, and the password reference never renders.
func TestRouteAuthValid(t *testing.T) {
	valid := readFixture(t, "valid.yaml")
	old := "\"[2001:db8::25]:2525\""
	secret := filepath.Join(t.TempDir(), "relay")

	if err := os.WriteFile(secret, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g, diags := compileString(strings.Replace(valid, old, old+"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.mechanism: plain, smtp.username: relay-user, smtp.password: \"${file:"+secret+"}\"}", 1))
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	a := g.model.Routes["relay.example.test"].Auth
	if !a.Set() || a.Username != "relay-user" || a.Password.FilePath() != secret {
		t.Fatalf("%+v", a)
	}

	if s := fmt.Sprintf("%v %+v %#v", a, a, g.model.Routes); strings.Contains(s, secret) {
		t.Fatalf("password reference rendered: %s", s)
	}
}
