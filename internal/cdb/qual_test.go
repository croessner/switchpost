//go:build lmdbqual

package cdb

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The qualification against tinycdb and Postfix (contrib/lmdb-qual/run.sh).

func tool(t *testing.T, stdin string, args ...string) string {
	t.Helper()

	c := exec.Command(args[0], args[1:]...)
	c.Stdin = strings.NewReader(stdin)

	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v: %s", args, err, out)
	}

	return string(out)
}

func TestReferenceReads(t *testing.T) {
	p := build(t, "anna@example.test", "OK", "example.org", "REJECT")

	if out := tool(t, "", "cdb", "-q", p, "example.org"); out != "REJECT" {
		t.Errorf("cdb -q gives %q", out)
	}

	if out := tool(t, "", "cdb", "-d", p); out != "+17,2:anna@example.test->OK\n+11,6:example.org->REJECT\n\n" {
		t.Errorf("cdb -d gives %q", out)
	}
}

func TestReferenceWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ref.cdb")
	tool(t, "+17,2:anna@example.test->OK\n+11,0:example.org->\n\n", "cdb", "-c", p)

	d := open(t, p)
	if v, ok, err := d.Get([]byte("anna@example.test")); d.Len() != 2 || !ok || err != nil || string(v) != "OK" {
		t.Errorf("%d entries, %q %t %v", d.Len(), v, ok, err)
	}
}

// TestPostmap: a table built by Postfix is usable, and Postfix reads one built here.
func TestPostmap(t *testing.T) {
	src := filepath.Join(t.TempDir(), "access")

	if err := os.WriteFile(src, []byte("anna@example.test OK\nexample.org REJECT\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tool(t, "", "postmap", "cdb:"+src)

	if v, ok, err := open(t, src+".cdb").Get([]byte("anna@example.test")); err != nil || !ok || string(v) != "OK" {
		t.Errorf("postmap's file: %q %v %v", v, ok, err)
	}

	own := build(t, "ben@example.test", "DUNNO")
	if out := tool(t, "", "postmap", "-q", "ben@example.test", "cdb:"+strings.TrimSuffix(own, ".cdb")); out != "DUNNO\n" {
		t.Errorf("postmap reads %q", out)
	}
}
