//go:build lmdbqual

package lmdb

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The qualification against the C library (contrib/lmdb-qual/run.sh): its
// own tools read what Build writes, and Open reads what they write.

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

func dump(es []Entry) string {
	var b strings.Builder

	for _, e := range es {
		fmt.Fprintf(&b, " %s\n %s\n", hex.EncodeToString(e.Key), hex.EncodeToString(e.Value))
	}

	return b.String()
}

func TestReferenceReads(t *testing.T) {
	for _, n := range []int{0, 1, 2, 41, 5000} {
		es := sample(n)
		p := build(t, es)
		out := tool(t, "", "mdb_dump", "-n", p)

		_, data, _ := strings.Cut(out, "HEADER=END\n")
		if want := dump(es) + "DATA=END\n"; data != want {
			t.Fatalf("n=%d: mdb_dump gives %d octets, want %d", n, len(data), len(want))
		}

		if out := tool(t, "", "mdb_stat", "-n", "-f", p); !strings.Contains(out, fmt.Sprintf("Entries: %d\n", n)) {
			t.Errorf("n=%d: %s", n, out)
		}

		// The library accepts the file for writing too: a copy changed by
		// it stays readable here.
		if n > 0 {
			tool(t, "VERSION=3\nformat=print\ntype=btree\nmapsize=1073741824\nHEADER=END\n zz-new\n value\nDATA=END\n", "mdb_load", "-n", p)

			if v, ok, err := open(t, p).Get([]byte("zz-new")); err != nil || !ok || string(v) != "value" {
				t.Errorf("n=%d after mdb_load: %q %v %v", n, v, ok, err)
			}
		}
	}
}

func TestReferenceWrites(t *testing.T) {
	es := sample(5000)
	p := filepath.Join(t.TempDir(), "ref.lmdb")

	tool(t, "VERSION=3\nformat=bytevalue\ntype=btree\nmapsize=1073741824\nHEADER=END\n"+dump(es)+"DATA=END\n", "mdb_load", "-n", p)

	d := open(t, p)
	if d.Len() != uint64(len(es)) {
		t.Fatalf("%d entries", d.Len())
	}

	for _, e := range es {
		if v, ok, err := d.Get(e.Key); err != nil || !ok || !bytes.Equal(v, e.Value) {
			t.Fatalf("%q: %d octets %v %v", e.Key, len(v), ok, err)
		}
	}
}

// TestPostmap: a table built by Postfix is usable, and Postfix reads one
// built here.
func TestPostmap(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "access")

	if err := os.WriteFile(src, []byte("anna@example.test OK\nexample.org REJECT\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tool(t, "", "postmap", "lmdb:"+src)

	if v, ok, err := open(t, src+".lmdb").Get([]byte("anna@example.test")); err != nil || !ok || string(v) != "OK" {
		t.Errorf("postmap's file: %q %v %v", v, ok, err)
	}

	if _, ok, err := open(t, src+".lmdb").Get([]byte("anna@example.tes")); err != nil || ok {
		t.Errorf("postmap's file, another key: %v %v", ok, err)
	}

	own := filepath.Join(dir, "own.lmdb")
	if err := Build(own, []Entry{{[]byte("ben@example.test"), []byte("DUNNO")}}, 0o600); err != nil {
		t.Fatal(err)
	}

	if out := tool(t, "", "postmap", "-q", "ben@example.test", "lmdb:"+strings.TrimSuffix(own, ".lmdb")); out != "DUNNO\n" {
		t.Errorf("postmap reads %q", out)
	}
}
