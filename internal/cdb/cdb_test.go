package cdb

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func build(t *testing.T, kv ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "map.cdb")

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	err = Write(f, len(kv)/2, func(i int) ([]byte, []byte) { return []byte(kv[2*i]), []byte(kv[2*i+1]) })
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}

	return path
}

func open(t *testing.T, path string) *DB {
	t.Helper()

	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	return d
}

// TestRoundTrip (M17.2): what was written is found, an empty value is no miss, and
// nothing else is found.
func TestRoundTrip(t *testing.T) {
	var kv []string
	for i := range 3000 {
		kv = append(kv, fmt.Sprintf("user%d@example.test", i), strings.Repeat("v", i%50))
	}

	d := open(t, build(t, kv...))
	if d.Len() != 3000 {
		t.Fatalf("%d entries", d.Len())
	}

	for i := 0; i < len(kv); i += 2 {
		if v, ok, err := d.Get([]byte(kv[i])); !ok || err != nil || string(v) != kv[i+1] {
			t.Fatalf("%s: %q %t %v", kv[i], v, ok, err)
		}
	}

	for _, k := range []string{"", "user3000@example.test", "user1@example.tes", "USER1@example.test"} {
		if _, ok, err := d.Get([]byte(k)); ok || err != nil {
			t.Errorf("%q: %t %v", k, ok, err)
		}
	}

	if e := open(t, build(t)); e.Len() != 0 {
		t.Error("an empty map")
	} else if _, ok, err := e.Get([]byte("k")); ok || err != nil {
		t.Errorf("an empty map: %t %v", ok, err)
	}
}

// TestNUL (M17.2): a file whose keys and values end with a NUL octet reads as text.
func TestNUL(t *testing.T) {
	n := open(t, build(t, "a\x00", "1\x00", "b\x00", "\x00"))
	if v, ok, err := n.Get([]byte("a")); !ok || err != nil || string(v) != "1" {
		t.Errorf("NUL: %q %t %v", v, ok, err)
	}

	if err := n.Each(func(k, v []byte) error {
		if bytes.IndexByte(append(k, v...), 0) >= 0 {
			return errors.New("a NUL octet")
		}

		return nil
	}); err != nil {
		t.Error(err)
	}
}

// TestDamaged (M17.2): no change of a file's structure goes unnoticed at Open or
// makes an answer wrong afterwards, and none ends the process.
func TestDamaged(t *testing.T) {
	path := build(t, "key1", "value1", "key2", "value2", "key3", "value3")

	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	try := func(what string, b []byte, must bool) {
		t.Helper()

		p := filepath.Join(t.TempDir(), "bad.cdb")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}

		d, err := Open(p)
		if err == nil {
			_ = d.Close()

			if must {
				t.Errorf("%s: opened", what)
			}

			return
		}

		if !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", what, err)
		}
	}

	for n := range len(whole) {
		try(fmt.Sprintf("cut to %d", n), whole[:n], true)
	}

	try("longer", append(bytes.Clone(whole), 0), true)

	// The values themselves have no check value; everything else is found out.
	values := map[int]bool{}

	for _, v := range []string{"value1", "value2", "value3"} {
		at := bytes.Index(whole, []byte(v))
		for i := range v {
			values[at+i] = true
		}
	}

	for i := range whole {
		b := bytes.Clone(whole)
		b[i] ^= 0x41

		// An empty table may stand anywhere, and the hash of an empty slot says
		// nothing.
		try(fmt.Sprintf("octet %d", i), b, i >= header && i < bytes.Index(whole, []byte("value3")) && !values[i])
	}

	try("a key twice", mustRead(t, build(t, "k", "1", "k", "2")), true)

	if _, err := Open(t.TempDir()); err == nil {
		t.Error("a directory")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// TestRewritten (M17.2): a file written over after it was opened answers nothing.
func TestRewritten(t *testing.T) {
	path := build(t, "k", "1")
	d := open(t, path)

	if err := os.Chtimes(path, time.Time{}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := d.Get([]byte("k")); !errors.Is(err, ErrFormat) {
		t.Errorf("%v", err)
	}
}

// TestLimits (M17.2): entries beyond the limits are not written.
func TestLimits(t *testing.T) {
	for _, kv := range [][2]string{{"", "v"}, {strings.Repeat("k", MaxKey+1), "v"}, {"k", strings.Repeat("v", MaxValue+1)}} {
		f, err := os.Create(filepath.Join(t.TempDir(), "x"))
		if err != nil {
			t.Fatal(err)
		}

		if err := Write(f, 1, func(int) ([]byte, []byte) { return []byte(kv[0]), []byte(kv[1]) }); err == nil {
			t.Errorf("a key of %d and a value of %d octets", len(kv[0]), len(kv[1]))
		}

		_ = f.Close()
	}
}
