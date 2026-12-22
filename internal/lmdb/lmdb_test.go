package lmdb

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func sample(n int) []Entry {
	r := rand.New(rand.NewPCG(1, 2))
	es := make([]Entry, 0, n)

	for i := range n {
		v := strings.Repeat("v", r.IntN(200)) + fmt.Sprint(i)

		switch i % 50 {
		case 7:
			v = ""
		case 13:
			v = strings.Repeat("long", 500+r.IntN(5000)) + fmt.Sprint(i)
		}

		es = append(es, Entry{[]byte(fmt.Sprintf("user%d%s@example.test", i, strings.Repeat("k", r.IntN(300)))), []byte(v)})
	}

	return es
}

func build(t *testing.T, es []Entry) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "map.lmdb")
	if err := Build(p, es, 0o600); err != nil {
		t.Fatal(err)
	}

	return p
}

func open(t *testing.T, p string) *DB {
	t.Helper()

	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	return d
}

// TestRoundTrip: maps of every size class give back each value, an empty
// one included, and miss every other key.
func TestRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 40, 41, 3000} {
		es := sample(n)
		d := open(t, build(t, es))

		if d.Len() != uint64(n) {
			t.Fatalf("%d entries, want %d", d.Len(), n)
		}

		for _, e := range es {
			if v, ok, err := d.Get(e.Key); err != nil || !ok || !bytes.Equal(v, e.Value) {
				t.Fatalf("n=%d %q: %d octets %v %v", n, e.Key, len(v), ok, err)
			}

			for _, k := range [][]byte{e.Key[:len(e.Key)-1], append(bytes.Clone(e.Key), 'x')} {
				if _, ok, err := d.Get(k); ok || err != nil {
					t.Fatalf("n=%d %q: found %v %v", n, k, ok, err)
				}
			}
		}

		for _, k := range []string{"", "\x00", "\xff\xff", strings.Repeat("k", MaxKey+1)} {
			if _, ok, err := d.Get([]byte(k)); ok || err != nil {
				t.Fatalf("n=%d %q: found %v %v", n, k, ok, err)
			}
		}
	}
}

func TestBuildRefuses(t *testing.T) {
	p := build(t, []Entry{{[]byte("a"), []byte("1")}})

	for name, es := range map[string][]Entry{
		"twice":     {{[]byte("a"), nil}, {[]byte("b"), nil}, {[]byte("a"), nil}},
		"empty key": {{nil, []byte("v")}},
		"NUL":       {{[]byte("a\x00"), nil}},
		"long key":  {{bytes.Repeat([]byte("k"), MaxKey+1), nil}},
		"value":     {{[]byte("a"), make([]byte, MaxValue+1)}},
	} {
		if err := Build(p, es, 0o600); err == nil {
			t.Errorf("%s: built", name)
		}
	}

	// The published map is untouched and nothing is left beside it.
	if v, ok, err := open(t, p).Get([]byte("a")); err != nil || !ok || string(v) != "1" {
		t.Errorf("after refusals: %q %v %v", v, ok, err)
	}

	if ls, _ := os.ReadDir(filepath.Dir(p)); len(ls) != 1 {
		t.Errorf("files left: %v", ls)
	}
}

// TestReplace: an open map keeps its entries while a new file is published
// under the name; the next Open sees the new one.
func TestReplace(t *testing.T) {
	p := build(t, []Entry{{[]byte("a"), []byte("old")}})
	old := open(t, p)

	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}

	if err := Build(p, []Entry{{[]byte("a"), []byte("new")}}, 0o600); err != nil {
		t.Fatal(err)
	}

	if v, _, err := old.Get([]byte("a")); err != nil || string(v) != "old" {
		t.Errorf("old reader: %q %v", v, err)
	}

	if v, _, err := open(t, p).Get([]byte("a")); err != nil || string(v) != "new" {
		t.Errorf("new reader: %q %v", v, err)
	}

	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v %v", st.Mode(), err)
	}
}

// TestChangedInPlace: a file rewritten under a reader answers with an
// error, never with a value or a miss.
func TestChangedInPlace(t *testing.T) {
	p := build(t, []Entry{{[]byte("a"), []byte("old")}})
	d := open(t, p)

	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chtimes(p, time.Time{}, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	for _, k := range []string{"a", "b"} {
		if _, ok, err := d.Get([]byte(k)); ok || !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v %v", k, ok, err)
		}
	}
}

func TestOpenRefuses(t *testing.T) {
	good, err := os.ReadFile(build(t, sample(3000)))
	if err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(t.TempDir(), "bad")

	for name, b := range map[string][]byte{
		"empty":         {},
		"text":          []byte(strings.Repeat("anna@example.test anna\n", 1000)),
		"cut page":      good[:len(good)-1],
		"cut half":      good[:len(good)/2/buildPage*buildPage],
		"metas only":    good[:2*buildPage],
		"zeros":         make([]byte, len(good)),
		"zero in tree":  append(append(bytes.Clone(good[:3*buildPage]), make([]byte, buildPage)...), good[4*buildPage:]...),
		"swapped pages": append(append(append(bytes.Clone(good[:2*buildPage]), good[3*buildPage:4*buildPage]...), good[2*buildPage:3*buildPage]...), good[4*buildPage:]...),
	} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}

		if d, err := Open(p); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v %v", name, d, err)
		}
	}

	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(fifo); !errors.Is(err, ErrFormat) {
		t.Errorf("fifo: %v", err)
	}

	if _, err := Open(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

// TestDamage changes single octets everywhere outside the values: the file
// is refused or still reads without a panic, and never loses a key
// silently.
func TestDamage(t *testing.T) {
	es := sample(400)

	good, err := os.ReadFile(build(t, es))
	if err != nil {
		t.Fatal(err)
	}

	r := rand.New(rand.NewPCG(3, 4))
	p := filepath.Join(t.TempDir(), "bad")

	refused := 0

	for range 1500 {
		b := bytes.Clone(good)
		page := r.IntN(len(b) / buildPage)
		b[page*buildPage+r.IntN(200)] ^= byte(1 + r.IntN(255))

		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}

		d, err := Open(p)
		if err != nil {
			refused++

			continue
		}

		n := uint64(0)
		if err := d.Each(func(_, _ []byte) error { n++; return nil }); err != nil || n != uint64(len(es)) && n != 0 {
			t.Fatalf("an accepted file gives %d entries: %v", n, err)
		}

		_ = d.Close()
	}

	if refused == 0 {
		t.Fatal("no damaged file was refused")
	}
}

func FuzzOpen(f *testing.F) {
	p := filepath.Join(f.TempDir(), "seed")
	if err := Build(p, sample(60), 0o600); err != nil {
		f.Fatal(err)
	}

	b, err := os.ReadFile(p)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(b)

	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "m")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}

		d, err := Open(p)
		if err != nil {
			return
		}

		_ = d.Each(func(k, v []byte) error {
			if got, ok, err := d.Get(k); err != nil || !ok || !bytes.Equal(got, v) {
				t.Fatalf("%q: %v %v", k, ok, err)
			}

			return nil
		})
		_ = d.Close()
	})
}

// TestReplaceUnderLoad: readers that open the name while new files are
// published always see one whole version.
func TestReplaceUnderLoad(t *testing.T) {
	version := func(n int) []Entry {
		es := make([]Entry, 0, 200)
		for i := range 200 {
			es = append(es, Entry{fmt.Appendf(nil, "key%03d", i), fmt.Appendf(nil, "%d", n)})
		}

		return es
	}

	p := build(t, version(0))
	stop := make(chan struct{})

	var wg sync.WaitGroup

	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}

				d, err := Open(p)
				if err != nil {
					t.Error(err)

					return
				}

				first, n := "", 0

				if err := d.Each(func(_, v []byte) error {
					if n++; first == "" {
						first = string(v)
					}

					if string(v) != first {
						t.Errorf("versions %s and %s in one file", first, v)
					}

					return nil
				}); err != nil || n != 200 {
					t.Errorf("%d entries: %v", n, err)
				}

				_ = d.Close()
			}
		})
	}

	for n := range 30 {
		if err := Build(p, version(n+1), 0o600); err != nil {
			t.Error(err)
		}
	}

	close(stop)
	wg.Wait()
}

// TestPublishedButNotSynced: a failure after the rename says that the new
// map is there.
func TestPublishedButNotSynced(t *testing.T) {
	p := build(t, []Entry{{[]byte("a"), []byte("old")}})

	saved := syncDir

	defer func() { syncDir = saved }()

	syncDir = func(*os.File) error { return errors.New("no sync") }

	if err := Build(p, []Entry{{[]byte("a"), []byte("new")}}, 0o600); !errors.Is(err, ErrPublished) {
		t.Fatalf("error %v", err)
	}

	if v, _, err := open(t, p).Get([]byte("a")); err != nil || string(v) != "new" {
		t.Errorf("%q %v", v, err)
	}
}
