package lmdb

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// Entry is one key and its value.
type Entry struct {
	Key, Value []byte
}

const (
	buildPage = 4096
	// maxNode is the largest node LMDB keeps in a page of this size: two
	// must fit (me_nodemax).
	maxNode = ((buildPage-pageHeader)/2)&^1 - 2
	// MaxValue bounds a value; a lookup reply may be no longer.
	MaxValue = 1 << 20
)

// writer lays out a tree bottom up: every page is complete when it is
// written.
type writer struct {
	out  *bufio.Writer
	next uint64
	t    tree
}

// ref is a written page and the first key below it.
type ref struct {
	key  []byte
	page uint64
}

// write writes a map file of the entries, which it sorts. A key that
// appears twice is an error.
func write(out io.WriterAt, body io.Writer, entries []Entry) error {
	slices.SortFunc(entries, func(a, b Entry) int { return bytes.Compare(a.Key, b.Key) })

	for i, e := range entries {
		switch {
		case len(e.Key) == 0 || len(e.Key) > MaxKey || bytes.IndexByte(e.Key, 0) >= 0:
			return fmt.Errorf("key %q: 1 to %d octets without NUL", e.Key, MaxKey)
		case len(e.Value) > MaxValue:
			return fmt.Errorf("key %q: value longer than %d octets", e.Key, MaxValue)
		case i > 0 && bytes.Equal(e.Key, entries[i-1].Key):
			return fmt.Errorf("key %q appears twice", e.Key)
		}
	}

	w := &writer{out: bufio.NewWriterSize(body, 1<<20), next: 2, t: tree{root: noPage, entries: uint64(len(entries))}}

	refs, err := w.leaves(entries)
	if err != nil {
		return err
	}

	for len(refs) > 0 {
		w.t.depth++

		if len(refs) == 1 {
			w.t.root = refs[0].page

			break
		}

		if refs, err = w.branches(refs); err != nil {
			return err
		}
	}

	if err := w.out.Flush(); err != nil {
		return err
	}

	return w.metas(out)
}

// metas writes both meta pages; the second is the current one.
func (w *writer) metas(out io.WriterAt) error {
	for i := range uint64(2) {
		b := make([]byte, buildPage)
		le.PutUint64(b, i)
		le.PutUint16(b[10:], pageMeta)

		m := b[pageHeader:]
		le.PutUint32(m, magic)
		le.PutUint32(m[4:], version)
		le.PutUint64(m[16:], max(w.next*buildPage, 1<<20)) // the map size a writer would start with
		tree{flags: integerKey, root: noPage}.write(m[24:], buildPage)

		t, last := tree{root: noPage}, uint64(1)
		if i == 1 {
			t, last = w.t, w.next-1
		}

		t.write(m[24+dbSize:], 0)
		le.PutUint64(m[120:], last)
		le.PutUint64(m[128:], i)

		if _, err := out.WriteAt(b, int64(i)*buildPage); err != nil {
			return err
		}
	}

	return nil
}

func even(n int) int { return (n + 1) &^ 1 }

// item is a node to place: its key, what follows it and its header fields.
type item struct {
	key, data []byte
	lo, hi    uint16
	flags     uint16
}

func (it item) room() int { return 2 + even(nodeHeader+len(it.key)+len(it.data)) }

// put writes one page of the items and returns its number.
func (w *writer) put(flags uint16, items []item) (uint64, error) {
	b := make([]byte, buildPage)
	upper := buildPage

	for i, it := range items {
		upper -= even(nodeHeader + len(it.key) + len(it.data))
		n := b[upper:]
		le.PutUint16(n, it.lo)
		le.PutUint16(n[2:], it.hi)
		le.PutUint16(n[4:], it.flags)
		le.PutUint16(n[6:], uint16(len(it.key))) //nolint:gosec // at most MaxKey
		copy(n[nodeHeader:], it.key)
		copy(n[nodeHeader+len(it.key):], it.data)
		le.PutUint16(b[pageHeader+2*i:], uint16(upper)) //nolint:gosec // below the page size
	}

	no := w.next
	w.next++

	le.PutUint64(b, no)
	le.PutUint16(b[10:], flags)
	le.PutUint16(b[12:], uint16(pageHeader+2*len(items))) //nolint:gosec // below the page size
	le.PutUint16(b[14:], uint16(upper))

	_, err := w.out.Write(b)

	return no, err
}

// leaves writes the values and the leaf pages.
func (w *writer) leaves(entries []Entry) ([]ref, error) {
	var (
		refs  []ref
		items []item
		used  = pageHeader
	)

	flush := func() error {
		if len(items) == 0 {
			return nil
		}

		no, err := w.put(pageLeaf, items)
		if err != nil {
			return err
		}

		w.t.leaves++

		refs = append(refs, ref{items[0].key, no})
		items, used = items[:0], pageHeader

		return nil
	}

	for _, e := range entries {
		it := item{key: e.Key, data: e.Value, lo: uint16(len(e.Value)), hi: uint16(len(e.Value) >> 16)} //nolint:gosec // split into halves

		if nodeHeader+len(e.Key)+len(e.Value) > maxNode {
			no, err := w.overflow(e.Value)
			if err != nil {
				return nil, err
			}

			it.data, it.flags = le.AppendUint64(nil, no), nodeBig
		}

		if used+it.room() > buildPage {
			if err := flush(); err != nil {
				return nil, err
			}
		}

		items, used = append(items, it), used+it.room()
	}

	return refs, flush()
}

// overflow writes a large value on pages of its own.
func (w *writer) overflow(v []byte) (uint64, error) {
	n := (pageHeader + len(v) + buildPage - 1) / buildPage
	b := make([]byte, n*buildPage)
	no := w.next

	le.PutUint64(b, no)
	le.PutUint16(b[10:], pageOverflow)
	le.PutUint32(b[12:], uint32(n)) //nolint:gosec // bounded by MaxValue
	copy(b[pageHeader:], v)

	w.next += uint64(n)
	w.t.overflow += uint64(n)

	_, err := w.out.Write(b)

	return no, err
}

// branches writes one level above refs. Every page gets at least two
// children, which LMDB requires.
func (w *writer) branches(refs []ref) ([]ref, error) {
	var up []ref

	for len(refs) > 0 {
		var items []item

		used := pageHeader

		for i, r := range refs {
			it := item{key: r.key, lo: uint16(r.page), hi: uint16(r.page >> 16), flags: uint16(r.page >> 32)} //nolint:gosec // split into parts
			if i == 0 {
				it.key = nil // never compared
			}

			if used+it.room() > buildPage {
				break
			}

			items, used = append(items, it), used+it.room()
		}

		// Never leave a single child for the last page.
		if len(refs)-len(items) == 1 {
			items = items[:len(items)-1]
		}

		no, err := w.put(pageBranch, items)
		if err != nil {
			return nil, err
		}

		w.t.branches++

		up, refs = append(up, ref{refs[0].key, no}), refs[len(items):]
	}

	return up, nil
}

// Build writes the entries to a new file, reads it back in full and
// publishes it under path in one step: a reader sees the old file or the
// complete new one. A failure other than ErrPublished leaves path as it was. The new file has the
// old one's permissions, or mode without one.
func Build(path string, entries []Entry, mode os.FileMode) error {
	return Publish(path, mode, func(f *os.File) error { return write(f, io.NewOffsetWriter(f, 2*buildPage), entries) },
		func(tmp string) error { return verify(tmp, entries) })
}

// Publish is Build for a file of any format: fill writes it and check reads it back.
func Publish(path string, mode os.FileMode, fill func(*os.File) error, check func(tmp string) error) (err error) {
	if st, serr := os.Stat(path); serr == nil {
		mode = st.Mode().Perm()
	}

	dir := filepath.Dir(path)

	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}

	tmp := f.Name()

	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()

	if err = fill(f); err != nil {
		return err
	}

	if err = errors.Join(f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}

	if err = check(tmp); err != nil {
		return fmt.Errorf("the new file does not read back: %w", err)
	}

	// Everything that can fail before the rename does.
	d, err := os.Open(dir) //nolint:gosec // the operator's path
	if err != nil {
		return err
	}

	if err = os.Rename(tmp, path); err != nil {
		_ = d.Close()

		return err
	}

	if serr := errors.Join(syncDir(d), d.Close()); serr != nil {
		return fmt.Errorf("%w: %w", ErrPublished, serr)
	}

	return nil
}

// ErrPublished reports a map that is published although Build failed: only
// its survival of a crash is not certain.
var ErrPublished = errors.New("the new map is published, but a crash of the system may bring back the old one")

// syncDir makes the rename durable; tests replace it.
var syncDir = (*os.File).Sync

// verify compares the file with the sorted entries.
func verify(path string, entries []Entry) error {
	d, err := Open(path)
	if err != nil {
		return err
	}

	i := 0
	err = d.Each(func(k, v []byte) error {
		if i >= len(entries) || !bytes.Equal(k, entries[i].Key) || !bytes.Equal(v, entries[i].Value) {
			return bad("entry %d differs", i)
		}

		i++

		return nil
	})

	if err == nil && i != len(entries) {
		err = bad("%d of %d entries", i, len(entries))
	}

	return errors.Join(err, d.Close())
}
