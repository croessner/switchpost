// Package cdb reads and writes constant databases, the cdb format of D. J. Bernstein
// (https://cr.yp.to/cdb/cdb.txt), as the local map files of lookup.type cdb (M17.2).
// Postfix's cdb tables are of this format. It uses no C library, and a damaged file is
// an error, never a fault or a miss.
package cdb

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"
	"time"
)

// Limits of an entry, as in LMDB maps, and of the format itself.
const (
	MaxKey   = 511
	MaxValue = 1 << 20

	tables  = 256
	header  = tables * 8
	maxSize = math.MaxUint32
)

// ErrFormat marks a file that is no sound map.
var ErrFormat = errors.New("not a usable cdb map")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, a...))
}

var le = binary.LittleEndian

// hash is the format's hash of a key.
func hash(key []byte) uint32 {
	h := uint32(5381)
	for _, c := range key {
		h = ((h << 5) + h) ^ uint32(c)
	}

	return h
}

// table is one of the 256 hash tables: its place and its slots.
type table struct{ pos, slots uint32 }

// DB is an open map file. It keeps the file it opened: a replacement published under
// the same name does not reach it. It is safe for concurrent use.
type DB struct {
	f     *os.File
	heads [tables]table
	data  int64 // the end of the records
	n     uint64
	nul   bool // keys and values end with a NUL octet

	size int64
	mod  time.Time
}

// Open opens a map file and checks all of it: every record within the file and found
// under its key, no key twice, and no slot that leads elsewhere.
func Open(path string) (*DB, error) {
	// Without O_NONBLOCK a FIFO of that name would hang the caller.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's path
	if err != nil {
		return nil, err
	}

	d := &DB{f: f}

	if err := d.load(); err != nil {
		_ = f.Close()

		return nil, err
	}

	return d, nil
}

// Close releases the file.
func (d *DB) Close() error { return d.f.Close() }

// Len is the number of entries.
func (d *DB) Len() uint64 { return d.n }

func (d *DB) load() error {
	st, err := d.f.Stat()
	if err != nil {
		return err
	}

	if !st.Mode().IsRegular() || st.Size() < header || st.Size() > maxSize {
		return bad("no regular file of 2 KiB to 4 GiB")
	}

	d.size, d.mod = st.Size(), st.ModTime()

	var h [header]byte
	if _, err := d.f.ReadAt(h[:], 0); err != nil {
		return err
	}

	// The tables follow the records and end the file.
	d.data = d.size

	total := int64(0)

	for i := range d.heads {
		t := table{le.Uint32(h[i*8:]), le.Uint32(h[i*8+4:])}
		d.heads[i] = t

		if end := int64(t.pos) + 8*int64(t.slots); int64(t.pos) < header || end > d.size {
			return bad("hash table %d outside the file", i)
		}

		d.data = min(d.data, int64(t.pos))
		total += int64(t.slots)
	}

	if d.data+8*total != d.size {
		return bad("the hash tables do not end the file")
	}

	return d.check(total)
}

// check reads every record once and looks it up in the tables, which it holds in
// memory for that time.
func (d *DB) check(slots int64) error {
	region := make([]byte, 8*slots)
	if _, err := d.f.ReadAt(region, d.data); err != nil && (!errors.Is(err, io.EOF) || len(region) != 0) {
		return err
	}

	used := filled(region)

	d.nul = true
	longest := false // a record that fits only with the NUL Postfix appends

	err := d.each(func(at int64, key, value []byte) error {
		d.nul = d.nul && bytes.HasSuffix(key, []byte{0}) && bytes.HasSuffix(value, []byte{0})
		d.n++
		longest = longest || len(key) > MaxKey || len(value) > MaxValue

		found, err := d.find(key, func(pos int64, b []byte) error { copy(b, region[pos-d.data:]); return nil })

		switch {
		case err != nil:
			return err
		case found != at:
			return bad("the record at %d is not the one its key finds", at)
		}

		return nil
	})

	d.nul = d.nul && d.n > 0

	switch {
	case err != nil:
		return err
	case longest && !d.nul:
		return bad("a key longer than %d or a value longer than %d octets", MaxKey, MaxValue)
	case used != d.n:
		return bad("%d slots for %d records", used, d.n)
	}

	return nil
}

// filled counts the slots in use.
func filled(region []byte) uint64 {
	n := uint64(0)

	for i := 0; i < len(region); i += 8 {
		if le.Uint32(region[i+4:]) != 0 {
			n++
		}
	}

	return n
}

// each reads the records in their order in the file.
func (d *DB) each(f func(at int64, key, value []byte) error) error {
	r := bufio.NewReaderSize(io.NewSectionReader(d.f, header, d.data-header), 64<<10)

	for at := int64(header); at < d.data; {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return cut(err, at)
		}

		k, v := le.Uint32(h[:]), le.Uint32(h[4:])
		if k == 0 || k > MaxKey+1 || v > MaxValue+1 {
			return bad("the record at %d has a key of %d and a value of %d octets", at, k, v)
		}

		b := make([]byte, k+v)
		if _, err := io.ReadFull(r, b); err != nil {
			return cut(err, at)
		}

		if err := f(at, b[:k:k], b[k:]); err != nil {
			return err
		}

		at += 8 + int64(k) + int64(v)
	}

	return nil
}

func cut(err error, at int64) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return bad("the record at %d ends early", at)
	}

	return err
}

// find returns the place of the record of key, 0 without one. slot reads eight
// octets of the tables.
func (d *DB) find(key []byte, slot func(pos int64, b []byte) error) (int64, error) {
	h := hash(key)
	t := d.heads[h%tables]

	for i := range t.slots {
		var b [8]byte

		at := int64(t.pos) + 8*int64((h/tables+i)%t.slots)
		if err := slot(at, b[:]); err != nil {
			return 0, err
		}

		pos := int64(le.Uint32(b[4:]))
		if pos == 0 {
			return 0, nil // an empty slot ends the search
		}

		if le.Uint32(b[:]) != h {
			continue
		}

		if same, err := d.sameKey(pos, key); err != nil || same {
			return pos, err
		}
	}

	return 0, nil
}

func (d *DB) sameKey(pos int64, key []byte) (bool, error) {
	b := make([]byte, 8+len(key))

	if pos < header || pos+8 > d.data {
		return false, bad("a slot leads outside the records")
	}

	n, err := d.f.ReadAt(b, pos)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}

	return n >= 8 && int(le.Uint32(b)) == len(key) && n == len(b) && bytes.Equal(b[8:], key), nil
}

// unchanged reports a file rewritten in place, whose parts may belong to two
// versions.
func (d *DB) unchanged() error {
	st, err := d.f.Stat()
	if err != nil {
		return err
	}

	if st.Size() != d.size || !st.ModTime().Equal(d.mod) {
		return bad("changed in place after it was opened; publish a new file under the name instead")
	}

	return nil
}

// Get returns the value of key.
func (d *DB) Get(key []byte) ([]byte, bool, error) {
	if err := d.unchanged(); err != nil {
		return nil, false, err
	}

	if d.nul {
		key = append(bytes.Clone(key), 0)
	}

	pos, err := d.find(key, func(at int64, b []byte) error { _, err := d.f.ReadAt(b, at); return err })
	if err != nil || pos == 0 {
		return nil, false, err
	}

	var h [8]byte
	if _, err := d.f.ReadAt(h[:], pos); err != nil {
		return nil, false, err
	}

	size := le.Uint32(h[4:])
	if size > MaxValue+1 || pos+8+int64(len(key))+int64(size) > d.data {
		return nil, false, bad("the value at %d is too long", pos)
	}

	v := make([]byte, size)
	if _, err := d.f.ReadAt(v, pos+8+int64(len(key))); err != nil {
		return nil, false, err
	}

	return d.text(v), true, d.unchanged()
}

func (d *DB) text(v []byte) []byte {
	if d.nul {
		return bytes.TrimSuffix(v, []byte{0})
	}

	return v
}

// Each calls f with every entry in the order of the file.
func (d *DB) Each(f func(key, value []byte) error) error {
	return d.each(func(_ int64, key, value []byte) error { return f(d.text(key), d.text(value)) })
}

// Write writes a map of entries, whose keys differ, to w.
func Write(w io.WriteSeeker, n int, entry func(i int) (key, value []byte)) error {
	if _, err := w.Seek(header, io.SeekStart); err != nil {
		return err
	}

	type slot struct{ hash, pos uint32 }

	var byTable [tables][]slot

	b := bufio.NewWriterSize(w, 64<<10)
	pos := int64(header)

	word := func(x, y uint32) {
		_, _ = b.Write(le.AppendUint32(le.AppendUint32(nil, x), y)) // an error stays with b
	}

	for i := range n {
		k, v := entry(i)
		if len(k) == 0 || len(k) > MaxKey || len(v) > MaxValue {
			return fmt.Errorf("entry %d: a key of 1 to %d and a value of up to %d octets", i+1, MaxKey, MaxValue)
		}

		h := hash(k)
		byTable[h%tables] = append(byTable[h%tables], slot{h, uint32(pos)})

		word(uint32(len(k)), uint32(len(v))) //nolint:gosec // bounded above
		_, _ = b.Write(k)
		_, _ = b.Write(v)

		// Room for the tables too: two slots for each entry.
		if pos += 8 + int64(len(k)) + int64(len(v)); pos+16*int64(n) > maxSize {
			return errors.New("the map would be larger than 4 GiB")
		}
	}

	var heads []byte

	for _, ss := range byTable {
		heads = le.AppendUint32(le.AppendUint32(heads, uint32(pos)), uint32(2*len(ss))) //nolint:gosec // within 4 GiB

		out := make([]slot, 2*len(ss))

		for _, s := range ss {
			i := int(s.hash/tables) % len(out)
			for out[i].pos != 0 {
				i = (i + 1) % len(out)
			}

			out[i] = s
		}

		for _, s := range out {
			word(s.hash, s.pos)
		}

		pos += 8 * int64(len(out))
	}

	if err := b.Flush(); err != nil {
		return err
	}

	if _, err := w.Seek(0, io.SeekStart); err != nil {
		return err
	}

	_, err := w.Write(heads)

	return err
}
