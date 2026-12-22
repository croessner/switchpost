package lmdb

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// DB is an open map file. It keeps the file it opened: a replacement
// published under the same name does not reach it. It is safe for
// concurrent use.
type DB struct {
	f     *os.File
	psize int
	last  uint64 // the last page in use
	main  tree
	nul   bool // keys and values end with a NUL octet (postmap)

	size int64
	mod  time.Time
	buf  sync.Pool
}

// Open opens a map file and checks all of it: every page reached once and
// within the file, every node inside its page, keys in order and as many
// as recorded.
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
func (d *DB) Len() uint64 { return d.main.entries }

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, a...))
}

func (d *DB) load() error {
	st, err := d.f.Stat()
	if err != nil {
		return err
	}

	if !st.Mode().IsRegular() {
		return bad("no regular file")
	}

	d.size, d.mod = st.Size(), st.ModTime()

	if err := d.meta(); err != nil {
		return err
	}

	if d.main.flags != 0 {
		return bad("duplicate or integer keys are not supported")
	}

	if err := d.check(); err != nil {
		return err
	}

	return d.unchanged()
}

// meta reads the two meta pages and takes the one of the later
// transaction, as LMDB does.
func (d *DB) meta() error {
	head := make([]byte, pageHeader+metaSize)

	psize, err := d.pageSize(head)
	if err != nil {
		return err
	}

	d.psize = int(psize)
	d.buf.New = func() any { b := make([]byte, d.psize); return &b }

	var (
		newest uint64
		found  bool
	)

	for i := range int64(2) {
		if _, err := d.f.ReadAt(head, i*int64(psize)); err != nil {
			return bad("shorter than two meta pages")
		}

		m := head[pageHeader:]
		if le.Uint64(head) != uint64(i) || le.Uint16(head[10:])&pageMeta == 0 || le.Uint32(m) != magic || le.Uint32(m[4:]) != version {
			return bad("meta page %d", i)
		}

		if txn := le.Uint64(m[128:]); !found || txn > newest {
			found, newest = true, txn
			d.main, d.last = readTree(m[24+dbSize:]), le.Uint64(m[120:])
		}
	}

	if d.last < 1 || d.last >= uint64(d.size)/uint64(psize) { //nolint:gosec // a file size
		return bad("the file ends before its last page")
	}

	return nil
}

// pageSize reads the page size from the first meta page.
func (d *DB) pageSize(head []byte) (uint32, error) {
	if _, err := d.f.ReadAt(head, 0); err != nil {
		return 0, bad("shorter than a meta page")
	}

	if le.Uint32(head[pageHeader:]) != magic {
		return 0, bad("no LMDB file of a 64-bit little-endian system")
	}

	psize := le.Uint32(head[pageHeader+24:])
	if psize < minPageSize || psize > maxPageSize || psize&(psize-1) != 0 {
		return 0, bad("page size %d", psize)
	}

	return psize, nil
}

// unchanged reports a file rewritten in place, whose pages may belong to
// two versions.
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

// page reads page no into b and checks its header.
func (d *DB) page(no uint64, b []byte) (page, error) {
	if no < 2 || no > d.last {
		return page{}, bad("page %d out of range", no)
	}

	if _, err := d.f.ReadAt(b, int64(no)*int64(d.psize)); err != nil { //nolint:gosec // within the file's size
		if errors.Is(err, io.EOF) {
			return page{}, bad("page %d ends early", no)
		}

		return page{}, err
	}

	p := page{b: b, no: no, branch: le.Uint16(b[10:]) == pageBranch}

	if le.Uint64(b) != no || !p.branch && le.Uint16(b[10:]) != pageLeaf {
		return page{}, bad("page %d has a foreign header", no)
	}

	lower, upper := int(le.Uint16(b[12:])), int(le.Uint16(b[14:]))
	if lower < pageHeader || lower%2 != 0 || lower > upper || upper > d.psize {
		return page{}, bad("page %d has invalid bounds", no)
	}

	if p.n, p.upper = (lower-pageHeader)/2, upper; p.n == 0 {
		return page{}, bad("page %d is empty", no)
	}

	return p, nil
}

// page is a checked branch or leaf page.
type page struct {
	b      []byte
	no     uint64
	n      int
	upper  int
	branch bool
}

// node is one entry of a page: a child page of a branch, or a value.
type node struct {
	key   []byte
	child uint64
	value []byte // within the page
	big   uint64 // first overflow page, 0 without
	size  int
}

func (p page) node(i int) (node, error) {
	off := int(le.Uint16(p.b[pageHeader+2*i:]))
	if off < p.upper || off+nodeHeader > len(p.b) {
		return node{}, bad("page %d node %d out of range", p.no, i)
	}

	h := p.b[off:]
	lo, hi, flags, ksize := le.Uint16(h), le.Uint16(h[2:]), le.Uint16(h[4:]), int(le.Uint16(h[6:]))

	if nodeHeader+ksize > len(h) {
		return node{}, bad("page %d node %d key ends early", p.no, i)
	}

	n := node{key: h[nodeHeader : nodeHeader+ksize]}

	if p.branch {
		n.child = uint64(lo) | uint64(hi)<<16 | uint64(flags)<<32

		return n, nil
	}

	n.size = int(lo) | int(hi)<<16
	rest := h[nodeHeader+ksize:]

	switch {
	case flags == nodeBig && len(rest) >= 8:
		if n.big = le.Uint64(rest); n.big < 2 {
			return node{}, bad("page %d node %d value out of range", p.no, i)
		}
	case flags == 0 && n.size <= len(rest):
		n.value = rest[:n.size]
	default:
		return node{}, bad("page %d node %d value or kind", p.no, i)
	}

	return n, nil
}

// overflowPages is the number of pages of a value of n octets.
func (d *DB) overflowPages(n int) uint64 {
	return uint64((pageHeader + n + d.psize - 1) / d.psize) //nolint:gosec // positive
}

// big checks the overflow run at no and returns its number of pages.
func (d *DB) big(no uint64, size int) (uint64, error) {
	want := d.overflowPages(size)

	if no > d.last || want > d.last-no+1 {
		return 0, bad("value at page %d out of range", no)
	}

	var h [pageHeader]byte
	if _, err := d.f.ReadAt(h[:], int64(no)*int64(d.psize)); err != nil { //nolint:gosec // within the file's size
		return 0, err
	}

	have := uint64(le.Uint32(h[12:]))
	if le.Uint64(h[:]) != no || le.Uint16(h[10:]) != pageOverflow || have < want || have > d.last-no+1 {
		return 0, bad("value at page %d has a foreign header", no)
	}

	return have, nil
}

// Get returns the value of key and whether the map has it. An error never
// means a missing key.
func (d *DB) Get(key []byte) ([]byte, bool, error) {
	if d.main.root == noPage || len(key) == 0 || len(key) > MaxKey || bytes.IndexByte(key, 0) >= 0 {
		return nil, false, d.unchanged()
	}

	if d.nul {
		key = append(bytes.Clone(key), 0)
	}

	b := d.buf.Get().(*[]byte) //nolint:forcetypeassert // New returns nothing else
	defer d.buf.Put(b)

	v, ok, err := d.get(key, *b)
	if err != nil {
		return nil, false, err
	}

	// After the read, so that a page of a rewritten file is never used.
	if err := d.unchanged(); err != nil {
		return nil, false, err
	}

	if d.nul {
		v = trimNUL(v)
	}

	return v, ok, nil
}

func (d *DB) get(key, b []byte) ([]byte, bool, error) {
	no := d.main.root

	for range maxDepth {
		p, err := d.page(no, b)
		if err != nil {
			return nil, false, err
		}

		n, exact, err := p.search(key)
		if err != nil {
			return nil, false, err
		}

		if p.branch {
			no = n.child

			continue
		}

		if !exact {
			return nil, false, nil
		}

		if n.big == 0 {
			return bytes.Clone(n.value), true, nil
		}

		if _, err := d.big(n.big, n.size); err != nil {
			return nil, false, err
		}

		v := make([]byte, n.size)
		_, err = d.f.ReadAt(v, int64(n.big)*int64(d.psize)+pageHeader) //nolint:gosec // within the file's size

		return v, err == nil, err
	}

	return nil, false, bad("tree too deep")
}

// search returns the leaf node of key, or the branch node whose subtree
// holds it.
func (p page) search(key []byte) (node, bool, error) {
	// A branch's first key is not used: LMDB leaves it empty.
	lo, hi := 0, p.n
	if p.branch {
		lo = 1
	}

	for lo < hi {
		mid := (lo + hi) / 2

		n, err := p.node(mid)
		if err != nil {
			return node{}, false, err
		}

		switch c := bytes.Compare(n.key, key); {
		case c == 0:
			return n, true, nil
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}

	if !p.branch {
		return node{}, false, nil
	}

	n, err := p.node(lo - 1)

	return n, false, err
}
