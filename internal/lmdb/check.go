package lmdb

import (
	"bytes"
)

// walk visits a file's entries in key order.
type walk struct {
	d       *DB
	seen    []uint64 // one bit per page
	prev    []byte
	got     tree
	visit   func(key, value []byte) error
	started bool
	nul     bool
}

// check walks the whole tree.
func (d *DB) check() error {
	w := &walk{d: d}
	if err := w.all(); err != nil {
		return err
	}

	d.nul = w.nul

	return nil
}

// Each calls f for every entry in key order; the slices are valid during
// the call only.
func (d *DB) Each(f func(key, value []byte) error) error {
	w := &walk{d: d, visit: f}
	if err := w.all(); err != nil {
		return err
	}

	return d.unchanged()
}

// trimNUL drops the terminator postmap stores with a value.
func trimNUL(v []byte) []byte { return bytes.TrimSuffix(v, []byte{0}) }

// all visits the tree and compares it with its record.
func (w *walk) all() error {
	d := w.d
	w.seen = make([]uint64, d.last/64+1)

	if d.main.root == noPage {
		if d.main.entries != 0 || d.main.depth != 0 {
			return bad("entries without a tree")
		}

		return nil
	}

	if err := w.page(d.main.root, 1, nil, nil); err != nil {
		return err
	}

	if w.got.entries != d.main.entries || w.got.branches != d.main.branches || w.got.leaves != d.main.leaves || w.got.overflow != d.main.overflow {
		return bad("the tree does not match its record")
	}

	return nil
}

// mark notes n pages from no as used, each once.
func (w *walk) mark(no, n uint64) error {
	for i := no; i < no+n; i++ {
		if w.seen[i/64]&(1<<(i%64)) != 0 {
			return bad("page %d is used twice", i)
		}

		w.seen[i/64] |= 1 << (i % 64)
	}

	return nil
}

// page visits the subtree at no, whose keys lie from low up to before high.
func (w *walk) page(no uint64, depth uint16, low, high []byte) error {
	if depth > w.d.main.depth || depth > maxDepth {
		return bad("tree deeper than its record")
	}

	p, err := w.d.page(no, make([]byte, w.d.psize))
	if err != nil {
		return err
	}

	if err := w.mark(no, 1); err != nil {
		return err
	}

	if !p.branch {
		if depth != w.d.main.depth {
			return bad("page %d is a leaf at the wrong depth", no)
		}

		return w.leaf(p, low, high)
	}

	w.got.branches++

	return w.children(p, depth, low, high)
}

func (w *walk) children(p page, depth uint16, low, high []byte) error {
	if p.n < 2 {
		return bad("page %d has one child", p.no)
	}

	cur, err := p.node(0)
	if err != nil {
		return err
	}

	from := low

	for i := 1; i <= p.n; i++ {
		var next node

		to := high

		if i < p.n {
			if next, err = p.node(i); err != nil {
				return err
			}

			to = next.key

			if len(to) == 0 || bytes.Compare(to, from) <= 0 || high != nil && bytes.Compare(to, high) >= 0 {
				return bad("page %d has keys out of order", p.no)
			}
		}

		if err := w.page(cur.child, depth+1, from, to); err != nil {
			return err
		}

		cur, from = next, to
	}

	return nil
}

func (w *walk) leaf(p page, low, high []byte) error {
	w.got.leaves++

	for i := range p.n {
		n, err := p.node(i)
		if err != nil {
			return err
		}

		if len(n.key) == 0 || len(n.key) > MaxKey || bytes.Compare(n.key, low) < 0 || high != nil && bytes.Compare(n.key, high) >= 0 ||
			w.started && bytes.Compare(n.key, w.prev) <= 0 {
			return bad("page %d has keys out of order", p.no)
		}

		if err := w.terminated(n); err != nil {
			return err
		}

		w.prev, w.started = append(w.prev[:0], n.key...), true
		w.got.entries++

		if err := w.value(n); err != nil {
			return err
		}
	}

	return nil
}

// terminated recognizes a map Postfix's postmap wrote: every key and value
// ends with its C terminator. A NUL elsewhere, or on some entries only,
// would make keys no lookup matches.
func (w *walk) terminated(n node) error {
	i := bytes.IndexByte(n.key, 0)
	z := i == len(n.key)-1 && i > 0

	if i >= 0 && !z || w.started && z != w.nul {
		return bad("a key with a NUL octet that not every key ends with")
	}

	w.nul = z

	return nil
}

func (w *walk) value(n node) error {
	v := n.value

	// The NUL Postfix appends does not count.
	if n.big != 0 && int64(n.size) > MaxValue+1 || n.big != 0 && !w.nul && int64(n.size) > MaxValue {
		return bad("a value of %d octets, %d at most", n.size, MaxValue)
	}

	if n.big != 0 {
		pages, err := w.d.big(n.big, n.size)
		if err != nil {
			return err
		}

		if err := w.mark(n.big, pages); err != nil {
			return err
		}

		w.got.overflow += pages

		if w.visit != nil {
			v = make([]byte, n.size)
			if _, err := w.d.f.ReadAt(v, int64(n.big)*int64(w.d.psize)+pageHeader); err != nil { //nolint:gosec // within the file's size
				return err
			}
		}
	}

	if w.visit == nil {
		return nil
	}

	if w.nul {
		return w.visit(n.key[:len(n.key)-1], trimNUL(v))
	}

	return w.visit(n.key, v)
}
