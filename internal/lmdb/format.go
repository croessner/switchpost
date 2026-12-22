// Package lmdb reads and writes the files of the Lightning Memory-Mapped
// Database (LMDB, data version 1) that SwitchPost uses as immutable local
// maps (M9.1, ARCHITECTURE "Common lookup interface for gRPC and
// Socketmap"). It is no database: a file is written once by Build and never
// changed, and DB only reads.
//
// The package implements the format instead of binding the C library: the
// programs are built without cgo, and the library trusts a file's contents,
// so that a damaged one can end the process that maps it. Here every offset
// is checked and a damaged file is an error.
package lmdb

import (
	"encoding/binary"
	"errors"
)

// The layout of a 64-bit little-endian file (lmdb.h, mdb.c of LMDB 0.9):
// two meta pages, then the pages of the B+tree.
const (
	magic   = 0xBEEFC0DE
	version = 1

	pageHeader = 16
	nodeHeader = 8
	metaSize   = 136
	dbSize     = 48

	// MaxKey is the longest key LMDB stores by default.
	MaxKey = 511

	minPageSize = 512
	maxPageSize = 64 << 10

	noPage = ^uint64(0)
)

// Page flags.
const (
	pageBranch   = 0x01
	pageLeaf     = 0x02
	pageOverflow = 0x04
	pageMeta     = 0x08
)

// nodeBig marks a leaf node whose value lies on overflow pages.
const nodeBig = 0x01

// integerKey is the flag of the free-page database in the meta page.
const integerKey = 0x08

// maxDepth bounds a search; LMDB's own cursor stack has 32 levels.
const maxDepth = 32

var le = binary.LittleEndian

// ErrFormat is a file that is no usable map: damaged, incomplete, changed
// or of an unsupported kind.
var ErrFormat = errors.New("lmdb: not a usable map file")

// tree is one database's record in the meta page.
type tree struct {
	flags    uint16
	depth    uint16
	branches uint64
	leaves   uint64
	overflow uint64
	entries  uint64
	root     uint64
}

func readTree(b []byte) tree {
	return tree{
		flags: le.Uint16(b[4:]), depth: le.Uint16(b[6:]), branches: le.Uint64(b[8:]), leaves: le.Uint64(b[16:]),
		overflow: le.Uint64(b[24:]), entries: le.Uint64(b[32:]), root: le.Uint64(b[40:]),
	}
}

func (t tree) write(b []byte, pad uint32) {
	le.PutUint32(b, pad)
	le.PutUint16(b[4:], t.flags)
	le.PutUint16(b[6:], t.depth)
	le.PutUint64(b[8:], t.branches)
	le.PutUint64(b[16:], t.leaves)
	le.PutUint64(b[24:], t.overflow)
	le.PutUint64(b[32:], t.entries)
	le.PutUint64(b[40:], t.root)
}
