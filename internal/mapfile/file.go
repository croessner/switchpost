package mapfile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/croessner/switchpost/internal/cdb"
	"github.com/croessner/switchpost/internal/lmdb"
)

// Map is an open map file of either format.
type Map interface {
	Get(key []byte) ([]byte, bool, error)
	Each(f func(key, value []byte) error) error
	Len() uint64
	Close() error
}

// The formats of map files, as lookup.type names them.
const (
	LMDB = "lmdb"
	CDB  = "cdb"
)

// Open opens and checks the map file of a format.
func Open(format, path string) (Map, error) {
	switch format {
	case LMDB:
		return lmdb.Open(path)
	case CDB:
		return cdb.Open(path)
	}

	return nil, fmt.Errorf("unknown map format %q", format)
}

// Damaged reports an error about the content of a file, not about reading it.
func Damaged(err error) bool { return errors.Is(err, lmdb.ErrFormat) || errors.Is(err, cdb.ErrFormat) }

// Format is the format a file name stands for: cdb by its ending, lmdb otherwise.
func Format(path string) string {
	if strings.HasSuffix(path, ".cdb") {
		return CDB
	}

	return LMDB
}

// Build writes entries to a new file of a format, reads it back and publishes it
// under path in one step (lmdb.Publish).
func Build(format, path string, entries []lmdb.Entry, mode os.FileMode) error {
	switch format {
	case LMDB:
		return lmdb.Build(path, entries, mode)
	case CDB:
		fill := func(f *os.File) error {
			return cdb.Write(f, len(entries), func(i int) (key, value []byte) { return entries[i].Key, entries[i].Value })
		}

		return lmdb.Publish(path, mode, fill, func(tmp string) error { return same(tmp, entries) })
	}

	return fmt.Errorf("unknown map format %q", format)
}

func same(path string, entries []lmdb.Entry) error {
	d, err := cdb.Open(path)
	if err != nil {
		return err
	}

	i := 0
	err = d.Each(func(k, v []byte) error {
		if i >= len(entries) || !bytes.Equal(k, entries[i].Key) || !bytes.Equal(v, entries[i].Value) {
			return fmt.Errorf("entry %d differs", i+1)
		}

		i++

		return nil
	})

	if err == nil && i != len(entries) {
		err = fmt.Errorf("%d of %d entries", i, len(entries))
	}

	return errors.Join(err, d.Close())
}
