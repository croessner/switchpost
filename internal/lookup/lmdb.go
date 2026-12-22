package lookup

import (
	"context"
	"errors"

	"github.com/croessner/switchpost/internal/lmdb"
)

// LMDB is a map in an immutable local file (M9.1). It keeps the file it
// opened until Close, whatever is published under the name meanwhile.
type LMDB struct {
	db *lmdb.DB
}

// OpenLMDB opens and checks the whole file.
func OpenLMDB(path string) (*LMDB, error) {
	db, err := lmdb.Open(path)
	if err != nil {
		return nil, err
	}

	return &LMDB{db: db}, nil
}

// Close releases the file.
func (m *LMDB) Close() { _ = m.db.Close() }

// Lookup returns the entry's value. A damaged or rewritten file is a
// contract error and a failed read unavailable, never a miss.
func (m *LMDB) Lookup(ctx context.Context, key string) Result {
	if ctx.Err() != nil {
		return Result{Kind: Timeout, Detail: "deadline"}
	}

	v, ok, err := m.db.Get([]byte(key))

	switch {
	case errors.Is(err, lmdb.ErrFormat):
		return Result{Kind: Contract, Detail: err.Error()}
	case err != nil:
		return Result{Kind: Unavailable, Detail: "reading the map file failed"}
	case !ok:
		return Result{Kind: Miss}
	default:
		return Result{Kind: Hit, Value: v}
	}
}
