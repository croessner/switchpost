package lookup

import (
	"context"
	"errors"
	"sync"

	"github.com/croessner/switchpost/internal/lmdb"
)

// LMDB is a map in an immutable local file (M9.1). It keeps the file it
// opened until the last user closed it, whatever is published under the
// name meanwhile.
type LMDB struct {
	db    *lmdb.DB
	files *Files
	path  string
	users int // guarded by files.mu
}

// Files opens each map file once for one configuration generation: every
// consumer of a path, a rule and Lua's lookup.get alike, reads the same
// version of the map.
type Files struct {
	mu   sync.Mutex
	open map[string]*LMDB
}

// Open opens and checks the whole file, or returns the reader the
// generation already has.
func (f *Files) Open(path string) (*LMDB, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if m := f.open[path]; m != nil {
		m.users++

		return m, nil
	}

	db, err := lmdb.Open(path)
	if err != nil {
		return nil, err
	}

	if f.open == nil {
		f.open = map[string]*LMDB{}
	}

	m := &LMDB{db: db, files: f, path: path, users: 1}
	f.open[path] = m

	return m, nil
}

// Close ends one use; the last one releases the file.
func (m *LMDB) Close() {
	m.files.mu.Lock()
	defer m.files.mu.Unlock()

	if m.users--; m.users == 0 {
		delete(m.files.open, m.path)

		_ = m.db.Close()
	}
}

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
