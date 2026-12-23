package lookup

import (
	"context"
	"sync"

	"github.com/croessner/switchpost/internal/mapfile"
)

// File is a map in an immutable local file (M9.1). It keeps the file it
// opened until the last user closed it, whatever is published under the
// name meanwhile.
type File struct {
	db    mapfile.Map
	files *Files
	path  string
	users int // guarded by files.mu
}

// Files opens each map file once for one configuration generation: every
// consumer of a path, a rule and Lua's lookup.get alike, reads the same
// version of the map.
type Files struct {
	mu   sync.Mutex
	open map[string]*File
}

// Open opens and checks the whole file, or returns the reader the
// generation already has.
func (f *Files) Open(format, path string) (*File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	key := format + ":" + path

	if m := f.open[key]; m != nil {
		m.users++

		return m, nil
	}

	db, err := mapfile.Open(format, path)
	if err != nil {
		return nil, err
	}

	if f.open == nil {
		f.open = map[string]*File{}
	}

	m := &File{db: db, files: f, path: key, users: 1}
	f.open[key] = m

	return m, nil
}

// Close ends one use; the last one releases the file.
func (m *File) Close() {
	m.files.mu.Lock()
	defer m.files.mu.Unlock()

	if m.users--; m.users == 0 {
		delete(m.files.open, m.path)

		_ = m.db.Close()
	}
}

// Lookup returns the entry's value. A damaged or rewritten file is a
// contract error and a failed read unavailable, never a miss.
func (m *File) Lookup(ctx context.Context, key string) Result {
	if ctx.Err() != nil {
		return Result{Kind: Timeout, Detail: "deadline"}
	}

	v, ok, err := m.db.Get([]byte(key))

	switch {
	case mapfile.Damaged(err):
		return Result{Kind: Contract, Detail: err.Error()}
	case err != nil:
		return Result{Kind: Unavailable, Detail: "reading the map file failed"}
	case !ok:
		return Result{Kind: Miss}
	default:
		return Result{Kind: Hit, Value: v}
	}
}
