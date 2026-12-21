package cleanup

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// TestStagingMinFree: below cleanup.staging.min_free_bytes a message is
// refused as full before any content, an unreadable file system as
// unavailable, and enough space lets it start (Postfix queue_minfree).
func TestStagingMinFree(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	type answer struct {
		free int64
		err  error
	}

	var cur atomic.Pointer[answer]

	f := newCleanup(t, dir, qs, func(c *Config) {
		c.StagingMinFree = 1 << 20
		c.FreeBytes = func(string) (int64, error) { a := cur.Load(); return a.free, a.err }
	})

	for _, tc := range []struct {
		name string
		free int64
		err  error
		want string
	}{
		{"short", 1<<20 - 1, nil, cleanupwire.CodeFull},
		{"unreadable", 1 << 30, errors.New("statfs"), cleanupwire.CodeUnavailable},
		{"enough", 1 << 20, nil, ""},
	} {
		cur.Store(&answer{tc.free, tc.err})

		r := f.dial()
		r.send(cleanupwire.OpBegin, begin("a@example.test"))

		m := r.read()
		if tc.want == "" {
			if m.Op != cleanupwire.OpReady {
				t.Errorf("%s: %q", tc.name, m.Op)
			}

			continue
		}

		if code := r.errCode(m); code != tc.want {
			t.Errorf("%s: code %q", tc.name, code)
		}
	}

	if n, err := statfsFree(dir); err != nil || n <= 0 {
		t.Errorf("statfs: %d %v", n, err)
	}
}
