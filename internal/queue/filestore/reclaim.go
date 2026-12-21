package filestore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// reclaimFiles bounds the content files one Reclaim removes.
const reclaimFiles = 16

// Reclaim removes up to reclaimFiles marked content files, makes the
// removal durable, then records it; it reports whether more remain. A
// crash before the record repeats the removal, which finds nothing.
func (s *Store) Reclaim() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return false, queue.ErrFailed
	}

	qids := make([]string, 0, len(s.st.Pending))
	for qid := range s.st.Pending {
		qids = append(qids, qid)
	}

	sort.Slice(qids, func(a, b int) bool {
		pa, pb := s.st.Pending[qids[a]], s.st.Pending[qids[b]]
		if !pa.At.Equal(pb.At) {
			return pa.At.Before(pb.At)
		}

		return qids[a] < qids[b]
	})

	if len(qids) > reclaimFiles {
		qids = qids[:reclaimFiles]
	}

	if len(qids) == 0 {
		return false, nil
	}

	// Only a removed or absent file counts as deleted; any other failure
	// keeps the mark and its bytes.
	for _, qid := range qids {
		if err := os.Remove(s.contentPath(qid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true, fmt.Errorf("queue %s: content not deleted: %w", qid, err)
		}
	}

	// The removals are durable before the records.
	if err := syncDir(filepath.Join(s.cfg.Dir, dirContent), s.cfg.Sync); err != nil {
		return false, s.fail(err)
	}

	for _, qid := range qids {
		if err := s.commit(&record{T: recDeleted, QID: qid}); err != nil {
			return false, err
		}
	}

	return len(s.st.Pending) > 0, nil
}

// Deletion reports the bytes marked for deletion and the oldest mark.
func (s *Store) Deletion() (int64, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		bytes  int64
		oldest time.Time
	)

	for _, p := range s.st.Pending {
		bytes += p.Bytes

		if oldest.IsZero() || p.At.Before(oldest) {
			oldest = p.At
		}
	}

	return bytes, oldest
}

// Inventory counts the open work as of now (queue.Store.Inventory).
// The walk holds the store lock for one pass over every job; the queue
// manager reads it every 10 s.
func (s *Store) Inventory(now time.Time) queue.Inventory {
	s.mu.Lock()
	defer s.mu.Unlock()

	inv := queue.Inventory{Recipients: map[queue.State]int64{}}

	for _, j := range s.st.Jobs {
		open, held := false, false

		for _, r := range j.Rcpts {
			if r.State.Final() {
				continue
			}

			open = true

			if r.Held() {
				held = true
				inv.Recipients[queue.StateHeld]++

				inv.OldestHeld = earliest(inv.OldestHeld, r.PausedAt)

				continue
			}

			inv.Recipients[r.State]++

			if (r.State == queue.StateReady || r.State == queue.StateDeferred) && r.Token == "" && !r.Due.After(now) {
				inv.OldestDue = earliest(inv.OldestDue, r.Due)
			}
		}

		if open {
			inv.Messages++
		}

		if held {
			inv.HeldMessages++
			inv.HeldBytes += j.Len
		}
	}

	return inv
}

// earliest is the earlier of a and t, ignoring a zero t (never due or paused) and treating a zero a as none yet.
func earliest(a, t time.Time) time.Time {
	if t.IsZero() || (!a.IsZero() && !t.Before(a)) {
		return a
	}

	return t
}
