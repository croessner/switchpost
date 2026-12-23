package queue

import (
	"cmp"
	"time"
)

// Tuning are the settings of a store's own work (M15.1); a zero one takes its
// default or, for a limit, sets none.
type Tuning struct {
	// ChunkBytes is one content row of the PostgreSQL store, ReclaimBatchBytes
	// what one of its deleting transactions covers.
	ChunkBytes, ReclaimBatchBytes int64
	// MaxStagedBytes bounds the content of prepared acceptances, which counts
	// towards the store's bytes as well.
	MaxStagedBytes int64
	// ReserveBytes is the free space the file store leaves to its own journal,
	// checkpoints and reports: below it nothing new is prepared.
	ReserveBytes int64
	// OrphanGrace is how long an acceptance's record outlives its deadline.
	OrphanGrace time.Duration
	// LeaseDuration is how long a lease holds without a renewal, LeaseMax how
	// long with them.
	LeaseDuration, LeaseMax time.Duration
}

// WithDefaults fills in what is not set.
func (t Tuning) WithDefaults() Tuning {
	t.ChunkBytes = cmp.Or(t.ChunkBytes, 1<<20)
	t.ReclaimBatchBytes = cmp.Or(t.ReclaimBatchBytes, max(16<<20, t.ChunkBytes))
	t.OrphanGrace = cmp.Or(t.OrphanGrace, OrphanGrace)
	t.LeaseDuration = cmp.Or(t.LeaseDuration, LeaseDuration)
	t.LeaseMax = cmp.Or(t.LeaseMax, LeaseMaxAttempt)

	return t
}

// Occupancy is what a store holds against its limits.
type Occupancy struct {
	// Messages counts prepared acceptances and jobs with content, Bytes their
	// content, Staged the part of it that is not published.
	Messages, Bytes, Staged int64
}
