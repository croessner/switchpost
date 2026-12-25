package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// maxReclaimBlocks bounds the blocks one reclaim transaction deletes beside its
// bytes, queue.reclaim_batch_bytes (ARCHITECTURE "PostgreSQL completion": bounded,
// resumable batches). Blocks keep the size they were written with, whatever the
// settings say now.
const maxReclaimBlocks = 1024

// Deletion kinds: the blocks of released content count in bytes, those of
// an aborted preparation in prepared_bytes.
const (
	kindContent  = "content"
	kindPrepared = "prepared"
)

// mark records qid's blocks for deletion in the same transaction as the
// state change that released the last reference (ARCHITECTURE "Releasing
// message content"). The bytes leave the counters only as the batches
// delete them, so capacity always equals what is stored.
func (s *Store) mark(ctx context.Context, tx pgx.Tx, qid, kind string) error {
	_, err := tx.Exec(ctx, `INSERT INTO sp_deletion (namespace, qid, kind, marked_at, pending)
		SELECT $1, $2, $3, $4, coalesce(sum(len), 0) FROM sp_block WHERE namespace = $1 AND qid = $2
		HAVING count(*) > 0
		ON CONFLICT (namespace, qid) DO NOTHING`, s.cfg.Namespace, qid, kind, micro(s.now()))

	return err
}

// Reclaim deletes one bounded batch of marked blocks, about
// queue.reclaim_batch_bytes across as many marks as they cover, oldest mark first,
// and reports whether more remain. The batch, the counters and the
// pending bytes change in one transaction, so a crash or a lost commit
// reply leaves them exact; a mark goes with its last block.
//
// From the first mark on the transaction holds the counters. It never waits for
// a further mark then, because the manager that holds one may be waiting for the
// counters: such a mark is that manager's work and does not count as remaining.
func (s *Store) Reclaim(ctx context.Context) (bool, error) {
	var more bool

	err := s.inTx(ctx, "reclaim", func(tx pgx.Tx) error {
		for budget := s.cfg.Tuning.ReclaimBatchBytes; budget > 0; {
			var qid, kind string

			err := tx.QueryRow(ctx, `SELECT qid, kind FROM sp_deletion WHERE namespace = $1 ORDER BY marked_at, qid LIMIT 1 FOR UPDATE SKIP LOCKED`,
				s.cfg.Namespace).Scan(&qid, &kind)
			if errors.Is(err, pgx.ErrNoRows) {
				more = false

				return nil
			}

			if err != nil {
				return err
			}

			n, left, err := s.reclaimOne(ctx, tx, qid, kind, budget)
			if err != nil {
				return err
			}

			budget -= max(n, s.cfg.Tuning.ReclaimBatchBytes/16) // many small messages are a batch too
			more = left
		}

		if !more {
			var err error

			more, err = s.anyDeletion(ctx, tx)

			return err
		}

		return nil
	})

	return more, err
}

// reclaimOne deletes about limit bytes of qid's blocks and settles its mark:
// the pending bytes shrink, or the mark goes with the last block. It returns the
// bytes deleted.
func (s *Store) reclaimOne(ctx context.Context, tx pgx.Tx, qid, kind string, limit int64) (int64, bool, error) {
	_, freed, err := s.deleteBlocks(ctx, tx, qid, kind, limit)
	if err != nil {
		return 0, false, err
	}

	var left bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sp_block WHERE namespace = $1 AND qid = $2)", s.cfg.Namespace, qid).Scan(&left); err != nil {
		return 0, false, err
	}

	if left {
		_, err = tx.Exec(ctx, "UPDATE sp_deletion SET pending = pending - $3 WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, qid, freed)
	} else {
		_, err = tx.Exec(ctx, "DELETE FROM sp_deletion WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, qid)
	}

	return freed, left, err
}

func (s *Store) anyDeletion(ctx context.Context, tx pgx.Tx) (bool, error) {
	var any bool

	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sp_deletion WHERE namespace = $1)", s.cfg.Namespace).Scan(&any)

	return any, err
}

// deleteBlocks deletes qid's blocks in sequence order until limit bytes are
// reached, at least one, and subtracts exactly the bytes deleted from the kind's
// counter.
func (s *Store) deleteBlocks(ctx context.Context, tx pgx.Tx, qid, kind string, limit int64) (int, int64, error) {
	var (
		n     int
		freed int64
	)

	if err := tx.QueryRow(ctx, `WITH d AS (DELETE FROM sp_block WHERE namespace = $1 AND qid = $2 AND seq IN (
				SELECT seq FROM (SELECT seq, sum(len) OVER (ORDER BY seq) - len AS before
					FROM (SELECT seq, len FROM sp_block WHERE namespace = $1 AND qid = $2 ORDER BY seq LIMIT $4) f) b WHERE before < $3)
			RETURNING len)
		SELECT count(*), coalesce(sum(len), 0) FROM d`, s.cfg.Namespace, qid, limit, maxReclaimBlocks).Scan(&n, &freed); err != nil {
		return 0, 0, err
	}

	column := "bytes"
	if kind == kindPrepared {
		column = "prepared_bytes"
	}

	_, err := tx.Exec(ctx, "UPDATE sp_counter SET "+column+" = "+column+" - $2 WHERE namespace = $1", s.cfg.Namespace, freed)

	return n, freed, err
}

// purge deletes a prepared acceptance's blocks in bounded transactions,
// for a write that starts over on the same acceptance (its queue ID stays,
// so the blocks cannot be marked for later). Each batch checks that the
// acceptance is still prepared and writer's.
func (s *Store) purge(ctx context.Context, acc queue.AcceptanceID, writer string) error {
	for {
		var n int

		err := s.inTx(ctx, "purge content", func(tx pgx.Tx) error {
			var qid string

			err := tx.QueryRow(ctx, "SELECT qid FROM sp_acceptance WHERE namespace = $1 AND acc = $2 AND state = 'prepared' AND writer = $3 FOR UPDATE",
				s.cfg.Namespace, string(acc), writer).Scan(&qid)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // released or aborted: nothing of ours to purge
			}

			if err != nil {
				return err
			}

			n, _, err = s.deleteBlocks(ctx, tx, qid, kindPrepared, s.cfg.Tuning.ReclaimBatchBytes)

			return err
		})
		if err != nil || n == 0 {
			return err
		}
	}
}

// Deletion reports the bytes marked for deletion and the time of the
// oldest mark, zero when nothing is pending (docs/telemetry.md).
func (s *Store) Deletion(ctx context.Context) (int64, time.Time, error) {
	var (
		bytes  int64
		oldest *int64
	)

	err := s.inTx(ctx, "deletion", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT coalesce(sum(pending), 0), min(marked_at) FROM sp_deletion WHERE namespace = $1",
			s.cfg.Namespace).Scan(&bytes, &oldest)
	})
	if err != nil || oldest == nil {
		return bytes, time.Time{}, err
	}

	return bytes, fromMicro(*oldest), nil
}

// Inventory counts the open work as of now (queue.Store.Inventory) in
// one snapshot: recipients by state, the oldest due one, held jobs and
// their content.
func (s *Store) Inventory(ctx context.Context, now time.Time) (queue.Inventory, error) {
	inv := queue.Inventory{Recipients: map[queue.State]int64{}}

	var oldestDue, oldestHeld *int64

	var held, ready, active, deferred, uncertain int64

	// One statement, so one snapshot under READ COMMITTED: one pass over the open recipients for the counts and the due
	// age, and the held ones through sp_recipient_held.
	err := s.inTx(ctx, "inventory", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `WITH h AS (
				SELECT qid, paused_at FROM sp_recipient
				WHERE namespace = $1 AND cardinality(locks) > 0 AND state NOT IN ('delivered', 'relayed', 'failed'))
			SELECT o.held, o.ready, o.active, o.deferred, o.uncertain, o.messages, o.due,
				(SELECT count(DISTINCT qid) FROM h),
				(SELECT coalesce(sum(len), 0) FROM sp_job j WHERE j.namespace = $1 AND j.qid IN (SELECT qid FROM h)),
				(SELECT min(paused_at) FROM h)
			FROM (SELECT
				count(*) FILTER (WHERE cardinality(locks) > 0) AS held,
				count(*) FILTER (WHERE cardinality(locks) = 0 AND state = 'ready') AS ready,
				count(*) FILTER (WHERE cardinality(locks) = 0 AND state = 'active') AS active,
				count(*) FILTER (WHERE cardinality(locks) = 0 AND state = 'deferred') AS deferred,
				count(*) FILTER (WHERE cardinality(locks) = 0 AND state = 'uncertain') AS uncertain,
				count(DISTINCT qid) AS messages,
				min(due) FILTER (WHERE cardinality(locks) = 0 AND state IN ('ready', 'deferred') AND token IS NULL AND due IS NOT NULL AND due <= $2) AS due
				FROM sp_recipient WHERE namespace = $1 AND state NOT IN ('delivered', 'relayed', 'failed')) o`,
			s.cfg.Namespace, micro(now)).Scan(&held, &ready, &active, &deferred, &uncertain, &inv.Messages, &oldestDue, &inv.HeldMessages, &inv.HeldBytes, &oldestHeld)
	})

	for st, n := range map[queue.State]int64{queue.StateHeld: held, queue.StateReady: ready, queue.StateActive: active, queue.StateDeferred: deferred, queue.StateUncertain: uncertain} {
		if n > 0 {
			inv.Recipients[st] = n
		}
	}

	if err != nil {
		return queue.Inventory{}, err
	}

	if oldestDue != nil {
		inv.OldestDue = fromMicro(*oldestDue)
	}

	if oldestHeld != nil {
		inv.OldestHeld = fromMicro(*oldestHeld)
	}

	return inv, nil
}
