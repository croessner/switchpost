package pgstore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// The PostgreSQL store's side of a move (M15.5). The phase stands with the
// namespace's owner, so taking the namespace and looking at it are one step.

// inService refuses a namespace that is part of a move to everyone but the move.
func (s *Store) inService(ctx context.Context, tx pgx.Tx) error {
	phase, err := s.phase(ctx, tx)
	if err == nil && phase.Phase != "" && !s.cfg.moving {
		return fmt.Errorf("%w: namespace %q is %s", queue.ErrMoved, s.cfg.Namespace, phase.Phase)
	}

	return err
}

func (s *Store) phase(ctx context.Context, tx pgx.Tx) (queue.MovePhase, error) {
	var phase string

	err := tx.QueryRow(ctx, "SELECT phase FROM sp_owner WHERE namespace = $1", s.cfg.Namespace).Scan(&phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return queue.MovePhase{}, nil
	}

	return queue.ParseMovePhase(phase), err
}

func (s *Store) setPhase(ctx context.Context, phase queue.MovePhase) error {
	return s.inTx(ctx, "phase", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sp_owner SET phase = $2 WHERE namespace = $1", s.cfg.Namespace, phase.String())

		return err
	})
}

// Phase is the move phase of cfg's namespace.
func Phase(ctx context.Context, cfg Config) (queue.MovePhase, error) {
	var phase queue.MovePhase

	s, err := openMoving(ctx, cfg)
	if err != nil {
		return phase, err
	}

	defer func() { _ = s.Close() }()

	err = s.inTx(ctx, "phase", func(tx pgx.Tx) error {
		phase, err = s.phase(ctx, tx)

		return err
	})

	return phase, err
}

func openMoving(ctx context.Context, cfg Config) (*Store, error) {
	cfg.Shared, cfg.moving = false, true

	return Open(ctx, cfg)
}

// Source opens the namespace to be moved, as its only owner.
func Source(ctx context.Context, cfg Config) (queue.Movable, error) {
	cfg.Shared = false

	return Open(ctx, cfg)
}

// namespaceTables hold a namespace's queue; sp_owner and sp_counter stay.
var namespaceTables = []string{
	"sp_acceptance", "sp_block", "sp_job", "sp_recipient", "sp_lease", "sp_deletion", "sp_quota", "sp_event", "sp_copy_failure", "sp_copy_receipt", "sp_pace", "sp_submission_status", "sp_submission",
}

// Target opens an empty namespace to be filled. What an unfinished move or one
// that led away from here left is removed; a queue in use never is.
func Target(ctx context.Context, cfg Config, from, discard string) (queue.MoveTarget, error) {
	s, err := openMoving(ctx, cfg)
	if err != nil {
		return nil, err
	}

	var refused error

	err = s.inTx(ctx, "empty", func(tx pgx.Tx) error {
		phase, err := s.phase(ctx, tx)
		if err != nil {
			return err
		}

		if refused = phase.Fillable(from, discard); refused != nil {
			return queue.ErrConflict
		}

		if phase.Phase == "" {
			var used bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sp_job WHERE namespace = $1) OR EXISTS (SELECT 1 FROM sp_acceptance WHERE namespace = $1) OR EXISTS (SELECT 1 FROM sp_submission WHERE namespace = $1)", s.cfg.Namespace).Scan(&used); err != nil {
				return err
			}

			if used {
				refused = errors.New("it holds a queue already")

				return queue.ErrConflict
			}
		}

		_, err = tx.Exec(ctx, "UPDATE sp_owner SET phase = $2 WHERE namespace = $1", s.cfg.Namespace, queue.PhaseImporting)

		return err
	})
	if err == nil {
		err = s.wipe(ctx)
	}

	if err != nil {
		_ = s.Close()

		return nil, cmp.Or(refused, err)
	}

	return s, nil
}

// wipe empties the tables one after the other: each may take its time.
func (s *Store) wipe(ctx context.Context) error {
	for _, table := range namespaceTables {
		for more := true; more; {
			err := s.inTx(ctx, "wipe", func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE ctid = ANY (ARRAY(SELECT ctid FROM "+table+" WHERE namespace = $1 LIMIT 1000))", s.cfg.Namespace)
				more = tag.RowsAffected() > 0

				return err
			})
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// Activate opens a complete target for service.
func Activate(ctx context.Context, cfg Config) error {
	s, err := openMoving(ctx, cfg)
	if err != nil {
		return err
	}

	return errors.Join(s.setPhase(ctx, queue.MovePhase{}), s.Close())
}

// Retire is queue.Movable's.
func (s *Store) Retire(ctx context.Context, id string) error {
	return s.setPhase(ctx, queue.MovePhase{Phase: queue.PhaseMoved, ID: id})
}

// MovedJobs is queue.Movable's.
func (s *Store) MovedJobs(ctx context.Context, after queue.QueueID, limit int) ([]queue.MovedJob, error) {
	type row struct {
		qid      string
		deadline *int64
	}

	var list []row

	err := s.inTx(ctx, "moved jobs", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT j.qid, (SELECT a.deadline FROM sp_acceptance a WHERE a.namespace = j.namespace AND a.acc = j.acc)
			FROM sp_job j WHERE j.namespace = $1 AND j.qid COLLATE "C" > $2 ORDER BY j.qid COLLATE "C" LIMIT $3`, s.cfg.Namespace, string(after), limit)
		if err != nil {
			return err
		}

		list, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row

			err := r.Scan(&x.qid, &x.deadline)

			return x, err
		})

		return err
	})
	if err != nil {
		return nil, err
	}

	out := make([]queue.MovedJob, 0, len(list))

	for _, x := range list {
		m := queue.MovedJob{Deadline: optMicro(x.deadline)}

		if m.Job, _, err = s.Job(ctx, queue.QueueID(x.qid)); err != nil {
			return nil, err
		}

		if m.Events, err = s.Events(ctx, queue.QueueID(x.qid), 0, len(m.Job.Rcpts)); err != nil {
			return nil, err
		}

		out = append(out, m)
	}

	return out, nil
}

// MovedContent is queue.Movable's.
func (s *Store) MovedContent(ctx context.Context, qid queue.QueueID) (io.ReadCloser, error) {
	j, ok, err := s.Job(ctx, qid)
	if err != nil {
		return nil, err
	}

	if !ok || j.ContentReleased {
		return nil, queue.ErrNoJob
	}

	return &reader{s: s, qid: string(qid), left: j.Len}, nil
}

// Ledger is queue.Movable's.
func (s *Store) Ledger(ctx context.Context) (queue.Ledger, error) {
	var l queue.Ledger

	err := s.inTx(ctx, "ledger", func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT cursor, attempt FROM sp_counter WHERE namespace = $1", s.cfg.Namespace).Scan(&l.Cursor, &l.Attempt); err != nil {
			return err
		}

		var (
			a  queue.MovedAbort
			r  queue.MovedReceipt
			c  queue.MovedCharge
			f  queue.CopyFailure
			at int64
		)

		for _, q := range []struct {
			sql  string
			into []any
			add  func() error
		}{
			{"SELECT acc, deadline FROM sp_acceptance WHERE namespace = $1 AND state <> 'released' ORDER BY acc", []any{&a.Acc, &at}, func() error {
				a.Deadline = fromMicro(at)
				l.Aborted = append(l.Aborted, a)

				return nil
			}},
			{"SELECT id, binding, qid, expires FROM sp_copy_receipt WHERE namespace = $1 ORDER BY id", []any{&r.ID, &r.Binding, &r.QID, &at}, func() error {
				r.Expires = fromMicro(at)
				l.Receipts = append(l.Receipts, r)

				return nil
			}},
			{"SELECT key, at, messages, accepted, final, bytes FROM sp_quota WHERE namespace = $1 ORDER BY key, at", []any{&c.Key, &at, &c.Event.Messages, &c.Event.Accepted, &c.Event.Final, &c.Event.Bytes}, func() error {
				c.Event.At = fromMicro(at)
				l.Charges = append(l.Charges, c)

				return nil
			}},
			{"SELECT seq, qid, r, route, code, enhanced, reason, at, escalated FROM sp_copy_failure WHERE namespace = $1 ORDER BY seq", []any{&f.Seq, &f.QID, &f.Recipient, &f.Route, &f.Code, &f.Enhanced, &f.Reason, &at, &f.Escalated}, func() error {
				f.At = fromMicro(at)
				l.Copies = append(l.Copies, f)

				return nil
			}},
		} {
			rows, err := tx.Query(ctx, q.sql, s.cfg.Namespace)
			if err != nil {
				return err
			}

			if _, err := pgx.ForEachRow(rows, q.into, q.add); err != nil {
				return err
			}
		}

		var err error

		l.Submissions, err = s.movedSubmissions(ctx, tx)

		return err
	})

	return l, err
}

// TakeJob is queue.MoveTarget's: the content in groups, then the job, which alone
// makes them one.
func (s *Store) TakeJob(ctx context.Context, m queue.MovedJob, content io.Reader) error {
	j := m.Job

	if content != nil {
		if err := s.takeBlocks(ctx, j.QID, content); err != nil {
			return err
		}
	}

	return s.inTx(ctx, "take job", func(tx pgx.Tx) error {
		if content != nil {
			if err := s.blocksComplete(ctx, tx, j.QID, j.Len); err != nil {
				return err
			}
		}

		if _, err := tx.Exec(ctx, "INSERT INTO sp_acceptance (namespace, acc, qid, state, deadline, len, sum, env_sum) VALUES ($1, $2, $3, 'released', $4, $5, $6, $7)",
			s.cfg.Namespace, j.Acc, j.QID, micro(m.Deadline), j.Len, j.Sum, envSum(j.Env)); err != nil {
			return err
		}

		for _, e := range m.Events {
			if err := s.insertEvent(ctx, tx, j.QID, e); err != nil {
				return err
			}
		}

		return s.insertJob(ctx, tx, j)
	})
}

func (s *Store) takeBlocks(ctx context.Context, qid string, content io.Reader) error {
	for seq := 0; ; seq += groupBlocks {
		group, err := readGroup(content, s.cfg.Tuning.ChunkBytes)
		if err != nil || len(group) == 0 {
			return err
		}

		err = s.inTx(ctx, "take content", func(tx pgx.Tx) error { return s.insertBlocks(ctx, tx, qid, seq, group) })
		if err != nil {
			return err
		}
	}
}

// Complete is queue.MoveTarget's.
func (s *Store) Complete(ctx context.Context, l queue.Ledger, done queue.MovePhase) error {
	return s.inTx(ctx, "complete", func(tx pgx.Tx) error {
		ns := s.cfg.Namespace

		for _, a := range l.Aborted {
			if _, err := tx.Exec(ctx, "INSERT INTO sp_acceptance (namespace, acc, state, deadline) VALUES ($1, $2, 'aborted', $3)", ns, a.Acc, micro(a.Deadline)); err != nil {
				return err
			}
		}

		for _, r := range l.Receipts {
			if _, err := tx.Exec(ctx, "INSERT INTO sp_copy_receipt (namespace, id, binding, qid, expires) VALUES ($1, $2, $3, $4, $5)", ns, r.ID, r.Binding, r.QID, micro(r.Expires)); err != nil {
				return err
			}
		}

		for _, c := range l.Charges {
			e := c.Event
			if _, err := tx.Exec(ctx, "INSERT INTO sp_quota (namespace, key, at, messages, accepted, final, bytes) VALUES ($1, $2, $3, $4, $5, $6, $7)", ns, c.Key, micro(e.At), e.Messages, e.Accepted, e.Final, e.Bytes); err != nil {
				return err
			}
		}

		// The database numbers the records of all its namespaces; the order stays.
		for _, f := range l.Copies {
			if _, err := tx.Exec(ctx, "INSERT INTO sp_copy_failure (namespace, qid, r, route, code, enhanced, reason, at, escalated) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
				ns, f.QID, f.Recipient, f.Route, f.Code, f.Enhanced, f.Reason, micro(f.At), f.Escalated); err != nil {
				return err
			}
		}

		if err := s.takeSubmissions(ctx, tx, l.Submissions); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, "UPDATE sp_counter SET cursor = $2, attempt = $3 WHERE namespace = $1", ns, l.Cursor, l.Attempt); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, "UPDATE sp_owner SET phase = $2 WHERE namespace = $1", ns, done.String())

		return err
	})
}
