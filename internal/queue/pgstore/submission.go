package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// claimSubmission records a native submission for qid in the release
// transaction, or returns the queue ID it has already (M17.1). A concurrent
// publication of the same one waits on the row until the first one ends.
func (s *Store) claimSubmission(ctx context.Context, tx pgx.Tx, env *queue.Envelope, qid string) (queue.QueueID, error) {
	c := env.Submission
	if c == nil {
		return "", nil
	}

	ns, now := s.cfg.Namespace, s.now()

	if _, err := tx.Exec(ctx, "DELETE FROM sp_submission WHERE namespace = $1 AND id = $2 AND ended + retain <= $3", ns, c.ID, micro(now)); err != nil {
		return "", err
	}

	var binding, first string

	// A stale one finds its record but gets no new one.
	if c.Stale(now) {
		err := tx.QueryRow(ctx, "SELECT binding, qid FROM sp_submission WHERE namespace = $1 AND id = $2", ns, c.ID).Scan(&binding, &first)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", queue.ErrSubmissionStale
		} else if err != nil {
			return "", err
		}
	} else {
		origins, err := json.Marshal(env.SubmittedOrigins())
		if err != nil {
			return "", err
		}

		if err := tx.QueryRow(ctx, `INSERT INTO sp_submission AS r (namespace, id, binding, qid, retain, origins) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (namespace, id) DO UPDATE SET seq = r.seq RETURNING binding, qid`,
			ns, c.ID, c.Binding, qid, c.Kept(now).Microseconds(), string(origins)).Scan(&binding, &first); err != nil {
			return "", err
		}
	}

	switch {
	case first == qid:
		return "", nil
	case binding != c.Binding:
		return "", queue.ErrSubmissionConflict
	default:
		return queue.QueueID(first), nil
	}
}

// Submission is queue.Store's.
func (s *Store) Submission(ctx context.Context, id string, after int64, limit int) (queue.SubmissionRecord, error) {
	var out queue.SubmissionRecord

	err := s.inTx(ctx, "submission", func(tx pgx.Tx) error {
		list, err := s.submissions(ctx, tx, "AND id = $2 AND (ended IS NULL OR ended + retain > $3)", " FOR SHARE", id, micro(s.now()))
		if err != nil {
			return err
		}

		if len(list) == 0 {
			return queue.ErrNoSubmission
		}

		out = list[0]
		out.Statuses, err = s.statuses(ctx, tx, id, after, limit)

		return err
	})
	if err != nil {
		return queue.SubmissionRecord{}, err
	}

	return out, nil
}

// submissions reads the records that cond selects, without their statuses; lock keeps
// them as they are until the statuses are read as well.
func (s *Store) submissions(ctx context.Context, tx pgx.Tx, cond, lock string, args ...any) ([]queue.SubmissionRecord, error) {
	rows, err := tx.Query(ctx, "SELECT id, binding, qid, retain, ended, seq, origins FROM sp_submission WHERE namespace = $1 "+cond+" ORDER BY id"+lock, append([]any{s.cfg.Namespace}, args...)...)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (queue.SubmissionRecord, error) {
		var (
			r       queue.SubmissionRecord
			retain  int64
			ended   *int64
			origins string
		)

		if err := row.Scan(&r.ID, &r.Binding, &r.QID, &retain, &ended, &r.Seq, &origins); err != nil {
			return r, err
		}

		r.Retain, r.Ended = time.Duration(retain)*time.Microsecond, optMicro(ended)

		return r, json.Unmarshal([]byte(origins), &r.Origins)
	})
}

func (s *Store) statuses(ctx context.Context, tx pgx.Tx, id string, after int64, limit int) ([]queue.SubmissionStatus, error) {
	rows, err := tx.Query(ctx, `SELECT seq, r, state, code, enhanced, at FROM sp_submission_status
		WHERE namespace = $1 AND id = $2 AND seq > $3 ORDER BY seq LIMIT $4`, s.cfg.Namespace, id, after, limit)
	if err != nil {
		return nil, err
	}

	var (
		out []queue.SubmissionStatus
		st  queue.SubmissionStatus
		at  int64
	)

	_, err = pgx.ForEachRow(rows, []any{&st.Seq, &st.Recipient, &st.State, &st.Code, &st.Enhanced, &at}, func() error {
		st.At = fromMicro(at)
		out = append(out, st)

		return nil
	})

	return out, err
}

// movedSubmissions are all records with all statuses, for a move.
func (s *Store) movedSubmissions(ctx context.Context, tx pgx.Tx) ([]queue.SubmissionRecord, error) {
	list, err := s.submissions(ctx, tx, "", "")
	if err != nil {
		return nil, err
	}

	for i := range list {
		if list[i].Statuses, err = s.statuses(ctx, tx, list[i].ID, 0, maxRecipients); err != nil {
			return nil, err
		}
	}

	return list, nil
}

func (s *Store) takeSubmissions(ctx context.Context, tx pgx.Tx, list []queue.SubmissionRecord) error {
	ns := s.cfg.Namespace

	for _, r := range list {
		origins, err := json.Marshal(r.Origins)
		if err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, "INSERT INTO sp_submission (namespace, id, binding, qid, retain, ended, seq, origins) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
			ns, r.ID, r.Binding, r.QID, r.Retain.Microseconds(), nullMicro(r.Ended), r.Seq, string(origins)); err != nil {
			return err
		}

		for _, st := range r.Statuses {
			if _, err := tx.Exec(ctx, "INSERT INTO sp_submission_status (namespace, id, r, seq, state, code, enhanced, at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
				ns, r.ID, st.Recipient, st.Seq, string(st.State), st.Code, st.Enhanced, micro(st.At)); err != nil {
				return err
			}
		}
	}

	return nil
}

// sweepSubmissions deletes a batch of records that ended.
func (s *Store) sweepSubmissions(ctx context.Context, now time.Time) (bool, error) {
	more := false

	err := s.inTx(ctx, "sweep submissions", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM sp_submission WHERE ctid IN (SELECT ctid FROM sp_submission
			WHERE namespace = $1 AND ended + retain <= $2 LIMIT $3 FOR UPDATE SKIP LOCKED)`, s.cfg.Namespace, micro(now), batch)
		more = tag.RowsAffected() == batch

		return err
	})

	return more, err
}
