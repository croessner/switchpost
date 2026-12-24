//go:build pgtest

package pgstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// TestSelectAfterIdle: a backlog that grows faster than the server's statistics is
// selected by the jobs' own keys. The statistics of an idle queue say that next to
// nothing is due; a plan that then looks each job up in the index of due work reads
// that whole index once per job, and delivery almost stands still.
func TestSelectAfterIdle(t *testing.T) {
	const old, due = 20000, 8000

	ctx := context.Background()
	cfg := baseConfig(t)
	s := open(t, cfg)
	_, seed, _ := published(t, s)
	at := micro(s.now())

	// Others share the table: its statistics stay as this test makes them.
	execSQL(t, cfg, "ALTER TABLE sp_recipient SET (autovacuum_enabled = false)")
	t.Cleanup(func() { execSQL(t, cfg, "ALTER TABLE sp_recipient RESET (autovacuum_enabled)") })

	jobs := `INSERT INTO sp_job (namespace, qid, acc, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts)
		SELECT namespace, $4::text || g, acc || $4::text || g, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts
		FROM sp_job, generate_series(1, $3::int) g WHERE namespace = $1 AND qid = $2`
	rcpts := `INSERT INTO sp_recipient (namespace, qid, r, original, effective, route, state, due, expires)
		SELECT namespace, $4::text || g, 0, 'a@x.test', 'a@x.test', route, $5::text, $6::bigint - g * 1000, expires
		FROM sp_recipient, generate_series(1, $3::int) g WHERE namespace = $1 AND qid = $2`

	execSQL(t, cfg, jobs, cfg.Namespace, string(seed), old, "old")
	execSQL(t, cfg, rcpts, cfg.Namespace, string(seed), old, "old", "delivered", nil)
	execSQL(t, cfg, "VACUUM ANALYZE sp_recipient")
	execSQL(t, cfg, "ANALYZE sp_job")
	execSQL(t, cfg, jobs, cfg.Namespace, string(seed), due, "due")
	execSQL(t, cfg, rcpts, cfg.Namespace, string(seed), due, "due", "ready", at-1000000)

	qids := make([]string, 0, selectPage)

	t0 := time.Now()

	if _, err := s.Select(ctx, 1, func(c *queue.Candidate) bool {
		if len(qids) < selectPage {
			qids = append(qids, string(c.QID))
		}

		return false
	}); err != nil {
		t.Fatal(err)
	}

	t.Logf("a selection past %d blocked jobs: %s", due, time.Since(t0))

	err := s.inTx(ctx, "explain", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "EXPLAIN "+groupsSQL, cfg.Namespace, qids, at)
		if err != nil {
			return err
		}

		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if plan := strings.Join(lines, "\n"); err == nil && !strings.Contains(plan, "using sp_recipient_pkey") {
			t.Errorf("the jobs' recipients are not read by their key:\n%s", plan)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
