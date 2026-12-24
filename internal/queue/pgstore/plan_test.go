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

// TestPlansAfterIdle: a backlog that grows faster than the server's statistics is
// selected by the jobs' own keys. The statistics of an idle queue say that next to
// nothing is due, or that the queue has next to no jobs. A plan that then looks each
// job up by less than its key reads the index of due work, or every job of the queue,
// once per job, and delivery almost stands still.
func TestPlansAfterIdle(t *testing.T) {
	t.Run("many finished jobs", func(t *testing.T) { plansAfterIdle(t, 20000) })
	t.Run("a new queue", func(t *testing.T) { plansAfterIdle(t, 0) })
}

func plansAfterIdle(t *testing.T, old int) {
	const due = 8000

	ctx := context.Background()
	cfg := baseConfig(t)
	s := open(t, cfg)
	_, seed, _ := published(t, s)
	at := micro(s.now())

	// Others share the tables: their statistics stay as this test makes them.
	for _, tab := range []string{"sp_recipient", "sp_job"} {
		execSQL(t, cfg, "ALTER TABLE "+tab+" SET (autovacuum_enabled = false)")
		t.Cleanup(func() { execSQL(t, cfg, "ALTER TABLE "+tab+" RESET (autovacuum_enabled)") })
	}

	jobs := `INSERT INTO sp_job (namespace, qid, acc, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts)
		SELECT namespace, $4::text || g, acc || $4::text || g, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts
		FROM sp_job, generate_series(1, $3::int) g WHERE namespace = $1 AND qid = $2`
	rcpts := `INSERT INTO sp_recipient (namespace, qid, r, original, effective, route, state, due, expires)
		SELECT namespace, $4::text || g, 0, 'a@x.test', 'a@x.test', route, $5::text, $6::bigint - g * 1000, expires
		FROM sp_recipient, generate_series(1, $3::int) g WHERE namespace = $1 AND qid = $2`

	execSQL(t, cfg, jobs, cfg.Namespace, string(seed), old, "old")
	execSQL(t, cfg, rcpts, cfg.Namespace, string(seed), old, "old", "delivered", nil)
	execSQL(t, cfg, "VACUUM ANALYZE sp_recipient")
	execSQL(t, cfg, "VACUUM ANALYZE sp_job")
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

	for name, q := range map[string]struct {
		sql  string
		args []any
	}{
		"groups": {groupsSQL, []any{cfg.Namespace, qids, at}},
		"page":   {pageSQL, []any{cfg.Namespace, at, queue.MaxSlotsPerMessage, int64(-1 << 62), "", -1, selectPage}},
		"active": {activeSQL, []any{cfg.Namespace}},
	} {
		plan := explained(t, s, q.sql, q.args)

		// Each lookup of a job or its recipients names the job.
		lines := strings.Split(plan, "\n")
		for i, l := range lines {
			if table := strings.Contains(l, " on sp_job ") || strings.Contains(l, " on sp_recipient x"); table &&
				(!strings.Contains(l, "_pkey") || i+1 == len(lines) || !strings.Contains(lines[i+1], "(qid = ")) {
				t.Errorf("%s: a job is not read by its key:\n%s", name, plan)

				break
			}
		}
	}
}

func explained(t *testing.T, s *Store, sql string, args []any) string {
	t.Helper()

	var plan []string

	if err := s.inTx(context.Background(), "explain", func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), "EXPLAIN "+sql, args...)
		if err != nil {
			return err
		}

		plan, err = pgx.CollectRows(rows, pgx.RowTo[string])

		return err
	}); err != nil {
		t.Fatal(err)
	}

	return strings.Join(plan, "\n")
}
