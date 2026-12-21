//go:build pgtest

package pgstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// TestMeasurePausedSelect measures what one selection costs while n due
// recipients sit behind a paused route and the only runnable one is the
// last in due order (M2.5): its time and the page
// queries it takes. It runs only when SWITCHPOST_MEASURE is set; the
// numbers are local and indicative.
func TestMeasurePausedSelect(t *testing.T) {
	if os.Getenv("SWITCHPOST_MEASURE") == "" {
		t.Skip("SWITCHPOST_MEASURE is not set")
	}

	ctx := context.Background()

	for _, n := range []int{1000, 10000, 100000} {
		cfg := baseConfig(t)
		s := open(t, cfg)
		_, seed, _ := published(t, s)
		at := micro(s.now())

		// Synthetic rows in bulk, copied from the seed job: n paused
		// recipients due before it, the seed (route "up") due last.
		execSQL(t, cfg, `INSERT INTO sp_job (namespace, qid, acc, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts)
			SELECT namespace, 'p' || g, acc || g, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts
			FROM sp_job, generate_series(1, $3::int) g WHERE namespace = $1 AND qid = $2`, cfg.Namespace, string(seed), n)
		execSQL(t, cfg, `INSERT INTO sp_recipient (namespace, qid, r, original, effective, route, state, due, expires)
			SELECT namespace, 'p' || g, 0, 'a@down.test', 'a@down.test', 'down', 'deferred', $3::bigint - g::bigint * 1000000, expires
			FROM sp_recipient, generate_series(1, $4::int) g WHERE namespace = $1 AND qid = $2`, cfg.Namespace, string(seed), at, n)
		execSQL(t, cfg, `UPDATE sp_recipient SET route = 'up', state = 'deferred', due = $3, token = NULL WHERE namespace = $1 AND qid = $2`,
			cfg.Namespace, string(seed), at)
		execSQL(t, cfg, `DELETE FROM sp_lease WHERE namespace = $1`, cfg.Namespace)
		execSQL(t, cfg, "ANALYZE sp_recipient")
		execSQL(t, cfg, "ANALYZE sp_job")

		var groups int

		keep := func(c *queue.Candidate) bool {
			groups++

			return c.Route != "down"
		}

		const rounds = 5

		t0 := time.Now()

		for range rounds {
			got, err := s.Select(ctx, 16, keep)
			if err != nil || len(got) != 1 || got[0].Route != "up" {
				t.Fatalf("n=%d: %+v %v", n, got, err)
			}
		}

		per := time.Since(t0) / rounds

		if os.Getenv("SWITCHPOST_MEASURE") == "explain" && n == 100000 {
			explain(t, s, at)
		}

		t.Logf("paused=%d select=%s groups_examined=%d page_queries=%d", n, per, groups/rounds, (n+1)/selectPage+1)

		_ = s.Close()
	}
}

func explain(t *testing.T, s *Store, now int64) {
	t.Helper()

	ctx := context.Background()

	_ = s.inTx(ctx, "explain", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `EXPLAIN (ANALYZE, BUFFERS) WITH p AS (SELECT qid, due, r FROM sp_recipient
				WHERE namespace = $1 AND token IS NULL AND state IN ('ready', 'deferred', 'uncertain') AND due <= $2
					AND cardinality(locks) = 0 AND expires > $2 AND due >= $4 AND (due, qid, r) > ($4, $5, $6)
				ORDER BY due, qid, r LIMIT $7)
			SELECT p.qid, p.due, p.r, NOT j.content_released
				AND (SELECT count(*) FROM sp_lease l WHERE l.namespace = j.namespace AND l.qid = j.qid) < $3
			FROM p JOIN sp_job j ON j.namespace = $1 AND j.qid = p.qid
			ORDER BY p.due, p.qid, p.r`, s.cfg.Namespace, now, queue.MaxSlotsPerMessage, now-50000*1000000, "p50000", 0, selectPage)
		if err != nil {
			t.Log(err)

			return err
		}

		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, l := range lines {
			t.Log(l)
		}

		if err != nil {
			return err
		}

		qids := make([]string, 256)
		for i := range qids {
			qids[i] = fmt.Sprintf("p%d", 50000+i)
		}

		rows, err = tx.Query(ctx, `EXPLAIN (ANALYZE) SELECT r.qid, r.r, r.route, r.effective, r.attempts, r.due
			FROM unnest($2::text[]) q(qid) CROSS JOIN LATERAL (SELECT * FROM sp_recipient x
				WHERE x.namespace = $1 AND x.qid = q.qid AND x.token IS NULL AND x.state IN ('ready', 'deferred', 'uncertain')
					AND x.due <= $3 AND cardinality(x.locks) = 0 AND x.expires > $3 ORDER BY x.r OFFSET 0) r
			ORDER BY r.qid, r.r`, s.cfg.Namespace, qids, now)
		if err != nil {
			return err
		}

		lines, err = pgx.CollectRows(rows, pgx.RowTo[string])
		for _, l := range lines {
			t.Log(l)
		}

		return err
	})
}
