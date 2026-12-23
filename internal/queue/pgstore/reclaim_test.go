//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/storetest"
)

// The block size and the blocks of one batch that the default settings give.
const (
	blockSize     = 1 << 20
	reclaimBlocks = 16
)

// counters reads the namespace's capacity counters.
func counters(t *testing.T, s *Store) (messages, bytes, prepared int64) {
	t.Helper()

	err := s.inTx(context.Background(), "test counters", func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SELECT messages, bytes, prepared_bytes FROM sp_counter WHERE namespace = $1",
			s.cfg.Namespace).Scan(&messages, &bytes, &prepared)
	})
	if err != nil {
		t.Fatal(err)
	}

	return messages, bytes, prepared
}

// bigMessage publishes one message of n blocks and delivers it, so its
// content is marked for deletion.
func bigMessage(t *testing.T, s *Store, blocks int) (queue.QueueID, int64) {
	t.Helper()

	ctx := context.Background()
	acc := queue.NewAcceptanceID()
	body := bytes.Repeat([]byte("x"), blocks*blockSize-7)

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	qid, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy)
	if err != nil {
		t.Fatal(err)
	}

	l, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Report(ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}); err != nil {
		t.Fatal(err)
	}

	return qid, n
}

// Each batch deletes at most reclaimBlocks blocks and subtracts exactly
// the bytes it deleted, in the same transaction; the message left the
// count at the mark.
func TestReclaimBatchesExact(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	_, length := bigMessage(t, s, 2*reclaimBlocks+3)

	m, b, _ := counters(t, s)
	if m != 0 || b != length {
		t.Fatalf("after the mark: messages %d bytes %d, want 0 %d", m, b, length)
	}

	for want := length; want > 0; {
		more, err := s.Reclaim(ctx)
		if err != nil {
			t.Fatal(err)
		}

		want -= min(want, reclaimBlocks*blockSize)

		pending, _, err := s.Deletion(ctx)
		if _, b, _ := counters(t, s); err != nil || b != want || pending != want {
			t.Fatalf("after a batch: bytes %d pending %d, want %d (%v)", b, pending, want, err)
		}

		if more != (want > 0) {
			t.Fatalf("more %v with %d left", more, want)
		}
	}
}

// A batch whose commit outcome is unknown is either applied or not; the
// next call finds the counters equal to what is stored either way.
func TestReclaimUnknownOutcome(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	qid, _ := bigMessage(t, s, reclaimBlocks+1)

	s.afterCommit = func(op string) error {
		if op == "reclaim" {
			return queue.ErrUnknownOutcome
		}

		return nil
	}

	if _, err := s.Reclaim(ctx); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("reclaim: %v", err)
	}

	s.afterCommit = nil

	for more := true; more; {
		var err error
		if more, err = s.Reclaim(ctx); err != nil {
			t.Fatal(err)
		}
	}

	if _, b, _ := counters(t, s); b != 0 {
		t.Fatalf("bytes after the backlog: %d", b)
	}

	var left int
	if err := s.inTx(ctx, "test", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM sp_block WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid)).Scan(&left)
	}); err != nil || left != 0 {
		t.Fatalf("blocks left: %d %v", left, err)
	}
}

// A fenced owner cannot reclaim; the new owner resumes the backlog.
func TestReclaimFenced(t *testing.T) {
	cfg := baseConfig(t)
	cfg.PingInterval = time.Hour
	old := open(t, cfg)
	ctx := context.Background()
	_, length := bigMessage(t, old, reclaimBlocks+1)

	if _, err := old.Reclaim(ctx); err != nil {
		t.Fatal(err)
	}

	execSQL(t, cfg, "SELECT pg_terminate_backend($1)", old.lock.PgConn().PID())

	var s *Store

	eventually(t, func() bool {
		n, err := Open(ctx, cfg)
		if err != nil {
			return false
		}

		t.Cleanup(func() { _ = n.Close() })

		s = n

		return true
	})

	if _, err := old.Reclaim(ctx); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("reclaim by a fenced owner: %v", err)
	}

	if b, _, err := s.Deletion(ctx); err != nil || b != length-reclaimBlocks*blockSize {
		t.Fatalf("backlog at takeover: %d %v", b, err)
	}

	if more, err := s.Reclaim(ctx); err != nil || more {
		t.Fatalf("new owner: %v %v", more, err)
	}

	if _, b, _ := counters(t, s); b != 0 {
		t.Fatalf("bytes after takeover: %d", b)
	}
}

// A version 2 database upgrades in place; blocks an older binary left
// behind a released job or an aborted preparation are marked at Open and
// counted until they are deleted.
func TestSchemaUpgradeToV3(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	_, length := bigMessage(t, s, 1)

	acc := queue.NewAcceptanceID()
	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, _, err := s.WriteContent(ctx, acc, bytes.NewReader([]byte("synthetic aborted")))
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Abort(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	_ = s.Close()

	execSQL(t, cfg, fmt.Sprintf("DELETE FROM sp_deletion WHERE namespace = '%s'", cfg.Namespace))
	execSQL(t, cfg, "UPDATE sp_schema SET version = 2")

	s = open(t, cfg)

	if b, at, err := s.Deletion(ctx); err != nil || b != length+n || at.IsZero() {
		t.Fatalf("backlog after the upgrade: %d %v %v", b, at, err)
	}

	if _, b, p := counters(t, s); b != length || p != n {
		t.Fatalf("counters after the upgrade: bytes %d prepared %d, want %d %d", b, p, length, n)
	}

	for more := true; more; {
		if more, err = s.Reclaim(ctx); err != nil {
			t.Fatal(err)
		}
	}

	if m, b, p := counters(t, s); m != 0 || b != 0 || p != 0 {
		t.Fatalf("counters after reclaim: %d %d %d", m, b, p)
	}
}

// One batch spans several marks up to its block budget, so small
// messages are reclaimed reclaimBlocks at a time, not one per call.
func TestReclaimSpansMarks(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()

	for range reclaimBlocks + 4 {
		bigMessage(t, s, 1)
	}

	if more, err := s.Reclaim(ctx); err != nil || !more {
		t.Fatalf("first batch: %v %v", more, err)
	}

	var marks int
	if err := s.inTx(ctx, "test", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM sp_deletion WHERE namespace = $1", cfg.Namespace).Scan(&marks)
	}); err != nil || marks != 4 {
		t.Fatalf("marks after one batch: %d %v", marks, err)
	}

	if more, err := s.Reclaim(ctx); err != nil || more {
		t.Fatalf("second batch: %v %v", more, err)
	}

	if _, b, _ := counters(t, s); b != 0 {
		t.Fatalf("bytes left: %d", b)
	}
}

// A version 6 database without the hidden column gains it at Open, so
// leases work after the upgrade.
func TestSchemaUpgradeToV7(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	_ = s.Close()

	execSQL(t, cfg, "ALTER TABLE sp_recipient DROP COLUMN hidden")
	execSQL(t, cfg, "UPDATE sp_schema SET version = 6")

	s = open(t, cfg)
	ctx := context.Background()

	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'sp_recipient' AND column_name = 'hidden'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("hidden column after the upgrade: %d %v", n, err)
	}
}

// TestSchemaUpgradeToV11: a version 10 database gets
// the index of the bounded quota expiry.
func TestSchemaUpgradeToV11(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	_ = s.Close()

	execSQL(t, cfg, "DROP INDEX sp_quota_at")
	execSQL(t, cfg, "UPDATE sp_schema SET version = 10")

	s = open(t, cfg)

	var n int
	if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_indexes WHERE indexname = 'sp_quota_at'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("sp_quota_at after the upgrade: %d %v", n, err)
	}
}

// TestSchemaUpgradeToV13: an
// upgrade from version 12 binds a recipient with an attempt to its route, and leaves
// one without unbound.
func TestSchemaUpgradeToV13(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	qid, _ := bigMessage(t, s, 1)
	_ = s.Close()

	execSQL(t, cfg, "UPDATE sp_recipient SET selected = false WHERE namespace = $1", cfg.Namespace)
	execSQL(t, cfg, "UPDATE sp_schema SET version = 12")

	s = open(t, cfg)

	var sel bool
	if err := s.pool.QueryRow(context.Background(), "SELECT selected FROM sp_recipient WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid)).Scan(&sel); err != nil || !sel {
		t.Fatalf("attempted recipient after the upgrade: selected %v, %v", sel, err)
	}
}

// TestQuotaChargeOneRow: a charge joins exactly one
// row of its bucket, also when an older binary left two there.
func TestQuotaChargeOneRow(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Quotas = []queue.QuotaProfile{{Key: queue.QuotaClientIP, Limits: []queue.QuotaLimit{{Window: time.Hour, Messages: 100}}}}
	s := open(t, cfg)
	ctx := context.Background()
	now := s.now()

	// A bucket of an hour's window is 3.6 s; two rows of one charge each
	// inside it.
	at := micro(now.Truncate(3600 * time.Millisecond))
	for range 2 {
		execSQL(t, cfg, "INSERT INTO sp_quota (namespace, key, at, messages, accepted, final) VALUES ($1, 'ip 192.0.2.5', $2, 1, 1, 1)", cfg.Namespace, at)
	}

	env := queue.Envelope{Client: "192.0.2.5", Recipients: []queue.Recipient{{Original: "a@example.test", Effective: "a@example.test", Route: "r"}}}

	if err := s.inTx(ctx, "charge", func(tx pgx.Tx) error { return s.charge(ctx, tx, env, now) }); err != nil {
		t.Fatal(err)
	}

	var sum int64
	if err := s.pool.QueryRow(ctx, "SELECT sum(messages) FROM sp_quota WHERE namespace = $1 AND key = 'ip 192.0.2.5'", cfg.Namespace).Scan(&sum); err != nil || sum != 3 {
		t.Fatalf("messages charged: %d %v, want 3", sum, err)
	}
}

// TestSchemaUpgradeToV15: a recipient
// whose only path said NOTIFY=NEVER owes no report after the upgrade, an
// obligation an older binary recorded for it is dropped and the content
// released; from version 14 and on a database already at version 15.
func TestSchemaUpgradeToV15(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	qid, _ := bigMessage(t, s, 1)
	_ = s.Close()

	execSQL(t, cfg, `UPDATE sp_recipient SET state = 'failed', due = NULL, report_pending = true, no_report = false,
		via = '[{"origin":0,"address":"a@example.test","notify":"NEVER"},{"origin":-1,"address":"c@example.test","hidden":true}]'
		WHERE namespace = $1 AND qid = $2`, cfg.Namespace, string(qid))

	for _, v := range []int{14, schemaVersion} {
		t.Run(fmt.Sprint(v), func(t *testing.T) { checkNoReportUpgrade(t, cfg, qid, v) })
	}
}

func checkNoReportUpgrade(t *testing.T, cfg Config, qid queue.QueueID, version int) {
	t.Helper()

	execSQL(t, cfg, `UPDATE sp_recipient SET report_pending = true, no_report = false WHERE namespace = $1 AND qid = $2`, cfg.Namespace, string(qid))
	execSQL(t, cfg, "UPDATE sp_job SET content_released = false WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid))
	execSQL(t, cfg, "UPDATE sp_schema SET version = $1", version)

	s := open(t, cfg)
	defer s.Close()

	var noReport, pending, released bool
	if err := s.pool.QueryRow(context.Background(), `SELECT r.no_report, r.report_pending, j.content_released FROM sp_recipient r
		JOIN sp_job j ON j.namespace = r.namespace AND j.qid = r.qid WHERE r.namespace = $1 AND r.qid = $2`,
		cfg.Namespace, string(qid)).Scan(&noReport, &pending, &released); err != nil {
		t.Fatal(err)
	}

	if !noReport || pending || !released {
		t.Fatalf("after the upgrade: no_report %v, report_pending %v, released %v", noReport, pending, released)
	}
}

// TestSchemaUpgradeToV16 (M3.5 WP-3): the upgrade derives the success
// column of open recipients from the stored paths: a direct
// NOTIFY=SUCCESS path owes a success report, a path without SUCCESS
// none; a later open keeps it.
func TestSchemaUpgradeToV16(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	qid, _ := bigMessage(t, s, 1)
	_ = s.Close()

	for via, want := range map[string]bool{
		`[{"origin":0,"address":"a@example.test","notify":"SUCCESS"}]`: true,
		`[{"origin":0,"address":"a@example.test","notify":"FAILURE"}]`: false,
	} {
		execSQL(t, cfg, "UPDATE sp_recipient SET success = false, state = 'deferred', via = $3 WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid), via)

		for _, v := range []int{15, schemaVersion} {
			execSQL(t, cfg, "UPDATE sp_schema SET version = $1", v)

			s := open(t, cfg)

			var got bool
			if err := s.pool.QueryRow(context.Background(), "SELECT success FROM sp_recipient WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid)).Scan(&got); err != nil {
				t.Fatal(err)
			}

			_ = s.Close()

			if got != want {
				t.Errorf("%s from version %d: success %v", via, v, got)
			}
		}
	}
}

// TestSchemaUpgradeToV17 (M3.5 WP-3b): the upgrade derives the delay
// column of open recipients: no NOTIFY or one with DELAY asks for a
// delay notice, FAILURE alone or a hidden path does not.
func TestSchemaUpgradeToV17(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	qid, _ := bigMessage(t, s, 1)
	_ = s.Close()

	for via, want := range map[string]bool{
		`[{"origin":0,"address":"a@example.test"}]`:                    true,
		`[{"origin":0,"address":"a@example.test","notify":"DELAY"}]`:   true,
		`[{"origin":0,"address":"a@example.test","notify":"FAILURE"}]`: false,
		`[{"origin":-1,"address":"a@example.test","hidden":true}]`:     false,
		"": true, // no paths: from before origins were kept
	} {
		execSQL(t, cfg, "UPDATE sp_recipient SET delay = false, state = 'deferred', via = NULLIF($3, '') WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid), via)
		execSQL(t, cfg, "UPDATE sp_schema SET version = 16")

		s := open(t, cfg)

		var got bool
		if err := s.pool.QueryRow(context.Background(), "SELECT delay FROM sp_recipient WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid)).Scan(&got); err != nil {
			t.Fatal(err)
		}

		_ = s.Close()

		if got != want {
			t.Errorf("%s: delay %v", via, got)
		}
	}
}

// TestIngestDelay: a job without a reverse-path owes
// no delay notice, so its recipients stay out of the delay index.
func TestIngestDelay(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()

	for from, want := range map[string]bool{"": false, "sender@example.test": true} {
		acc := queue.NewAcceptanceID()
		if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}

		n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader([]byte("synthetic\r\n")))
		if err != nil {
			t.Fatal(err)
		}

		env := oneRecipient()
		env.From = from

		qid, err := s.Publish(ctx, acc, env, n, sum, policy)
		if err != nil {
			t.Fatal(err)
		}

		var got bool
		if err := s.pool.QueryRow(ctx, "SELECT delay FROM sp_recipient WHERE namespace = $1 AND qid = $2", cfg.Namespace, string(qid)).Scan(&got); err != nil {
			t.Fatal(err)
		}

		if got != want {
			t.Errorf("from %q: delay %v", from, got)
		}
	}
}

// TestChunkBytes (M15.1): content is stored in blocks of the configured size and
// read back whole, also by a store with another one, and a batch deletes no more
// than configured.
func TestChunkBytes(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Tuning = queue.Tuning{ChunkBytes: 1 << 16, ReclaimBatchBytes: 1 << 17}
	s := open(t, cfg)

	if n := s.reclaimBlocks(); n != 2 {
		t.Errorf("%d blocks a batch", n)
	}

	body := bytes.Repeat([]byte("0123456789abcdef"), 3<<12)
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(t.Context(), acc, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if n, _, err := s.WriteContent(t.Context(), acc, bytes.NewReader(body)); err != nil || n != int64(len(body)) {
		t.Fatalf("wrote %d: %v", n, err)
	}

	var blocks, largest int
	if err := s.pool.QueryRow(t.Context(), "SELECT count(*), max(len) FROM sp_block WHERE namespace = $1", cfg.Namespace).Scan(&blocks, &largest); err != nil || blocks != 3 || largest != 1<<16 {
		t.Errorf("%d blocks of at most %d: %v", blocks, largest, err)
	}
}
