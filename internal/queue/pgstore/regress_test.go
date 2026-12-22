//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/storetest"
)

func oneRecipient() queue.Envelope {
	return queue.Envelope{From: "a@example.test", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r"}}}
}

// readBack leases the only due job and returns its whole content.
func readBack(t *testing.T, s *Store) []byte {
	t.Helper()

	ctx := context.Background()

	cs, err := s.Select(ctx, 1, func(*queue.Candidate) bool { return true })
	if err != nil || len(cs) != 1 {
		t.Fatalf("select: %v %v", cs, err)
	}

	l, err := s.Lease(ctx, cs[0])
	if err != nil {
		t.Fatal(err)
	}

	rc, _, _, err := s.OpenContent(ctx, queue.Token(l.Token))
	if err != nil {
		t.Fatal(err)
	}

	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}

	return got
}

// The commit that seals the content is applied but its reply is lost;
// WriteContent drops the blocks. The seal goes with them, so a repeat
// writes the content again and the published job is readable.
func TestSealGoesWithItsBlocks(t *testing.T) {
	s := open(t, baseConfig(t))
	ctx := context.Background()
	body := []byte("synthetic seal body\r\n")
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	calls := 0
	s.afterCommit = func(op string) error {
		if op == "write content" {
			calls++
			if calls == 4 { // start, drop, one group, seal
				return queue.ErrUnknownOutcome
			}
		}

		return nil
	}

	if _, _, err := s.WriteContent(ctx, acc, bytes.NewReader(body)); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("first write: %v after %d commits", err, calls)
	}

	s.afterCommit = nil

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("repeat write: %v", err)
	}

	if _, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy); err != nil {
		t.Fatalf("publish: %v", err)
	}

	if got := readBack(t, s); !bytes.Equal(got, body) {
		t.Fatalf("read back %d bytes, want %d", len(got), len(body))
	}
}

// Publish checks the blocks themselves under the row lock, not only the
// recorded seal (ARCHITECTURE "Atomic release").
func TestPublishChecksBlocks(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	body := bytes.Repeat([]byte("b"), 3*blockSize+5)
	acc := queue.NewAcceptanceID()

	qid, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	execSQL(t, cfg, "DELETE FROM sp_block WHERE namespace = $1 AND qid = $2 AND seq = 1", cfg.Namespace, string(qid))

	if _, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("publish with a missing block: %v", err)
	}

	if st, _, err := s.Clarify(ctx, acc, ""); err != nil || st != queue.ClarifyPrepared {
		t.Fatalf("clarify: %s %v", st, err)
	}
}

// The connection is lost while the commit is sent: the class is unknown
// outcome, the server rolled the transaction back, and the acceptance can
// still be published.
func TestCommitOnLostConnection(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	body := []byte("synthetic")
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	s.beforeCommit = func(op string, tx pgx.Tx) {
		if op == "publish" {
			execSQL(t, cfg, "SELECT pg_terminate_backend($1)", tx.Conn().PgConn().PID())
		}
	}

	if _, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("publish on a lost connection: %v", err)
	}

	s.beforeCommit = nil

	if st, _, err := s.Clarify(ctx, acc, sum); err != nil || st != queue.ClarifyPrepared {
		t.Fatalf("clarify after the lost commit: %s %v", st, err)
	}

	if _, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy); err != nil {
		t.Fatalf("publish again: %v", err)
	}
}

// openTransactions counts the store's sessions with an open transaction,
// seen from a connection of the test's own.
func openTransactions(t *testing.T, cfg Config) int {
	t.Helper()

	cfg.Conn.User = adminUser

	pc, err := poolConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	pc.ConnConfig.RuntimeParams["application_name"] = "pgstore-test"

	c, err := pgx.ConnectConfig(context.Background(), pc.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer c.Close(context.Background())

	var n int
	if err := c.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
		WHERE application_name = $1 AND xact_start IS NOT NULL`, appName).Scan(&n); err != nil {
		t.Fatal(err)
	}

	return n
}

// pausing reads from r and, once past at, checks that no transaction of
// the store is open, as a slow peer would find it.
type pausing struct {
	t      *testing.T
	cfg    Config
	r      io.Reader
	at, n  int
	paused bool
}

func (p *pausing) Read(b []byte) (int, error) {
	if !p.paused && p.n >= p.at {
		p.paused = true

		if n := openTransactions(p.t, p.cfg); n != 0 {
			p.t.Errorf("open store transactions mid-stream: %d", n)
		}
	}

	k, err := p.r.Read(b)
	p.n += k

	return k, err
}

// A message larger than two block groups pauses mid-stream on the way in
// and on the way out; no store transaction is open at either pause.
func TestNoTransactionMidStream(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	body := bytes.Repeat([]byte("synthetic large body\r\n"), 5*blockSize/22)
	at := 2*groupBlocks*blockSize + blockSize/2
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	in := &pausing{t: t, cfg: cfg, r: bytes.NewReader(body), at: at}

	n, sum, err := s.WriteContent(ctx, acc, in)
	if err != nil || !in.paused {
		t.Fatalf("write: %v, paused %v", err, in.paused)
	}

	if _, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy); err != nil {
		t.Fatal(err)
	}

	cs, err := s.Select(ctx, 1, func(*queue.Candidate) bool { return true })
	if err != nil || len(cs) != 1 {
		t.Fatalf("select: %v %v", cs, err)
	}

	l, err := s.Lease(ctx, cs[0])
	if err != nil {
		t.Fatal(err)
	}

	rc, _, _, err := s.OpenContent(ctx, queue.Token(l.Token))
	if err != nil {
		t.Fatal(err)
	}

	defer rc.Close()

	out := &pausing{t: t, cfg: cfg, r: rc, at: at}

	got, err := io.ReadAll(out)
	if err != nil || !out.paused || !bytes.Equal(got, body) {
		t.Fatalf("read back: %d bytes, %v, paused %v", len(got), err, out.paused)
	}
}

// published writes, publishes and leases one single-recipient message.
func published(t *testing.T, s *Store) (queue.AcceptanceID, queue.QueueID, queue.Lease) {
	t.Helper()

	ctx := context.Background()
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader([]byte("synthetic")))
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

	return acc, qid, l
}

// A commit the server refuses was not applied: the class is unavailable
// and the row is unchanged. A deferred constraint
// trigger, scoped to this test's namespace, raises at commit.
func TestCommitRefusedByServer(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	_, qid, l := published(t, s)

	execSQL(t, cfg, `CREATE OR REPLACE FUNCTION sp_test_refuse() RETURNS trigger LANGUAGE plpgsql AS
		$$BEGIN RAISE EXCEPTION 'refused at commit' USING ERRCODE = '23514'; END$$`)
	execSQL(t, cfg, fmt.Sprintf(`CREATE CONSTRAINT TRIGGER sp_test_refuse AFTER UPDATE ON sp_recipient
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.namespace = '%s') EXECUTE FUNCTION sp_test_refuse()`, cfg.Namespace))

	t.Cleanup(func() {
		execSQL(t, cfg, "DROP TRIGGER IF EXISTS sp_test_refuse ON sp_recipient")
		execSQL(t, cfg, "DROP FUNCTION IF EXISTS sp_test_refuse()")
	})

	err := s.Report(ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}})
	if !errors.Is(err, queue.ErrUnavailable) || errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("report refused at commit: %v", err)
	}

	j, _, err := s.Job(ctx, qid)
	if err != nil || j.Rcpts[0].State != queue.StateActive || j.Rcpts[0].Token != l.Token {
		t.Fatalf("recipient after a refused commit: %+v %v", j.Rcpts[0], err)
	}
}

// Every deciding call returns the unknown outcome when the reply to its
// applied commit is lost, and a repeat finds the applied state.
func TestUnknownOutcomePerCall(t *testing.T) {
	s := open(t, baseConfig(t))
	ctx := context.Background()

	lose := func(op string) {
		s.afterCommit = func(got string) error {
			if got == op {
				return queue.ErrUnknownOutcome
			}

			return nil
		}
	}

	defer func() { s.afterCommit = nil }()

	// Renew: applied, so the deadline moved.
	_, _, l := published(t, s)
	tok := queue.Token(l.Token)

	lose("renew")

	if _, err := s.Renew(ctx, tok); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("renew: %v", err)
	}

	// MarkRisk: applied, so a repeat succeeds and the expiry is uncertain.
	lose("mark risk")

	if err := s.MarkRisk(ctx, tok, []int{0}); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("mark risk: %v", err)
	}

	s.afterCommit = nil

	if err := s.MarkRisk(ctx, tok, []int{0}); err != nil {
		t.Fatalf("mark risk again: %v", err)
	}

	// Report: applied, so the repeat is stale and the first result stands.
	lose("report")

	delivered := []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}}
	if err := s.Report(ctx, tok, delivered); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("report: %v", err)
	}

	s.afterCommit = nil

	failed := []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "peer.rejected"}}
	if err := s.Report(ctx, tok, failed); !errors.Is(err, queue.ErrStaleToken) {
		t.Fatalf("report again: %v", err)
	}

	j, _, err := s.Job(ctx, queue.QueueID(l.QID))
	if err != nil || j.Rcpts[0].State != queue.StateDelivered {
		t.Fatalf("after the repeated report: %+v %v", j.Rcpts[0], err)
	}

	// Abort: applied, so the acceptance is aborted and a repeat succeeds.
	acc := queue.NewAcceptanceID()
	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	lose("abort")

	if err := s.Abort(ctx, acc, storetest.Start.Add(time.Hour)); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("abort: %v", err)
	}

	s.afterCommit = nil

	if st, _, err := s.Clarify(ctx, acc, ""); err != nil || st != queue.ClarifyAborted {
		t.Fatalf("clarify after the lost abort: %s %v", st, err)
	}
}

// The store pins read committed whatever the role's default is.
func TestIsolationPinned(t *testing.T) {
	cfg := baseConfig(t)

	execSQL(t, cfg, fmt.Sprintf("ALTER ROLE %s SET default_transaction_isolation = 'repeatable read'", cfg.Conn.User))
	t.Cleanup(func() {
		execSQL(t, cfg, fmt.Sprintf("ALTER ROLE %s RESET default_transaction_isolation", cfg.Conn.User))
	})

	s := open(t, cfg)

	var level string
	if err := s.inTx(context.Background(), "probe", func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SHOW transaction_isolation").Scan(&level)
	}); err != nil || level != "read committed" {
		t.Fatalf("isolation: %q %v", level, err)
	}
}

// Hold and release after a lost commit reply: a repeat finds the applied
// change and changes nothing. A fenced owner can do neither.
func TestHoldUnknownOutcomeAndFence(t *testing.T) {
	cfg := baseConfig(t)
	cfg.PingInterval = time.Hour
	s := open(t, cfg)
	ctx := context.Background()
	_, qid, _ := published(t, s)

	for _, op := range []string{"hold", "release"} {
		s.afterCommit = func(got string) error {
			if got == op {
				return queue.ErrUnknownOutcome
			}

			return nil
		}

		call := s.HoldRecipients
		if op == "release" {
			call = s.ReleaseRecipients
		}

		if _, err := call(ctx, qid, nil, "admin:t"); !errors.Is(err, queue.ErrUnknownOutcome) {
			t.Fatalf("%s: %v", op, err)
		}

		s.afterCommit = nil

		if got, err := call(ctx, qid, nil, "admin:t"); err != nil || len(got) != 0 {
			t.Fatalf("%s repeated: %v %v", op, got, err)
		}
	}

	execSQL(t, cfg, "SELECT pg_terminate_backend($1)", s.lock.PgConn().PID())

	eventually(t, func() bool {
		n, err := Open(ctx, cfg)
		if err != nil {
			return false
		}

		t.Cleanup(func() { _ = n.Close() })

		return true
	})

	if _, err := s.HoldRecipients(ctx, qid, nil, "admin:t"); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("hold by a fenced owner: %v", err)
	}
}

// A version 1 schema upgrades in place: each recipient takes the job's
// lifetime, and a job-wide integrity hold becomes a lock with no remaining
// budget.
func TestSchemaUpgradeFromV1(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	_, free, _ := published(t, s)
	_, held, _ := published(t, s)
	_ = s.Close()

	// Back to version 1 for this namespace's rows: no recipient lifetime,
	// a job-wide hold.
	execSQL(t, cfg, fmt.Sprintf(`UPDATE sp_recipient SET expires = NULL WHERE namespace = '%s'`, cfg.Namespace))
	execSQL(t, cfg, fmt.Sprintf(`UPDATE sp_job SET held = true WHERE namespace = '%s' AND qid = '%s'`, cfg.Namespace, held))
	execSQL(t, cfg, "UPDATE sp_schema SET version = 1")

	s = open(t, cfg)

	f, _, err := s.Job(ctx, free)
	if err != nil || !f.Rcpts[0].Expires.Equal(f.Expires) || f.Held {
		t.Fatalf("upgraded recipient: %+v %v", f.Rcpts[0], err)
	}

	h, _, err := s.Job(ctx, held)
	if err != nil || !h.Held || h.Rcpts[0].Remaining != 0 || !h.Rcpts[0].PausedAt.Equal(h.Expires) || h.Rcpts[0].Locks[0] != queue.LockIntegrity {
		t.Fatalf("upgraded hold: %+v %v", h.Rcpts[0], err)
	}
}

// A recipient an older binary wrote without a lifetime after the schema
// moved on is completed at the next Open; a store whose schema moves on
// under it stops.
func TestBackfillAndSchemaFence(t *testing.T) {
	cfg := baseConfig(t)
	cfg.PingInterval = time.Hour
	s := open(t, cfg)
	ctx := context.Background()
	_, qid, _ := published(t, s)
	_ = s.Close()

	execSQL(t, cfg, fmt.Sprintf(`UPDATE sp_recipient SET expires = NULL WHERE namespace = '%s'`, cfg.Namespace))

	s = open(t, cfg)

	if j, _, err := s.Job(ctx, qid); err != nil || !j.Rcpts[0].Expires.Equal(j.Expires) {
		t.Fatalf("recipient without a lifetime after Open: %+v %v", j.Rcpts, err)
	}

	execSQL(t, cfg, "INSERT INTO sp_schema (version) VALUES ($1)", schemaVersion+1)
	t.Cleanup(func() { execSQL(t, cfg, "DELETE FROM sp_schema WHERE version = $1", schemaVersion+1) })

	if _, err := s.Prepare(ctx, queue.NewAcceptanceID(), storetest.Start.Add(time.Hour)); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("write under a newer schema: %v", err)
	}
}
