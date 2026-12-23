//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/storetest"
)

// pgEnv is every environment variable pgx reads (pgconn/config.go,
// parseEnvSettings, v5.13.0).
var pgEnv = []string{
	"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGAPPNAME",
	"PGCONNECT_TIMEOUT", "PGSSLMODE", "PGSSLKEY", "PGSSLCERT", "PGSSLCERTMODE", "PGSSLSNI",
	"PGSSLROOTCERT", "PGSSLPASSWORD", "PGSSLNEGOTIATION", "PGTARGETSESSIONATTRS", "PGSERVICE",
	"PGSERVICEFILE", "PGTZ", "PGOPTIONS", "PGMINPROTOCOLVERSION", "PGMAXPROTOCOLVERSION",
	"PGCHANNELBINDING", "PGREQUIREAUTH",
}

// These tests need the isolated database of contrib/pgtest/run.sh. Under
// the pgtest tag a missing socket fails; it never skips.

var policy = queue.RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, MaxAttempts: 3, MaxAge: 120 * time.Hour, JitterPercent: 50}

func baseConfig(t *testing.T) Config {
	t.Helper()

	sock := os.Getenv("SWITCHPOST_PG_SOCKET")
	if sock == "" {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	dir, port, err := config.PostgreSQLEndpoint(sock)
	if err != nil {
		t.Fatalf("SWITCHPOST_PG_SOCKET: %v", err)
	}

	return Config{
		Conn: pgpool.Config{
			Host: dir, Port: port, Database: "switchpost", User: storeUser(),
			ConnectTimeout: 2 * time.Second, StatementTimeout: 3 * time.Second, PoolSize: 4,
		},
		Namespace: namespace(),
		Clock:     clock.NewManual(storetest.Start), Retry: policy, Rand: func() float64 { return 0.5 },
		MaxMessages: 1000, MaxBytes: 1 << 30,
	}
}

// storeUser is the store's role: SWITCHPOST_PG_USER, an ordinary role in
// contrib/pgtest/run.sh; the tests' own connections use
// adminUser.
func storeUser() string {
	if u := os.Getenv("SWITCHPOST_PG_USER"); u != "" {
		return u
	}

	return adminUser
}

// adminUser is the test database's superuser.
const adminUser = "switchpost"

func namespace() string { return "t" + string(queue.NewAcceptanceID())[:16] }

func open(t *testing.T, cfg Config) *Store {
	t.Helper()

	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	t.Cleanup(func() { _ = s.Close() })

	return s
}

// The PostgreSQL store passes the store-neutral contract suite.
func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, env storetest.Env) func() (queue.Store, error) {
		cfg := baseConfig(t)
		cfg.Clock, cfg.Retry, cfg.Rand, cfg.MaxMessages, cfg.MaxBytes, cfg.Hold, cfg.Quotas, cfg.Tuning = env.Clock, env.Retry, env.Rand, env.MaxMessages, env.MaxBytes, env.Hold, env.Quotas, env.Tuning
		cfg.CopyEnded = env.CopyEnded

		return func() (queue.Store, error) { return Open(context.Background(), cfg) }
	})
}

// execSQL runs one statement outside a transaction on a connection of
// the test's own.
func execSQL(t *testing.T, cfg Config, sql string, args ...any) {
	t.Helper()

	cfg.Conn.User = adminUser

	pc, err := poolConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	c, err := pgx.ConnectConfig(context.Background(), pc.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}

	defer c.Close(context.Background())

	if _, err := c.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %s", sql, sqlState(err))
	}
}

// One process owns a namespace.
func TestSecondOpenRefused(t *testing.T) {
	cfg := baseConfig(t)
	open(t, cfg)

	if s, err := Open(context.Background(), cfg); !errors.Is(err, queue.ErrLocked) {
		if s != nil {
			_ = s.Close()
		}

		t.Fatalf("second open: %v", err)
	}

	other := cfg
	other.Namespace = namespace()
	open(t, other)
}

// A process that lost the namespace cannot write once another owns it,
// even before its own ping notices.
func TestFencedAfterTakeover(t *testing.T) {
	cfg := baseConfig(t)
	cfg.PingInterval = time.Hour
	old := open(t, cfg)

	execSQL(t, cfg, "SELECT pg_terminate_backend($1)", old.lock.PgConn().PID())

	eventually(t, func() bool {
		s, err := Open(context.Background(), cfg)
		if err != nil {
			return false
		}

		t.Cleanup(func() { _ = s.Close() })

		return true
	})

	if _, err := old.Prepare(context.Background(), queue.NewAcceptanceID(), storetest.Start.Add(time.Hour)); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("write after takeover: %v", err)
	}
}

func eventually(t *testing.T, f func() bool) {
	t.Helper()

	for range 50 {
		if f() {
			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatal("condition not reached")
}

// Connection settings come from the configuration alone: every variable
// pgx reads and a planted ~/.pgpass and service file are ignored.
func TestHostileEnvironment(t *testing.T) {
	cfg := baseConfig(t)
	home := t.TempDir()

	for name, body := range map[string]string{
		".pgpass":          "*:*:*:*:planted\n",
		".pg_service.conf": "[evil]\nhost=/nonexistent\ndbname=evil\n",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", home)

	for _, name := range pgEnv {
		t.Setenv(name, "evil")
	}

	t.Setenv("PGHOST", "/nonexistent")
	t.Setenv("PGPORT", "1")
	t.Setenv("PGOPTIONS", "-c search_path=evil")
	t.Setenv("PGSERVICE", "evil")
	t.Setenv("PGSSLMODE", "require")
	t.Setenv("PGTARGETSESSIONATTRS", "read-only")

	s := open(t, cfg)

	for _, name := range pgEnv {
		if _, set := os.LookupEnv(name); set {
			t.Errorf("%s still set", name)
		}
	}

	var app, path, user, idle string

	if err := s.inTx(context.Background(), "probe", func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT current_setting('application_name'), current_setting('search_path'), current_user,
			current_setting('idle_in_transaction_session_timeout')`).Scan(&app, &path, &user, &idle)
	}); err != nil {
		t.Fatal(err)
	}

	if app != appName || path != "public" || user != cfg.Conn.User || idle != "5s" {
		t.Fatalf("session: application %q, search_path %q, user %q, idle timeout %q", app, path, user, idle)
	}
}

// A server that does not make commits durable is refused at Open and,
// when its settings change, while running.
func TestDurabilityRequired(t *testing.T) {
	cfg := baseConfig(t)
	cfg.PingInterval = 100 * time.Millisecond
	s := open(t, cfg)

	set := func(v string) {
		t.Helper()

		for _, q := range []string{"ALTER SYSTEM SET fsync = " + v, "SELECT pg_reload_conf()"} {
			execSQL(t, cfg, q)
		}
	}

	t.Cleanup(func() {
		execSQL(t, cfg, "ALTER SYSTEM RESET fsync")
		execSQL(t, cfg, "SELECT pg_reload_conf()")
	})
	set("off")

	eventually(t, func() bool {
		_, err := s.Cursor(context.Background())
		return errors.Is(err, queue.ErrFailed)
	})

	other := cfg
	other.Namespace = namespace()

	if s2, err := Open(context.Background(), other); !errors.Is(err, queue.ErrFailed) {
		if s2 != nil {
			_ = s2.Close()
		}

		t.Fatalf("open with fsync off: %v", err)
	}
}

// A reply lost after the server committed is an unknown outcome; Clarify
// then shows the truth.
func TestUnknownOutcomeAfterCommit(t *testing.T) {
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

	s.afterCommit = func(op string) error {
		if op == "publish" {
			return queue.ErrUnknownOutcome
		}

		return nil
	}

	env := queue.Envelope{From: "a@example.test", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r"}}}
	if _, err := s.Publish(ctx, acc, env, n, sum, policy); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Fatalf("publish: %v", err)
	}

	s.afterCommit = nil

	if st, _, err := s.Clarify(ctx, acc, sum); err != nil || st != queue.ClarifyReleased {
		t.Fatalf("clarify: %s %v", st, err)
	}
}

// A content reader holds no connection between reads.
func TestReaderHoldsNoConnection(t *testing.T) {
	cfg := baseConfig(t)
	s := open(t, cfg)
	ctx := context.Background()
	body := bytes.Repeat([]byte("0123456789abcdef"), 5*blockSize/16+7)
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	env := queue.Envelope{Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r"}}}
	if _, err := s.Publish(ctx, acc, env, n, sum, policy); err != nil {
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

	if _, err := io.ReadFull(rc, make([]byte, blockSize+1)); err != nil {
		t.Fatal(err)
	}

	if got := s.pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("acquired connections while a reader pauses: %d", got)
	}

	rest, err := io.ReadAll(rc)
	if err != nil || len(rest) != len(body)-blockSize-1 || !bytes.Equal(rest, body[blockSize+1:]) {
		t.Fatalf("rest: %d bytes, %v", len(rest), err)
	}
}
