//go:build pgtest

// M4.4 WP-1: the lookup helper against a real PostgreSQL, through
// SwitchPost's own Socketmap client (contrib/pgtest/run.sh). The cases
// mirror the pfxhttp qualification (ARCHITECTURE "Required Docker tests
// for both Socketmap servers"). Every address is synthetic.
package lookuphelper

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/pgpool"
)

func pgSocket(t *testing.T) (string, uint16) {
	t.Helper()

	sock := os.Getenv("SWITCHPOST_PG_SOCKET")
	if sock == "" {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	dir, port, err := config.PostgreSQLEndpoint(sock)
	if err != nil {
		t.Fatal(err)
	}

	return dir, port
}

// setup creates the map table and a role that may only read it, as the
// superuser of the test database.
func setup(t *testing.T, dir string, port uint16) {
	t.Helper()

	ctx := context.Background()

	c, err := pgx.Connect(ctx, fmt.Sprintf("host=%s port=%d dbname=switchpost user=switchpost sslmode=disable", dir, port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()

	for _, q := range []string{
		`DROP TABLE IF EXISTS lh_users`,
		`CREATE TABLE lh_users (address text NOT NULL, target text)`,
		`INSERT INTO lh_users VALUES
			('anna@example.test', 'ok'),
			('team@example.test', 'anna@example.test'), ('team@example.test', 'ben@example.test'),
			('nulls@example.test', NULL), ('mixed@example.test', NULL), ('mixed@example.test', 'kept'),
			('empty@example.test', ''),
			('jürgen@example.test', 'ok-utf8'),
			('long@example.test', repeat('x', 1000))`,
		`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sp_maps') THEN CREATE ROLE sp_maps LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; END IF; END $$`,
		`GRANT SELECT ON lh_users TO sp_maps`,
	} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	for i := range 150 {
		if _, err := c.Exec(ctx, `INSERT INTO lh_users VALUES ('many@example.test', $1)`, fmt.Sprintf("v%d", i)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestHelperPostgreSQL (M4.4 WP-1) serves five maps of one read-only role
// and checks the queried keys' results through the Socketmap client.
func TestHelperPostgreSQL(t *testing.T) {
	dir, port := pgSocket(t)
	setup(t, dir, port)

	ctx := context.Background()

	pool, err := OpenPostgreSQL(ctx, pgpool.Config{
		Host: dir, Port: port, Database: "switchpost", User: "sp_maps",
		ConnectTimeout: 2 * time.Second, StatementTimeout: 500 * time.Millisecond, PoolSize: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	m := func(q string) Provider {
		return PostgreSQLMap{DB: pool, Query: q, Timeout: 2 * time.Second, MaxRows: 100, MaxBytes: 997}
	}

	// The provider itself stops at its byte bound while reading rows,
	// before the server sees the reply.
	small := PostgreSQLMap{DB: pool, Query: `SELECT target FROM lh_users WHERE address = $1`, Timeout: 2 * time.Second, MaxRows: 100, MaxBytes: 999}
	if a := small.Lookup(ctx, "long@example.test"); a.Outcome != Permanent || a.Value != nil {
		t.Fatalf("value over the provider's bound: %+v", a.Outcome)
	}

	if a := small.Lookup(ctx, "team@example.test"); a.Outcome != Found {
		t.Fatalf("value within the bound: %+v", a.Outcome)
	}

	down, err := OpenPostgreSQL(ctx, pgpool.Config{
		Host: t.TempDir(), Port: port, Database: "switchpost", User: "sp_maps",
		ConnectTimeout: 500 * time.Millisecond, StatementTimeout: time.Second, PoolSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()

	path := filepath.Join(t.TempDir(), "maps.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	srv := &Server{Log: slog.New(slog.DiscardHandler), Limits: Limits{MaxQuery: 10000, MaxReply: 1000, MaxDigits: 10, IdleTimeout: 5 * time.Second, MaxConnections: 8}, Maps: map[string]Provider{
		"users":   m(`SELECT target FROM lh_users WHERE address = $1`),
		"missing": m(`SELECT target FROM lh_nowhere WHERE address = $1`),
		"slow":    m(`SELECT target FROM lh_users, pg_sleep(2) WHERE address = $1`),
		"write":   m(`UPDATE lh_users SET target = 'x' WHERE address = $1 RETURNING target`),
		"down":    PostgreSQLMap{DB: down, Query: `SELECT target FROM lh_users WHERE address = $1`, Timeout: 2 * time.Second, MaxRows: 100, MaxBytes: 997},
	}}

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go srv.Serve(sctx, c)
		}
	}()

	c := lookup.NewSocketmap(lookup.SocketmapConfig{
		Network: "unix", Address: path, MaxQuery: 10000, MaxReply: 100000, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: 5 * time.Second, LookupTimeout: 6 * time.Second,
		IdleTimeout: time.Minute, MaxAge: time.Minute,
	})
	defer c.Close()

	for _, tc := range []struct {
		name, m, key string
		kind         lookup.Kind
		value        string
	}{
		{"hit", "users", "anna@example.test", lookup.Hit, "ok"},
		{"rows joined", "users", "team@example.test", lookup.Hit, "anna@example.test,ben@example.test"},
		{"empty value is a hit", "users", "empty@example.test", lookup.Hit, ""},
		{"only NULL is a miss", "users", "nulls@example.test", lookup.Miss, ""},
		{"NULL skipped", "users", "mixed@example.test", lookup.Hit, "kept"},
		{"genuine miss", "users", "nobody@example.test", lookup.Miss, ""},
		{"key is data", "users", "x' OR '1'='1", lookup.Miss, ""},
		{"UTF-8 key", "users", "jürgen@example.test", lookup.Hit, "ok-utf8"},
		{"more rows than max", "users", "many@example.test", lookup.Config, ""},
		{"value over the reply limit", "users", "long@example.test", lookup.Config, ""},
		{"undefined table", "missing", "anna@example.test", lookup.Config, ""},
		{"statement timeout", "slow", "anna@example.test", lookup.Timeout, ""},
		{"write refused", "write", "anna@example.test", lookup.Config, ""},
		{"database down", "down", "anna@example.test", lookup.Unavailable, ""},
		{"still serving", "users", "anna@example.test", lookup.Hit, "ok"},
	} {
		r := c.Lookup(ctx, tc.m, tc.key)
		if r.Kind != tc.kind || string(r.Value) != tc.value {
			t.Errorf("%s: %v %q (%s), want %v %q", tc.name, r.Kind, r.Value, r.Detail, tc.kind, tc.value)
		}

		if strings.Contains(r.Detail, "example.test") {
			t.Errorf("%s: a diagnostic quotes data: %q", tc.name, r.Detail)
		}
	}
}
