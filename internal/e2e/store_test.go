//go:build e2e && unix

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// storeUnderTest selects the queue store of a run. SWITCHPOST_E2E_STORE
// is "file" (the default) or "postgresql"; the latter needs the isolated
// database of contrib/pgtest/run.sh (SWITCHPOST_PG_SOCKET) and fails
// without it, never skips (M2.1 A5).
type storeUnderTest struct {
	block    string // the queue.store fields
	profiles string // top-level postgresql.profiles, if any
	pg       *pgStore
}

type pgStore struct {
	socket, namespace string
}

func newStore(t *testing.T, dir string) storeUnderTest {
	t.Helper()

	switch os.Getenv("SWITCHPOST_E2E_STORE") {
	case "", "file":
		return storeUnderTest{block: fmt.Sprintf("      queue.type: file\n      queue.directory: %q\n", dir+"/spool")}
	case "postgresql":
	default:
		t.Fatal("SWITCHPOST_E2E_STORE: file or postgresql")
	}

	sock := os.Getenv("SWITCHPOST_PG_SOCKET")
	if sock == "" {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	// The queue connects as an ordinary role when run.sh provides one;
	// the test's own connections use the superuser.
	user := os.Getenv("SWITCHPOST_PG_USER")
	if user == "" {
		user = "switchpost"
	}

	b := make([]byte, 8)
	_, _ = rand.Read(b)
	ns := "e" + hex.EncodeToString(b)

	return storeUnderTest{
		block: fmt.Sprintf("      queue.type: postgresql\n      queue.profile_ref: test\n      queue.namespace: %s\n", ns),
		profiles: fmt.Sprintf("postgresql.profiles:\n  test:\n    postgresql.endpoint: %q\n    postgresql.database: switchpost\n"+
			"    postgresql.username: %s\n", sock, user),
		pg: &pgStore{socket: sock, namespace: ns},
	}
}

// conn opens a connection of the test's own; the caller closes it.
func (s storeUnderTest) conn(t *testing.T, ctx context.Context) *pgx.Conn {
	t.Helper()

	dir, file := path.Split(s.pg.socket)

	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=%s port=%s dbname=switchpost user=switchpost sslmode=disable application_name=e2e-test",
		path.Clean(dir), file[len(".s.PGSQL."):]))
	if err != nil {
		t.Fatal(err)
	}

	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("test connection: %v", err)
	}

	return c
}

// ready reports whether the database accepts a connection.
func (s storeUnderTest) ready() bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	dir, file := path.Split(s.pg.socket)

	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=%s port=%s dbname=switchpost user=switchpost sslmode=disable application_name=e2e-test",
		path.Clean(dir), file[len(".s.PGSQL."):]))
	if err != nil {
		return false
	}

	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return false
	}

	_ = c.Close(ctx)

	return true
}

// content lists the namespace's prepared acceptances (with a ".part"
// suffix, as the file store's part files) and jobs that hold content,
// read on a connection of the test's own.
func (s storeUnderTest) content(t *testing.T) []string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c := s.conn(t, ctx)
	defer c.Close(context.Background())

	rows, err := c.Query(ctx, `SELECT qid || '.part' FROM sp_acceptance WHERE namespace = $1 AND state = 'prepared'
		UNION ALL SELECT qid FROM sp_job WHERE namespace = $1 AND NOT content_released ORDER BY 1`, s.pg.namespace)
	if err != nil {
		t.Fatalf("content query: %v", err)
	}

	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// account returns the account recorded with a job. For the file store
// the queue must be stopped (the store lock); PostgreSQL is read on a
// connection of the test's own.
func (s storeUnderTest) account(t *testing.T, dir, qid string) string {
	t.Helper()

	if s.pg == nil {
		st, err := filestore.Open(filestore.Config{Dir: filepath.Join(dir, "spool"), Retry: queue.RetryPolicy{
			InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour,
		}})
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = st.Close() }()

		j, ok := st.Job(queue.QueueID(qid))
		if !ok {
			t.Fatalf("job %s not in the store", qid)
		}

		return j.Env.Account
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c := s.conn(t, ctx)
	defer c.Close(context.Background())

	var a string
	if err := c.QueryRow(ctx, "SELECT COALESCE(env_account, '') FROM sp_job WHERE namespace = $1 AND qid = $2", s.pg.namespace, qid).Scan(&a); err != nil {
		t.Fatalf("job account: %v", err)
	}

	return a
}
