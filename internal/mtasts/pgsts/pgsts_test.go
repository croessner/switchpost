//go:build pgtest

package pgsts

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/pgpool"
)

func testConfig(t *testing.T) pgpool.Config {
	t.Helper()

	dir, port, err := config.PostgreSQLEndpoint(os.Getenv("SWITCHPOST_PG_SOCKET"))
	if err != nil {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	return pgpool.Config{Host: dir, Port: port, Database: "switchpost", User: "switchpost", ConnectTimeout: 2 * time.Second, StatementTimeout: 3 * time.Second, PoolSize: 4}
}

func open(t *testing.T, scope string) *Store {
	t.Helper()

	s, err := Open(t.Context(), testConfig(t), scope)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(s.Close)

	return s
}

func stored(id string, fetched time.Time) mtasts.Stored {
	p := mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: 24 * time.Hour, ID: id}

	return mtasts.Stored{Policy: p, Fetched: fetched, Expires: fetched.Add(p.MaxAge)}
}

// TestStore (M12.3): several processes share the policies of one scope, the
// one fetched last stands whatever order they are saved in, and scopes are
// apart.
func TestStore(t *testing.T) {
	var wg sync.WaitGroup

	scope := "t-" + time.Now().Format(time.RFC3339Nano)
	stores := make([]*Store, 4)

	for i := range stores {
		wg.Go(func() { stores[i] = open(t, scope) })
	}

	wg.Wait()

	now := time.Now().UTC()

	for i := range 20 {
		wg.Go(func() {
			if _, err := stores[i%4].Save("a.test", stored("id"+string(rune('a'+i)), now.Add(time.Duration(i)*time.Second))); err != nil {
				t.Error(err)
			}
		})
	}

	wg.Wait()

	last := stored("idt", now.Add(19*time.Second))
	for i, s := range stores {
		if st, ok, err := s.Load("a.test"); err != nil || !ok || st.Policy.ID != last.Policy.ID || !st.Expires.Equal(last.Expires) {
			t.Fatalf("store %d: %+v %v %v", i, st, ok, err)
		}
	}

	if st, err := stores[0].Save("a.test", stored("old", now)); err != nil || st.Policy.ID != "idt" {
		t.Errorf("an earlier policy: %+v %v", st, err)
	}

	if _, ok, err := open(t, scope+"-other").Load("a.test"); ok || err != nil {
		t.Errorf("another scope: %v %v", ok, err)
	}
}

// TestStoreRecords: a record that cannot be read is an error while it may be
// in force and nothing once it has expired, and expired ones are removed.
func TestStoreRecords(t *testing.T) {
	scope, now := "r-"+time.Now().Format(time.RFC3339Nano), time.Now().UTC()
	s := open(t, scope)

	if _, err := s.Save("a.test", stored("a", now)); err != nil {
		t.Fatal(err)
	}

	exec := func(q string) {
		if _, err := s.pool.Exec(context.Background(), q, scope); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE sp_sts_policy SET record = replace(record, 'enforce', 'nonsense') WHERE scope = $1")

	if _, ok, err := s.Load("a.test"); ok || !errors.Is(err, mtasts.ErrCorrupt) {
		t.Errorf("a damaged record: %v %v", ok, err)
	}

	exec("UPDATE sp_sts_policy SET expires = 1 WHERE scope = $1")

	if _, ok, err := s.Load("a.test"); ok || err != nil {
		t.Errorf("a damaged record that expired: %v %v", ok, err)
	}

	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := s.Save("b.test", stored("b", now)); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := s.pool.QueryRow(context.Background(), "SELECT count(*) FROM sp_sts_policy WHERE scope = $1", scope).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d records after the reclaim, %v", n, err)
	}
}

// TestStoreDown: without the database a lookup fails instead of finding no
// policy, and the error names neither the server nor the role.
func TestStoreDown(t *testing.T) {
	c := testConfig(t)
	s := open(t, "down")
	s.pool.Close()

	if _, ok, err := s.Load("a.test"); ok || err == nil {
		t.Errorf("a closed store: %v %v", ok, err)
	}

	c.Host, c.ConnectTimeout = t.TempDir(), 300*time.Millisecond
	if _, err := Open(t.Context(), c, "x"); err == nil || strings.Contains(err.Error(), c.Host) {
		t.Errorf("%v", err)
	}
}
