//go:build pgtest

package pgstore

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
)

// server is a PostgreSQL server of its own beside the test (contrib/pgtest/ha.sh
// runs both in one container without a network).
type server struct {
	t         *testing.T
	data, dir string
}

func (s *server) run(name string, args ...string) {
	s.t.Helper()

	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		s.t.Fatalf("%s: %v\n%s", name, err, out)
	}
}

func (s *server) start() {
	s.t.Helper()
	s.run("pg_ctl", "-D", s.data, "-l", s.data+".log", "-o", "-c listen_addresses='' -c unix_socket_directories="+s.dir, "-w", "start")
}

func (s *server) kill() {
	s.t.Helper()
	s.run("pg_ctl", "-D", s.data, "-m", "immediate", "-w", "stop")
}

func (s *server) sql(q string) string {
	s.t.Helper()

	c, err := pgx.Connect(context.Background(), "host="+s.dir+" user=switchpost dbname=postgres")
	if err != nil {
		s.t.Fatal(err)
	}

	defer func() { _ = c.Close(context.Background()) }()

	var v string
	if err := c.QueryRow(context.Background(), q).Scan(&v); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.t.Fatalf("%s: %v", q, err)
	}

	return v
}

// pair starts a primary and its streaming standby, synchronous if asked for.
func pair(t *testing.T, sync bool) (primary, standby *server) {
	t.Helper()

	if os.Getenv("SWITCHPOST_PG_HA") == "" {
		t.Skip("needs servers of its own: contrib/pgtest/ha.sh")
	}

	at := func(name string) *server {
		d, err := os.MkdirTemp("", "ha")
		if err != nil {
			t.Fatal(err)
		}

		s := &server{t: t, data: filepath.Join(d, name), dir: d}

		t.Cleanup(func() {
			_ = exec.Command("pg_ctl", "-D", s.data, "-m", "immediate", "stop").Run()
			_ = os.RemoveAll(d)
		})

		return s
	}

	primary, standby = at("primary"), at("standby")
	primary.run("initdb", "-D", primary.data, "-U", "switchpost", "--auth=trust", "-N")
	primary.start()
	primary.run("pg_basebackup", "-h", primary.dir, "-U", "switchpost", "-D", standby.data, "-R", "-X", "stream", "-C", "-S", "standby", "-d", "application_name=standby")
	standby.start()

	if sync {
		primary.sql("ALTER SYSTEM SET synchronous_standby_names = 'standby'")
		primary.sql("SELECT pg_reload_conf()::text")
	}

	for range 100 {
		if primary.sql("SELECT coalesce(max(sync_state), '') FROM pg_stat_replication") != map[bool]string{true: "sync", false: "async"}[sync] {
			time.Sleep(100 * time.Millisecond)
		}
	}

	return primary, standby
}

func (s *server) config(durability string) Config {
	cfg := Config{Namespace: "ha", Clock: clock.System{}, Retry: policy, MaxMessages: 1000, MaxBytes: 1 << 30, Durability: durability}
	cfg.Conn.Host, cfg.Conn.Port, cfg.Conn.Database, cfg.Conn.User = s.dir, 5432, "postgres", "switchpost"
	cfg.Conn.ConnectTimeout, cfg.Conn.StatementTimeout, cfg.Conn.PoolSize = 2*time.Second, 2*time.Second, 4

	return cfg
}

// TestFailoverSynchronous (M15.4): with remote_apply a confirmed message is on the
// standby, a commit no standby confirms is never reported as done, and after a
// promotion the next owner fences the old one and finds every job, lease and
// result.
func TestFailoverSynchronous(t *testing.T) {
	primary, standby := pair(t, true)
	ctx := context.Background()
	s := open(t, primary.config(levelApply))

	done, open1 := publishOne(t, s, "r", 1), publishOne(t, s, "r", 1)

	l, err := s.Lease(ctx, queue.Candidate{QID: done, Route: "r", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Report(ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeRelayed, Code: 250}}); err != nil {
		t.Fatal(err)
	}

	loseStandby(t, s, standby)

	if _, err := Open(ctx, primary.config(levelApply)); !errors.Is(err, queue.ErrUnavailable) {
		t.Errorf("opened without a standby: %v", err)
	}

	standby.start()

	if _, err := Open(ctx, standby.config(levelApply)); !errors.Is(err, queue.ErrUnavailable) {
		t.Errorf("opened on a standby: %v", err)
	}

	for range 50 {
		if s, err = Open(ctx, primary.config(levelApply)); err == nil {
			break
		}

		time.Sleep(200 * time.Millisecond)
	}

	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = s.Close() }()

	last := publishOne(t, s, "r", 1)

	// The primary dies, and the tools beside it promote the standby.
	primary.kill()

	if _, err := s.Prepare(ctx, queue.NewAcceptanceID(), time.Now().Add(time.Hour)); err == nil {
		t.Error("a dead primary took a write")
	}

	standby.run("pg_ctl", "-D", standby.data, "-w", "promote")

	checkPromoted(t, standby, s.epoch, map[queue.QueueID]queue.State{done: queue.StateRelayed, open1: queue.StateReady, last: queue.StateReady})
}

// TestFailoverLocal (M15.4): the remote levels are refused where nothing is
// synchronous; with local the queue opens again on the same history, not on a
// promoted standby's.
func TestFailoverLocal(t *testing.T) {
	primary, standby := pair(t, false)
	ctx := context.Background()

	if _, err := Open(ctx, primary.config(levelWrite)); !errors.Is(err, queue.ErrFailed) {
		t.Errorf("remote_write without a synchronous standby: %v", err)
	}

	for range 2 {
		s, err := Open(ctx, primary.config("local"))
		if err != nil {
			t.Fatal(err)
		}

		publishOne(t, s, "r", 1)

		_ = s.Close()
	}

	primary.kill()
	standby.run("pg_ctl", "-D", standby.data, "-w", "promote")

	if _, err := Open(ctx, standby.config("local")); !errors.Is(err, errHistory) || errors.Is(err, queue.ErrUnavailable) {
		t.Errorf("a promoted standby: %v", err)
	}

	for _, accept := range []int64{1, 3} {
		cfg := standby.config("local")
		cfg.AcceptTimeline = accept

		if _, err := Open(ctx, cfg); !errors.Is(err, errHistory) {
			t.Errorf("another timeline accepted: %v", err)
		}
	}

	cfg := standby.config("local")
	cfg.AcceptTimeline = 2
	_ = open(t, cfg).Close()

	// It is the queue's history from now on.
	open(t, standby.config("local"))
}

// loseStandby takes the standby away for a moment, then for good.
func loseStandby(t *testing.T, s *Store, standby *server) {
	t.Helper()

	ctx := context.Background()

	// The standby is gone: the write stays on the primary alone.
	standby.kill()

	acc := queue.NewAcceptanceID()
	if _, err := s.Prepare(ctx, acc, time.Now().Add(time.Hour)); !errors.Is(err, queue.ErrUnknownOutcome) {
		t.Errorf("a commit without a standby: %v", err)
	}

	if st, _, err := s.Clarify(ctx, acc, ""); err == nil {
		t.Errorf("a write no standby has is seen as %v", st)
	}

	// It comes back in time: the store goes on, and the write is there.
	standby.start()

	var err error

	for range 50 {
		var st queue.Clarification
		if st, _, err = s.Clarify(ctx, acc, ""); err == nil && st == queue.ClarifyPrepared {
			break
		}

		time.Sleep(200 * time.Millisecond)
	}

	if err != nil {
		t.Errorf("with the standby back: %v", err)
	}

	standby.kill()

	// It stays away: the store stops, so that a supervisor starts it anew.
	for end := time.Now().Add(standbyGrace + 5*time.Second); s.latched() == nil && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
	}

	if err := s.latched(); !errors.Is(err, queue.ErrFailed) {
		t.Errorf("the store goes on without a standby: %v", err)
	}

	_ = s.Close()
}

// checkPromoted opens the queue on the promoted standby.
func checkPromoted(t *testing.T, standby *server, epoch int64, want map[queue.QueueID]queue.State) {
	t.Helper()

	ctx := context.Background()

	// The new primary has no standby of its own yet.
	if _, err := Open(ctx, standby.config(levelApply)); err == nil || !strings.Contains(err.Error(), "synchronous") {
		t.Errorf("a new primary without a standby: %v", err)
	}

	// The operator goes on without one; the history was covered so far, which
	// local cannot know.
	if _, err := Open(ctx, standby.config("local")); !errors.Is(err, errHistory) {
		t.Errorf("a new history with local: %v", err)
	}

	cfg := standby.config("local")
	cfg.AcceptTimeline = 2
	n := open(t, cfg)

	if n.epoch <= epoch {
		t.Errorf("epoch %d after %d", n.epoch, epoch)
	}

	for qid, state := range want {
		if j, ok, err := n.Job(ctx, qid); err != nil || !ok || j.Rcpts[0].State != state {
			t.Errorf("%s after the switch: %t %v %+v", qid, ok, err, j.Rcpts)
		}
	}
}
