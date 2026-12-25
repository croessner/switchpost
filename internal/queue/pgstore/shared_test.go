//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
)

// managers opens n stores that share one namespace.
func managers(t *testing.T, n int, edit func(*Config)) []*Store {
	t.Helper()

	cfg := baseConfig(t)
	cfg.Shared = true

	if edit != nil {
		edit(&cfg)
	}

	out := make([]*Store, n)
	for i := range out {
		out[i] = open(t, cfg)
	}

	return out
}

func publishOne(t *testing.T, s *Store, route string, rcpts int) queue.QueueID {
	t.Helper()

	env := queue.Envelope{From: "a@example.org"}

	for i := range rcpts {
		a := fmt.Sprintf("r%d@example.test", i)
		env.Recipients = append(env.Recipients, queue.Recipient{Original: a, Effective: a, Route: route})
	}

	return publishEnv(t, s, env)
}

func publishEnv(t *testing.T, s *Store, env queue.Envelope) queue.QueueID {
	t.Helper()

	ctx, body := context.Background(), []byte("Subject: t\r\n\r\nbody\r\n")
	acc := queue.NewAcceptanceID()
	h := sha256.Sum256(body)

	if _, err := s.Prepare(ctx, acc, s.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.WriteContent(ctx, acc, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}

	qid, err := s.Publish(ctx, acc, env, int64(len(body)), hex.EncodeToString(h[:]), policy)
	if err != nil {
		t.Fatal(err)
	}

	return qid
}

// TestSharedNamespace (M15.2): managers that share a namespace join its epoch;
// one that does not share it and they exclude each other, both ways; the first
// after all are gone starts a new epoch, which fences what is left of them.
func TestSharedNamespace(t *testing.T) {
	s := managers(t, 2, nil)
	if s[0].epoch != s[1].epoch {
		t.Errorf("epochs %d and %d", s[0].epoch, s[1].epoch)
	}

	alone := s[0].cfg
	alone.Shared = false

	if _, err := Open(context.Background(), alone); !errors.Is(err, queue.ErrLocked) {
		t.Errorf("an owner of its own beside managers: %v", err)
	}

	qid := publishOne(t, s[0], "a", 1)
	if _, ok, err := s[1].Job(t.Context(), qid); !ok || err != nil {
		t.Errorf("the other manager does not see the job: %t %v", ok, err)
	}

	// Both lose their locks as a frozen process does; only one is told.
	_ = s[1].Close()
	execSQL(t, alone, "SELECT pg_terminate_backend($1, 5000)", int64(s[0].lock.PgConn().PID()))

	next := open(t, alone)
	if next.epoch != s[0].epoch+1 {
		t.Errorf("epoch %d after %d", next.epoch, s[0].epoch)
	}

	if _, err := s[0].Prepare(t.Context(), queue.NewAcceptanceID(), time.Now().Add(time.Hour)); !errors.Is(err, queue.ErrFailed) {
		t.Errorf("a fenced manager writes: %v", err)
	}

	shared := alone
	shared.Shared = true

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	if _, err := Open(ctx, shared); err == nil {
		t.Error("a manager joined an owner that does not share")
	}
}

// TestSharedLead (M15.2): one manager leads; it keeps the lead while it asks, and
// loses it to another when it hangs.
func TestSharedLead(t *testing.T) {
	clk := clock.NewManual(time.Unix(1_800_000_000, 0))
	s := managers(t, 2, func(c *Config) { c.Clock = clk })

	lead := func(i int) bool {
		t.Helper()

		ok, err := s[i].Lead(t.Context(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}

		return ok
	}

	if !lead(0) || lead(1) {
		t.Fatal("not exactly one leads")
	}

	clk.Advance(9 * time.Second)

	if !lead(0) || lead(1) {
		t.Error("the leader did not keep the lead")
	}

	clk.Advance(10 * time.Second)

	if !lead(1) || lead(0) {
		t.Error("a hanging leader keeps the lead")
	}
}

// TestSharedTurns (M15.2): a lease judged before another manager's is refused
// without a trace, and a route's spacing holds across managers.
func TestSharedTurns(t *testing.T) {
	clk := clock.NewManual(time.Unix(1_800_000_000, 0))
	s := managers(t, 2, func(c *Config) { c.Clock = clk })

	a, b, c := publishOne(t, s[0], "r", 1), publishOne(t, s[0], "r", 1), publishOne(t, s[1], "r", 1)

	cursor, err := s[0].Cursor(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	take := func(i int, qid queue.QueueID, judged int64) error {
		_, err := s[i].Lease(t.Context(), queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}, Judged: judged, Spacing: 5 * time.Second})

		return err
	}

	if err := take(0, a, cursor+1); err != nil {
		t.Fatal(err)
	}

	clk.Advance(5 * time.Second)

	if err := take(1, b, cursor+1); !errors.Is(err, queue.ErrRaced) {
		t.Errorf("limits judged before another lease: %v", err)
	}

	// The refused turn took nothing: the route is still free.
	if err := take(1, b, cursor+2); err != nil {
		t.Errorf("judged again: %v", err)
	}

	clk.Advance(4 * time.Second)

	if err := take(0, c, 0); !errors.Is(err, queue.ErrPaced) {
		t.Errorf("within the spacing: %v", err)
	}

	clk.Advance(time.Second)

	if err := take(0, c, 0); err != nil {
		t.Errorf("after the spacing: %v", err)
	}
}

// TestSharedClock (M15.2): managers go by the database's clock, whatever their
// hosts' clocks say, and give their own workers times of their own host.
func TestSharedClock(t *testing.T) {
	s := managers(t, 2, func(c *Config) { c.Clock = clock.System{} })

	if d := time.Duration(s[0].offset.Load()).Abs(); d == 0 || d > time.Second {
		t.Errorf("offset %v on one host", d)
	}

	// This host is an hour behind.
	s[1].offset.Store(int64(time.Hour))

	qid := publishOne(t, s[1], "r", 1)

	l, err := s[1].Lease(t.Context(), queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if d := time.Until(l.Deadline); d > queue.LeaseDuration || d < queue.LeaseDuration-10*time.Second {
		t.Errorf("a worker on the slow host has %v", d)
	}

	// So is a lifetime another instance handed over to the slow host.
	qid = publishEnv(t, s[1], queue.Envelope{From: "a@example.org", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r", Expires: time.Now().Add(time.Minute)}}})

	j, ok, err := s[1].Job(t.Context(), qid)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}

	if left := j.Rcpts[0].Expires.Sub(s[1].now()); left < 50*time.Second || left > time.Minute {
		t.Errorf("a minute handed over became %v", left)
	}

	if s[0].now().After(s[1].now()) {
		t.Error("the offset has no effect")
	}
}

// TestSharedManagersRace (M15.2): managers that select, lease, report, publish and
// do the upkeep at once give every recipient exactly one successful attempt, and
// never two leases more than the limit they judge.
func TestSharedManagersRace(t *testing.T) {
	const (
		jobs, rcpts = 60, 3
		limit       = 4
	)

	s := managers(t, 3, func(c *Config) { c.Clock = clock.System{} })

	for i := range jobs {
		publishOne(t, s[i%len(s)], "r", rcpts)
	}

	r := &race{t: t, count: map[string]int{}, want: jobs * rcpts, limit: limit, end: time.Now().Add(time.Minute)}

	var wg sync.WaitGroup

	for i := range s {
		for range 3 {
			wg.Go(func() { r.work(s[i]) })
		}

		wg.Go(func() { r.upkeep(s[i]) })
	}

	wg.Wait()

	for k, n := range r.count {
		if n != 1 {
			t.Errorf("%s was sent %d times", k, n)
		}
	}

	if len(r.count) != jobs*rcpts || r.most > limit {
		t.Errorf("%d recipients of %d done, at most %d leases at once", len(r.count), jobs*rcpts, r.most)
	}
}

// TestSharedReclaim: a batch leaves a mark that another manager holds. It has
// locked the counters by then, so waiting for the mark could end in a deadlock.
func TestSharedReclaim(t *testing.T) {
	s := managers(t, 2, nil)

	for range 2 {
		published(t, s[0])
	}

	ctx := t.Context()

	// Two small marks, which one batch would take together.
	err := s[0].inTx(ctx, "test marks", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sp_deletion (namespace, qid, kind, marked_at, pending)
			SELECT namespace, qid, 'content', row_number() OVER (ORDER BY qid), len FROM sp_job WHERE namespace = $1`, s[0].cfg.Namespace)

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	err = s[1].inTx(ctx, "test hold", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM sp_deletion WHERE namespace = $1 AND marked_at = 2 FOR UPDATE", s[1].cfg.Namespace); err != nil {
			return err
		}

		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		more, err := s[0].Reclaim(wait)
		if err != nil {
			t.Errorf("a batch beside a held mark: %v", err)
		}

		if more {
			t.Error("a batch asks to go on at once, with only a held mark left")
		}

		var left []int64
		if err := tx.QueryRow(ctx, "SELECT array_agg(marked_at) FROM sp_deletion WHERE namespace = $1", s[1].cfg.Namespace).Scan(&left); err != nil {
			return err
		}

		if len(left) != 1 || left[0] != 2 {
			t.Errorf("marks left: %v, want the held one", left)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if more, err := s[1].Reclaim(ctx); err != nil || more {
		t.Fatalf("the released mark: more %v, %v", more, err)
	}

	if _, b, _ := counters(t, s[0]); b != 0 {
		t.Errorf("%d bytes left", b)
	}
}

// race counts what the managers of one namespace do at once.
type race struct {
	t           *testing.T
	mu          sync.Mutex
	count       map[string]int
	want, limit int
	most        int
	end         time.Time
}

func (r *race) running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.count) < r.want && time.Now().Before(r.end)
}

func (r *race) seen(active int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.most = max(r.most, active)
}

func (r *race) work(s *Store) {
	for r.running() {
		l, ok := raceTurn(r.t, s, r.limit, r.seen)
		if !ok {
			continue
		}

		var res []queue.Result
		for _, i := range l.Rcpts {
			res = append(res, queue.Result{Recipient: i, Outcome: queue.OutcomeRelayed, Code: 250})
		}

		if err := s.Report(context.Background(), queue.Token(l.Token), res); err != nil {
			r.t.Errorf("report: %v", err)
		}

		r.mu.Lock()
		for _, i := range l.Rcpts {
			r.count[fmt.Sprint(l.QID, i)]++
		}
		r.mu.Unlock()
	}
}

func (r *race) upkeep(s *Store) {
	for r.running() {
		for _, step := range []func(context.Context) (bool, error){s.Expire, s.Sweep, s.Reclaim} {
			if _, err := step(context.Background()); err != nil {
				r.t.Errorf("upkeep: %v", err)
			}
		}
	}
}

// raceTurn is one reservation as the service makes it.
func raceTurn(t *testing.T, s *Store, limit int, seen func(int)) (queue.Lease, bool) {
	t.Helper()

	ctx := context.Background()

	cursor, err := s.Cursor(ctx)
	if err != nil {
		t.Error(err)

		return queue.Lease{}, false
	}

	active, err := s.Active(ctx)
	if err != nil {
		t.Error(err)

		return queue.Lease{}, false
	}

	seen(len(active))

	if len(active) >= limit {
		return queue.Lease{}, false
	}

	cands, err := s.Select(ctx, 1, func(c *queue.Candidate) bool { c.Judged = cursor + 1; return true })
	if err != nil || len(cands) == 0 {
		return queue.Lease{}, false
	}

	l, err := s.Lease(ctx, cands[0])
	if err != nil && !errors.Is(err, queue.ErrRaced) && !errors.Is(err, queue.ErrNotDue) {
		t.Errorf("lease: %v", err)
	}

	return l, err == nil
}

// TestSharedJoin (M15.2): a manager that waits behind a move does not take over
// what it left; one that finds nobody serving founds the namespace itself.
func TestSharedJoin(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Shared, cfg.Clock = true, clock.System{}

	src, err := Source(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	joined := make(chan error, 1)

	go func() {
		s, err := Open(context.Background(), cfg)
		if err == nil {
			_ = s.Close()
		}

		joined <- err
	}()

	time.Sleep(500 * time.Millisecond)

	if err := errors.Join(src.Retire(t.Context(), "m1"), src.Close()); err != nil {
		t.Fatal(err)
	}

	if err := <-joined; !errors.Is(err, queue.ErrMoved) {
		t.Errorf("joined a queue that moved away: %v", err)
	}

	if err := Activate(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	// Several start at once with nobody there: one founds, the others join.
	var (
		wg     sync.WaitGroup
		stores [4]*Store
	)

	for i := range stores {
		wg.Go(func() {
			var err error
			if stores[i], err = Open(context.Background(), cfg); err != nil {
				t.Errorf("start %d: %v", i, err)
			}
		})
	}

	wg.Wait()

	for _, s := range stores {
		if s != nil {
			if s.epoch != stores[0].epoch {
				t.Errorf("epochs %d and %d", s.epoch, stores[0].epoch)
			}

			defer func() { _ = s.Close() }()
		}
	}

	// They ask for the lead at once, again and again, and none fails.
	for _, s := range stores {
		wg.Go(func() {
			for range 50 {
				if _, err := s.Lead(context.Background(), time.Second); err != nil {
					t.Errorf("lead: %v", err)
				}
			}
		})
	}

	wg.Wait()
}

// TestSharedWriters (M15.2): of two managers that write the same acceptance's
// content the later one has it; the earlier one never seals the other's bytes.
func TestSharedWriters(t *testing.T) {
	s := managers(t, 2, func(c *Config) { c.Clock = clock.System{} })
	ctx, acc := context.Background(), queue.NewAcceptanceID()

	if _, err := s[0].Prepare(ctx, acc, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	r, w := io.Pipe()
	first := make(chan error, 1)

	go func() {
		_, _, err := s[0].WriteContent(ctx, acc, r)
		first <- err
	}()

	block := bytes.Repeat([]byte("a"), 3<<20)
	if _, err := w.Write(block); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s[1].WriteContent(ctx, acc, bytes.NewReader(bytes.Repeat([]byte("b"), 3<<20)))
	if err != nil {
		t.Fatal(err)
	}

	_ = w.Close()

	if err := <-first; !errors.Is(err, queue.ErrConflict) {
		t.Errorf("the overtaken writer: %v", err)
	}

	env := queue.Envelope{From: "a@example.org", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r"}}}

	qid, err := s[1].Publish(ctx, acc, env, n, sum, policy)
	if err != nil {
		t.Fatal(err)
	}

	rc, err := s[0].MovedContent(ctx, qid)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = rc.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil || hex.EncodeToString(h.Sum(nil)) != sum {
		t.Errorf("the content is not what its checksum says: %v", err)
	}
}

// TestReportRepeat: a repeated publication of a report is the same one, whether or not
// its original's record still names a session.
func TestReportRepeat(t *testing.T) {
	first := queue.Envelope{Report: &queue.ReportOf{QueueID: "Q"}, Provenance: "session"}
	repeat, mail := first, first
	repeat.Provenance = ""
	mail.Report = nil

	other := mail
	other.Provenance = ""

	if envSum(first) != envSum(repeat) {
		t.Error("a repeated report is another one")
	}

	if envSum(mail) == envSum(other) {
		t.Error("the provenance of other mail does not count")
	}
}
