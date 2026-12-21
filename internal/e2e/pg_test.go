//go:build e2e && unix

package e2e

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// longTx is the age at which a queue transaction counts as long: well
// below each slow peer's 3-second pause, so a transaction across one is
// caught, and above a slow runner's scheduling stalls (CI flagged
// transactions of a few hundred milliseconds).
const longTx = time.Second

// sampler watches the queue's sessions in pg_stat_activity every 100 ms
// and records any transaction older than longTx.
type sampler struct {
	mu       sync.Mutex
	samples  int
	sessions int
	long     []string
	stop     chan struct{}
	done     chan struct{}
}

func (e *env) sample(t *testing.T) *sampler {
	t.Helper()

	s := &sampler{stop: make(chan struct{}), done: make(chan struct{})}
	c := e.store.conn(t, context.Background())

	go func() {
		defer close(s.done)
		defer c.Close(context.Background())

		seen := map[string]bool{}
		tick := time.NewTicker(100 * time.Millisecond)

		defer tick.Stop()

		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			// The server's clock measures each open transaction's age.
			rows, err := c.Query(ctx, `SELECT pid::text || '@' || coalesce(xact_start::text, ''),
				coalesce(now() - xact_start > $1::interval, false)
				FROM pg_stat_activity WHERE application_name = 'switchpost-queue'`, longTx.String())

			var long []string

			n := 0

			if err == nil {
				for rows.Next() {
					var (
						k   string
						old bool
					)

					if rows.Scan(&k, &old) == nil {
						n++

						if old {
							long = append(long, k)
						}
					}
				}

				rows.Close()
			}

			cancel()

			s.mu.Lock()
			s.samples++
			s.sessions = max(s.sessions, n)

			for _, k := range long {
				if !seen[k] {
					seen[k] = true
					s.long = append(s.long, k)
				}
			}
			s.mu.Unlock()
		}
	}()

	return s
}

// selfTest holds a transaction under the queue's application name for
// longer than longTx and checks that the sampler reports it, so a quiet result means
// something.
func (s *sampler) selfTest(t *testing.T, e *env) {
	t.Helper()

	ctx := context.Background()
	c := e.store.conn(t, ctx)

	defer c.Close(ctx)

	if _, err := c.Exec(ctx, "SET application_name = 'switchpost-queue'"); err != nil {
		t.Fatal(err)
	}

	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := tx.Exec(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}

	time.Sleep(longTx + 500*time.Millisecond)

	_ = tx.Rollback(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.long) != 1 {
		t.Fatalf("sampler self-test: %v, want one long transaction", s.long)
	}

	s.long = nil
}

func (s *sampler) finish(t *testing.T) {
	t.Helper()

	close(s.stop)
	<-s.done

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.samples < 30 || s.sessions == 0 {
		t.Fatalf("sampler saw %d samples and at most %d queue sessions", s.samples, s.sessions)
	}

	if len(s.long) > 0 {
		t.Fatalf("queue transactions open for more than two sampling intervals: %v", s.long)
	}

	t.Logf("pg_stat_activity: %d samples, up to %d queue sessions, no long transaction", s.samples, s.sessions)
}

// No queue transaction stays open while a peer is slow: an inbound
// sender pausing mid-DATA, an outbound peer that stops reading after 354,
// and one that withholds its reply after the terminator.
func TestNoTransactionAcrossIO(t *testing.T) {
	e := start(t)
	if e.store.pg == nil {
		t.Skip("PostgreSQL store only (SWITCHPOST_E2E_STORE=postgresql)")
	}

	s := e.sample(t)
	s.selfTest(t, e)

	// (a) The sender pauses for 3 s after 32 KiB of content.
	c := e.dial()
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	c.write("Subject: paused\r\n\r\n" + strings.Repeat(strings.Repeat("a", 62)+"\r\n", 512))
	time.Sleep(3 * time.Second)
	expect(t, c.cmd(strings.Repeat("b", 62)+"\r\n."), "250 ")
	e.lmtp.wait(t, 1)

	// (b) The relay stops reading for 3 s after 354.
	stall := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.stall = stall
	e.relay.mu.Unlock()

	expect(t, send(t, e.dial(), "sender@example.org", []string{"one@relay.example.test"}, message), "250 ")
	time.Sleep(3 * time.Second)
	close(stall)
	e.relay.wait(t, 1)

	// (c) The relay withholds its reply after the terminator for 3 s.
	hold := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.stall, e.relay.hold = nil, hold
	e.relay.mu.Unlock()

	expect(t, send(t, e.dial(), "sender@example.org", []string{"two@relay.example.test"}, message), "250 ")
	e.relay.wait(t, 2)
	time.Sleep(3 * time.Second)
	close(hold)

	s.finish(t)
}

// The database connection is lost while the relay withholds its reply
// after the terminator, so the risk is recorded but no result is: after
// the queue and deliver restart, the recipient is uncertain with a delayed
// retry and is not delivered again at once. A container without network
// cannot stop the server, so every queue session is terminated instead.
func TestUncertainAfterDatabaseLoss(t *testing.T) {
	e := startWith(t, "10m")
	if e.store.pg == nil {
		t.Skip("PostgreSQL store only (SWITCHPOST_E2E_STORE=postgresql)")
	}

	hold := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.hold = hold
	e.relay.mu.Unlock()

	expect(t, send(t, e.dial(), "sender@example.org", []string{"far@relay.example.test"}, message), "250 ")
	e.relay.wait(t, 1) // the relay has the content and the terminator

	c := e.store.conn(t, context.Background())
	defer c.Close(context.Background())

	query := func(sql string, args []any, dst ...any) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if dst == nil {
			_, err := c.Exec(ctx, sql, args...)

			return err
		}

		return c.QueryRow(ctx, sql, args...).Scan(dst...)
	}

	if err := query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'switchpost-queue'", nil); err != nil {
		t.Fatal(err)
	}

	e.note("ledger", "every queue database session terminated")
	e.died("queue")
	e.kill("deliver")
	close(hold)
	e.restart("queue")
	e.restart("deliver")

	// The lease runs out (60 s without renewal); Expire applies the risk.
	var (
		state    string
		due, now int64
	)

	for deadline := time.Now().Add(100 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		err := query(`SELECT r.state, coalesce(r.due, 0), (extract(epoch FROM clock_timestamp()) * 1000000)::bigint
			FROM sp_recipient r WHERE r.namespace = $1`, []any{e.store.pg.namespace}, &state, &due, &now)
		if err == nil && state != "active" {
			break
		}
	}

	if state != "uncertain" || due <= now {
		t.Fatalf("recipient after the database loss: %s, due in %d µs", state, due-now)
	}

	if n := e.relay.count(); n != 1 {
		t.Fatalf("relay deliveries: %d", n)
	}

	e.note("ledger", "recipient uncertain with a delayed retry; one delivery")
}

// died waits until role has stopped on its own.
func (e *env) died(role string) {
	e.t.Helper()

	cmd := e.procs[role]
	done := make(chan struct{})

	go func() { _ = cmd.Wait(); close(done) }()

	select {
	case <-done:
		delete(e.procs, role)
		e.note("ledger", role+" stopped on its own")
	case <-time.After(15 * time.Second):
		e.t.Fatalf("%s did not stop", role)
	}
}
