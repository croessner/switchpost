package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/croessner/switchpost/internal/queue"
)

// What a confirmed write survives (M15.4; ARCHITECTURE "Operations and
// failover"). SwitchPost asks for a commit level and checks that the server gives
// it. Replication is PostgreSQL's, and which server is the primary is decided by
// the tools beside it: the endpoint always leads to that one.

// Commit levels of postgresql.durability. local waits for the server's own disk
// and for a synchronous standby where one is set up.
const (
	levelWrite = "remote_write"
	levelApply = "remote_apply"
)

func (s *Store) remote() bool {
	return s.cfg.Durability == levelWrite || s.cfg.Durability == levelApply
}

// level is the value of synchronous_commit.
func (s *Store) level() string {
	if s.remote() {
		return s.cfg.Durability
	}

	return "on"
}

var (
	// errNotReplicated: the server gave up waiting for a standby. The write is on
	// the primary alone, so nothing may be confirmed on its strength; the next
	// start writes first and so waits until everything before it is replicated.
	errNotReplicated = fmt.Errorf("%w: no synchronous standby confirmed a commit", queue.ErrFailed)
	errHistory       = fmt.Errorf("%w: the database has a new history since the queue's last owner, after a promotion or a restore, and postgresql.durability local does not cover writes confirmed before it", queue.ErrFailed)
	errNoStandby     = fmt.Errorf("%w: no synchronous standby is connected", queue.ErrUnavailable)
	// errStandby: the endpoint leads to a server that is no primary (yet).
	errStandby = fmt.Errorf("%w: the server is in recovery", queue.ErrUnavailable)
)

// standbyGrace is how long the store goes on without a connected standby.
const standbyGrace = 10 * time.Second

// notice marks a connection whose commit the server gave up replicating: it says
// so in a warning and reports success otherwise.
func (s *Store) notice(c *pgconn.PgConn, n *pgconn.Notice) {
	if n.Code == "01000" || n.Code == "57P01" {
		s.lagging.Store(c, true)
	}
}

// commit ends a transaction. statement_timeout does not cover the wait for a
// standby, so it gets a deadline here. What is not confirmed by then is unknown,
// and stays invisible to every other transaction until a standby has it.
func (s *Store) commit(ctx context.Context, tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Conn.StatementTimeout)
	defer cancel()

	return tx.Commit(ctx)
}

// repairTime bounds the first owner's migration and repairs. Only a remote level
// has one: its last step may wait for a standby that does not come.
func (s *Store) repairTime() time.Duration {
	if s.remote() {
		return time.Minute
	}

	return time.Hour
}

// replicated writes once at the remote level, so that what a joining manager
// reads afterwards is on the standby as well.
func (s *Store) replicated(ctx context.Context) error {
	if !s.remote() {
		return nil
	}

	return s.inTx(ctx, "join", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sp_owner SET epoch = epoch WHERE namespace = $1", s.cfg.Namespace)

		return err
	})
}

// durable refuses a server that does not make commits as durable as configured.
func (s *Store) durable(ctx context.Context, c *pgx.Conn) error {
	var (
		fsync, fpw, names string
		recovery          bool
		standbys          int
	)

	// Without the right to see a standby's state its row still counts.
	if err := c.QueryRow(ctx, `SELECT current_setting('fsync'), current_setting('full_page_writes'), pg_is_in_recovery(), current_setting('synchronous_standby_names'),
		(SELECT count(*) FROM pg_stat_replication WHERE coalesce(sync_state, 'sync') IN ('sync', 'quorum') AND coalesce(state, 'streaming') = 'streaming')`).
		Scan(&fsync, &fpw, &recovery, &names, &standbys); err != nil {
		return fmt.Errorf("%w: durability check: %s", queue.ErrUnavailable, sqlState(err))
	}

	switch {
	case fsync != "on":
		return fmt.Errorf("%w: the server runs with fsync off", queue.ErrFailed)
	case fpw != "on":
		return fmt.Errorf("%w: the server runs with full_page_writes off", queue.ErrFailed)
	case recovery:
		return errStandby
	case s.remote() && names == "":
		return fmt.Errorf("%w: postgresql.durability %s needs synchronous_standby_names", queue.ErrFailed, s.cfg.Durability)
	case s.remote() && standbys == 0:
		return errNoStandby
	}

	return nil
}

// history compares the server's timeline with the one the last owner wrote on. A
// promotion or a restore starts a new one. With a remote level every confirmed
// write reached the standby that was promoted; with local some may be missing or
// undone, and a queue that goes on would lose mail or send it twice, so it stays
// closed until the operator names the timeline checked.
func (s *Store) history(ctx context.Context, tx pgx.Tx) error {
	var now, last int64

	if err := tx.QueryRow(ctx, `SELECT ('x' || substr(pg_walfile_name(pg_current_wal_insert_lsn()), 1, 8))::bit(32)::bigint,
		coalesce((SELECT timeline FROM sp_owner WHERE namespace = $1), 0)`, s.cfg.Namespace).Scan(&now, &last); err != nil {
		return err
	}

	if last != 0 && last != now && !s.remote() && s.cfg.AcceptTimeline != now {
		return fmt.Errorf("%w: timeline %d after %d: check the queue, then set queue.accept_timeline: %d", errHistory, now, last, now)
	}

	s.timeline = now

	return nil
}

// acceptOps are the transactions of mail on its way in. They never hold the
// connections that leases, renewals and results need (M15.3).
var acceptOps = []string{"prepare", "write content", "purge content", "drop content", "publish", "abort", "clarify"}

// acceptingSlots are the connections of a pool of size that accepting mail may
// take; one is always left on either side.
func acceptingSlots(size, reserved int) int {
	if reserved <= 0 {
		reserved = max(size/4, 1)
	}

	return max(size-reserved, 1)
}

// admit waits for a connection the operation may take.
func (s *Store) admit(ctx context.Context, op string) (func(), error) {
	if !slices.Contains(acceptOps, op) {
		return func() {}, nil
	}

	select {
	case s.accepting <- struct{}{}:
		return func() { <-s.accepting }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %s: %w", queue.ErrUnavailable, op, errors.Join(ctx.Err()))
	}
}
