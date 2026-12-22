// Package pgsts keeps the MTA-STS policies in force in PostgreSQL, for
// deliver processes on several hosts (ARCHITECTURE release gate 18). It has a
// table of its own and touches nothing of the queue store, so its role needs
// no right there.
package pgsts

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/pgpool"
)

// Store is a mtasts.Store for one scope: an instance and its resolver
// profile, whose view of the DNS the policies come from.
type Store struct {
	pool    *pgxpool.Pool
	scope   string
	timeout time.Duration
	now     func() time.Time
	// reclaimed is the time of the last reclaim in microseconds.
	reclaimed atomic.Int64
}

const (
	appName = "switchpost-deliver"
	// migration serializes the creation of the table; the class differs
	// from the queue store's advisory locks.
	migration int32 = 0x53505331 // "SPS1"
	// reclaimAfter keeps an expired policy a while for a slow clock.
	reclaimAfter = 24 * time.Hour
)

const table = `CREATE TABLE IF NOT EXISTS sp_sts_policy (
	scope   text   NOT NULL,
	domain  text   NOT NULL,
	record  text   NOT NULL,
	fetched bigint NOT NULL,
	expires bigint NOT NULL,
	PRIMARY KEY (scope, domain)
)`

// Open connects, creates the table when it is missing and removes what has
// long expired.
func Open(ctx context.Context, c pgpool.Config, scope string) (*Store, error) {
	c.App = appName
	c.Params = map[string]string{"idle_in_transaction_session_timeout": "5000"}

	pc, err := c.Pool()
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("mta-sts store: %s", state(err))
	}

	s := &Store{pool: pool, scope: scope, timeout: c.ConnectTimeout + c.StatementTimeout, now: time.Now}

	if err := s.prepare(ctx); err != nil {
		pool.Close()

		return nil, err
	}

	return s, nil
}

func (s *Store) prepare(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	// A role without the right to create it finds the table made by the
	// operator; two processes at once make it one after the other.
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var there bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('public.sp_sts_policy') IS NOT NULL").Scan(&there); err != nil || there {
			return err
		}

		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, 0)", migration); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, table)

		return err
	})
	if err != nil {
		return fmt.Errorf("mta-sts store: %s", state(err))
	}

	s.reclaim(ctx)

	return nil
}

// reclaim removes, at most once an hour, what has long expired. A failure
// leaves it for the next time.
func (s *Store) reclaim(ctx context.Context) {
	now := s.now().UnixMicro()

	if last := s.reclaimed.Load(); now-last < time.Hour.Microseconds() || !s.reclaimed.CompareAndSwap(last, now) {
		return
	}

	_, _ = s.pool.Exec(ctx, "DELETE FROM sp_sts_policy WHERE expires < $1", now-reclaimAfter.Microseconds())
}

// Close ends the connections.
func (s *Store) Close() { s.pool.Close() }

// Load implements mtasts.Store.
func (s *Store) Load(domain string) (mtasts.Stored, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	var (
		record  string
		expires int64
	)

	err := s.pool.QueryRow(ctx, "SELECT record, expires FROM sp_sts_policy WHERE scope = $1 AND domain = $2", s.scope, domain).Scan(&record, &expires)

	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return mtasts.Stored{}, false, nil
	case err != nil:
		return mtasts.Stored{}, false, fmt.Errorf("mta-sts store: %s", state(err))
	}

	st, err := mtasts.Decode(domain, []byte(record))
	if err != nil && !s.now().Before(time.UnixMicro(expires)) {
		// Expired by the row's own time: it cannot hold a policy in force.
		return mtasts.Stored{}, false, nil
	}

	return st, err == nil, err
}

// Save implements mtasts.Store: one statement decides which of two policies
// was fetched later.
func (s *Store) Save(domain string, st mtasts.Stored) (mtasts.Stored, error) {
	b, err := mtasts.Encode(domain, st)
	if err != nil {
		return st, fmt.Errorf("mta-sts store: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	tag, err := s.pool.Exec(ctx, `INSERT INTO sp_sts_policy (scope, domain, record, fetched, expires) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (scope, domain) DO UPDATE SET record = excluded.record, fetched = excluded.fetched, expires = excluded.expires
		WHERE sp_sts_policy.fetched <= excluded.fetched`, s.scope, domain, string(b), st.Fetched.UnixMicro(), st.Expires.UnixMicro())
	if err != nil {
		return st, fmt.Errorf("mta-sts store: %s", state(err))
	}

	s.reclaim(ctx)

	if tag.RowsAffected() > 0 {
		return st, nil
	}

	later, ok, err := s.Load(domain)
	if err != nil || !ok {
		return st, err
	}

	return later, nil
}

// state names a database error without its text, which may quote data.
func state(err error) string {
	var pe *pgconn.PgError

	switch {
	case errors.As(err, &pe):
		return "SQLSTATE " + pe.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}

	return "the database is not reachable"
}
