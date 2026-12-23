package pgstore

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
)

// Several managers of one namespace (M15.2; ARCHITECTURE "Horizontal scaling").
// Each holds the namespace lock in shared mode, so an owner that does not share
// and they exclude each other. The first one finds the lock free, repairs and
// migrates as its only owner and then shares it; the others join its epoch. A
// manager that hangs or loses its lock connection harms nobody: every write is
// bound to the token of a lease or to the state it expects, and its leases end
// by the database's clock, which all managers go by.

// joinWait bounds the wait for a first owner to finish its repairs.
const joinWait = 30 * time.Second

// share turns the exclusive lock of a shared namespace's first owner into a
// shared one. The session holds both for a moment, so no other can get between.
func (s *Store) share(ctx context.Context) error {
	if !s.cfg.Shared {
		return nil
	}

	if _, err := s.lock.Exec(ctx, "SELECT pg_advisory_lock_shared($1, hashtext($2))", lockClass, s.cfg.Namespace); err != nil {
		return fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
	}

	// Serving from here on: the others may join.
	if _, err := s.lock.Exec(ctx, "SELECT pg_advisory_lock_shared($1, hashtext($2)), pg_advisory_unlock($3, hashtext($2))", servingClass, s.cfg.Namespace, lockClass); err != nil {
		return fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
	}

	return s.syncClock(ctx)
}

// join enters a namespace that other managers serve and reports whether it did.
// The shared lock alone says nothing about them: whoever held the namespace may
// just have left, a move for example. Where nobody serves it, this process takes
// it as its only owner instead, with every check that goes with that.
func (s *Store) join(ctx context.Context) (bool, error) {
	for end := time.Now().Add(joinWait); ; {
		var alone, shared, served bool

		err := s.lock.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, hashtext($2))", lockClass, s.cfg.Namespace).Scan(&alone)
		if err == nil && alone {
			return false, nil
		}

		if err == nil {
			err = s.lock.QueryRow(ctx, "SELECT pg_try_advisory_lock_shared($1, hashtext($2))", lockClass, s.cfg.Namespace).Scan(&shared)
		}

		if err == nil && shared {
			err = s.lock.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND mode = 'ShareLock' AND objsubid = 2
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND classid::bigint = $1::bigint AND objid::bigint = (hashtext($2)::bigint & 4294967295))`, servingClass, s.cfg.Namespace).Scan(&served)
		}

		switch {
		case err != nil:
			return false, fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
		case served:
			return true, s.enter(ctx)
		case time.Now().After(end):
			return false, fmt.Errorf("%w: namespace %q", queue.ErrLocked, s.cfg.Namespace)
		case shared:
			if _, err := s.lock.Exec(ctx, "SELECT pg_advisory_unlock_shared($1, hashtext($2))", lockClass, s.cfg.Namespace); err != nil {
				return false, fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
			}
		}

		// Two that wait for each other must not ask in step.
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(100*time.Millisecond + rand.N(200*time.Millisecond)): //nolint:gosec // G404: jitter, no secret
		}
	}
}

// enter takes part beside a serving manager, whose founder made every check of
// the namespace while it was its only owner.
func (s *Store) enter(ctx context.Context) error {
	var (
		version int64
		phase   string
	)

	if err := s.lock.QueryRow(ctx, "SELECT o.epoch, o.phase, (SELECT max(version) FROM sp_schema) FROM sp_owner o WHERE o.namespace = $1", s.cfg.Namespace).Scan(&s.epoch, &phase, &version); err != nil {
		return fmt.Errorf("%w: join: %s", queue.ErrUnavailable, sqlState(err))
	}

	switch {
	case version != schemaVersion:
		return fmt.Errorf("%w: the managers of namespace %q use schema version %d, this binary %d: stop them all for an upgrade", queue.ErrFailed, s.cfg.Namespace, version, schemaVersion)
	case phase != "":
		return fmt.Errorf("%w: namespace %q is %s", queue.ErrMoved, s.cfg.Namespace, phase)
	}

	if _, err := s.lock.Exec(ctx, "SELECT pg_advisory_lock_shared($1, hashtext($2))", servingClass, s.cfg.Namespace); err != nil {
		return fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
	}

	return s.syncClock(ctx)
}

// syncClock measures the database's clock against this host's; a store that is
// not shared, or runs on a test's clock, keeps its own.
func (s *Store) syncClock(ctx context.Context) error {
	if _, system := s.cfg.Clock.(clock.System); !s.cfg.Shared || !system {
		return nil
	}

	begin := time.Now()

	var at time.Time
	if err := s.lock.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return fmt.Errorf("%w: clock: %s", queue.ErrUnavailable, sqlState(err))
	}

	took := time.Since(begin)
	s.offset.Store(int64(at.Sub(begin.Add(took / 2))))

	return nil
}

// now is the namespace's time.
func (s *Store) now() time.Time {
	return s.cfg.Clock.Now().Add(time.Duration(s.offset.Load())).Truncate(time.Microsecond)
}

// shared is a time of this host's clock in the namespace's time.
func (s *Store) shared(t time.Time) time.Time { return t.Add(time.Duration(s.offset.Load())) }

// local is a time of the namespace on this host's clock, for a worker here.
func (s *Store) local(t time.Time) time.Time { return t.Add(-time.Duration(s.offset.Load())) }

// Lead takes or keeps the upkeep of a shared namespace; one that hangs loses it
// when its ttl has passed.
func (s *Store) Lead(ctx context.Context, ttl time.Duration) (bool, error) {
	if !s.cfg.Shared {
		return true, s.latched()
	}

	var led bool

	err := s.inTx(ctx, "lead", func(tx pgx.Tx) error {
		now := s.now()

		tag, err := tx.Exec(ctx, `INSERT INTO sp_leader (namespace, leader, until) VALUES ($1, $2, $3)
			ON CONFLICT (namespace) DO UPDATE SET leader = $2, until = $3 WHERE sp_leader.leader = $2 OR sp_leader.until <= $4`,
			s.cfg.Namespace, s.me, micro(now.Add(ttl)), micro(now))
		led = tag.RowsAffected() > 0

		return err
	})

	return led, err
}

// paced takes the route's turn for one lease.
func (s *Store) paced(ctx context.Context, tx pgx.Tx, c queue.Candidate, now time.Time) error {
	if c.Spacing <= 0 {
		return nil
	}

	tag, err := tx.Exec(ctx, `INSERT INTO sp_pace (namespace, route, next) VALUES ($1, $2, $3)
		ON CONFLICT (namespace, route) DO UPDATE SET next = excluded.next WHERE sp_pace.next <= $4`, s.cfg.Namespace, c.Route, micro(now.Add(c.Spacing)), micro(now))
	if err == nil && tag.RowsAffected() == 0 {
		return queue.ErrPaced
	}

	return err
}
