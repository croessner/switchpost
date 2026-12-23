// Package pgstore is the PostgreSQLQueueStore (M2.1): the queue.Store
// contract on one PostgreSQL database reached over a local Unix socket.
//
// One queue process owns a namespace at a time: Open takes an advisory lock
// on a dedicated connection and raises the namespace's owner epoch, and
// every transaction checks that epoch, so a process that lost the lock can
// no longer write. No transaction spans I/O with a peer:
// the only way to run one is inTx, which takes no reader or writer.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/queue"
)

// Config configures a store. Every connection setting comes from here; the
// process environment and the user's files are never consulted.
type Config struct {
	// Conn is the server, the database and the role.
	Conn pgpool.Config
	// Namespace is the logical queue inside the database.
	Namespace string

	Clock clock.Clock
	Retry queue.RetryPolicy
	// Rand is the jitter source; nil means queue.DefaultRand.
	Rand func() float64
	// MaxMessages and MaxBytes bound prepared acceptances and jobs that
	// hold content.
	MaxMessages int64
	MaxBytes    int64
	// Shared lets several processes own the namespace at once (M15.2); without
	// it a second one is refused.
	Shared bool
	// Durability is the level of every commit: local, remote_write or
	// remote_apply; empty is local. AcceptTimeline is the history the operator
	// checked (durability.go).
	Durability     string
	AcceptTimeline int64
	// ReservedDispatch are the pool's connections accepting mail never takes; 0
	// is a quarter.
	ReservedDispatch int
	// Tuning are the settings of queue.store and queue.lease (M15.1).
	Tuning queue.Tuning
	// PingInterval checks the lock connection and the server's durability
	// settings; zero means one second.
	PingInterval time.Duration
	// Quotas are the instance's admission quotas, charged in the release
	// transaction (M3.4 WP-8b).
	Quotas []queue.QuotaProfile
	// Hold bounds the messages held at acceptance (M13.1).
	Hold queue.HoldLimits
	// CopyEnded, when set, learns of every automatic copy that Expire
	// ends, after the transaction that ended it committed (ARCHITECTURE
	// "Archive copies and role-specific controls").
	CopyEnded func(queue.EndedCopy)

	moving bool // opened by a move (move.go)
}

// Advisory lock keys: the two-key form with a fixed class keeps clear of
// other users of the database's advisory locks.
const (
	lockClass      int32 = 0x53505131 // "SPQ1": one owner per namespace
	servingClass   int32 = 0x53505133 // "SPQ3": managers that share one and serve it
	migrationClass int32 = 0x53505132 // "SPQ2": one migration at a time
)

const (
	appName = "switchpost-queue"
	// idleInTx ends a session that holds a transaction open without work:
	// a backstop behind inTx.
	idleInTx = 5 * time.Second
)

// Store is a PostgreSQLQueueStore.
type Store struct {
	cfg Config
	// schedule is the retry schedule a reload set (SetRetry).
	schedule atomic.Pointer[queue.RetryPolicy]
	pool     *pgxpool.Pool
	lock     *pgx.Conn
	epoch    int64
	// me names this process among the managers; offset is how far the
	// database's clock is ahead of this host's, which only managers that share
	// a namespace need (shared.go).
	me string
	// timeline is the history of the server this owner writes on.
	timeline int64
	offset   atomic.Int64

	// accepting bounds the transactions of accepted mail (M15.3); lagging are
	// connections whose commit was not confirmed by a standby.
	accepting chan struct{}
	lagging   sync.Map

	mu     sync.Mutex
	failed error
	// writing holds the acceptances whose content is being written by this
	// process; their blocks are not swept or rewritten concurrently.
	writing map[string]*write

	stop chan struct{}
	done chan struct{}

	// afterCommit is a test hook: it runs after a deciding commit
	// succeeded and may replace the result, which simulates a reply lost
	// after the server committed.
	afterCommit func(op string) error
	// beforeCommit is a test hook: it runs after fn succeeded, before the
	// commit is sent.
	beforeCommit func(op string, tx pgx.Tx)
	// newID is a test hook: it replaces the random queue IDs and lease
	// tokens, so two namespaces can reuse the same ones (M4.5d).
	newID func() string
}

// id returns a new random 128-bit ID, or the test hook's.
func (s *Store) id() string {
	if s.newID != nil {
		return s.newID()
	}

	return string(queue.NewAcceptanceID())
}

// write is one stream of content on its way in; id marks its blocks' acceptance.
type write struct {
	id      string
	begun   bool // the acceptance carries id
	dropped bool
}

var _ queue.Store = (*Store)(nil)

// poolConfig is the pool of the queue store's sessions; the lock connection
// is extra.
func poolConfig(cfg Config) (*pgxpool.Config, error) {
	c := cfg.Conn
	c.App = appName
	c.Params = map[string]string{
		"idle_in_transaction_session_timeout": strconv.FormatInt(idleInTx.Milliseconds(), 10),
		"lock_timeout":                        strconv.FormatInt(c.StatementTimeout.Milliseconds(), 10),
		// The lease and slot checks rely on each statement seeing what
		// committed before it.
		"default_transaction_isolation": "read committed",
	}

	return c.Pool()
}

// Open connects, checks the server's durability settings, takes the
// namespace and migrates the schema.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	cfg.Tuning = cfg.Tuning.WithDefaults()

	if cfg.Rand == nil {
		cfg.Rand = queue.DefaultRand
	}

	if cfg.PingInterval == 0 {
		cfg.PingInterval = time.Second
	}

	if err := cfg.Retry.Validate(); err != nil {
		return nil, err
	}

	pc, err := poolConfig(cfg)
	if err != nil {
		return nil, err
	}

	s := &Store{cfg: cfg, me: string(queue.NewAcceptanceID()), writing: map[string]*write{}, stop: make(chan struct{}), done: make(chan struct{})}
	s.accepting = make(chan struct{}, acceptingSlots(int(pc.MaxConns), cfg.ReservedDispatch))
	pc.ConnConfig.OnNotice = s.notice

	lock, err := pgx.ConnectConfig(ctx, pc.ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("%w: connect: %s", queue.ErrUnavailable, sqlState(err))
	}

	s.lock = lock

	if err := s.claim(ctx); err != nil {
		_ = lock.Close(context.Background())

		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		_ = lock.Close(context.Background())

		return nil, fmt.Errorf("%w: pool: %s", queue.ErrUnavailable, sqlState(err))
	}

	s.pool = pool

	if err := s.replicated(ctx); err != nil {
		pool.Close()

		_ = lock.Close(context.Background())

		return nil, fmt.Errorf("%w: %w", queue.ErrUnavailable, err)
	}

	// The watcher outlives Open's context: it runs until Close.
	go s.watch() //nolint:gosec // G118: bounded by s.stop, not by the caller's context

	return s, nil
}

// claim checks durability, takes the namespace lock, migrates and raises
// the owner epoch on the lock connection.
func (s *Store) claim(ctx context.Context) error {
	if err := s.durable(ctx, s.lock); err != nil {
		return err
	}

	var got bool
	if err := s.lock.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, hashtext($2))", lockClass, s.cfg.Namespace).Scan(&got); err != nil {
		return fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
	}

	if !got && s.cfg.Shared {
		if joined, err := s.join(ctx); joined || err != nil {
			return err
		}

		got = true // the others are gone: this one founds the namespace anew
	}

	if !got {
		return fmt.Errorf("%w: namespace %q", queue.ErrLocked, s.cfg.Namespace)
	}

	if err := s.found(ctx); err != nil {
		return err
	}

	return s.share(ctx)
}

// found prepares the namespace as its only owner: schema, repairs and a new
// epoch, which fences every earlier owner.
func (s *Store) found(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.repairTime())
	defer cancel()

	if err := s.repair(ctx); err != nil {
		return err
	}

	if _, lagging := s.lagging.LoadAndDelete(s.lock.PgConn()); lagging && s.remote() {
		return errNoStandby
	}

	return nil
}

func (s *Store) repair(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.lock, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, 0)", migrationClass); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, "SET LOCAL synchronous_commit = "+s.level()); err != nil {
			return err
		}

		if err := migrate(ctx, tx); err != nil {
			return err
		}

		if err := s.history(ctx, tx); err != nil {
			return err
		}

		if err := s.inService(ctx, tx); err != nil {
			return err
		}

		if err := backfill(ctx, tx, s.cfg.Namespace); err != nil {
			return err
		}

		if err := s.settle(ctx, tx); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `INSERT INTO sp_owner (namespace, epoch, shared, timeline) VALUES ($1, 1, $2, $3)
			ON CONFLICT (namespace) DO UPDATE SET epoch = sp_owner.epoch + 1, shared = $2, timeline = $3 RETURNING epoch`, s.cfg.Namespace, s.cfg.Shared, s.timeline).Scan(&s.epoch); err != nil {
			return err
		}

		return reconcile(ctx, tx, s.cfg.Namespace)
	})
}

// watch pings the lock connection and re-checks durability; a failure
// latches the store: the lock may be gone.
func (s *Store) watch() {
	defer close(s.done)

	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()

	absent := 0

	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}

		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Conn.StatementTimeout)

		err := s.durable(ctx, s.lock)

		// A standby that restarts is no reason to stop: every commit waits for
		// it and says so when it does not come back.
		if absent++; !errors.Is(err, errNoStandby) {
			absent = 0
		} else if time.Duration(absent)*s.cfg.PingInterval < standbyGrace {
			err = nil
		}

		if err == nil {
			err = s.syncClock(ctx)
		}

		cancel()

		if err != nil {
			s.fail(fmt.Errorf("%w: lock connection: %w", queue.ErrFailed, err))

			return
		}
	}
}

// fail latches the store.
func (s *Store) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed == nil {
		s.failed = err
	}
}

func (s *Store) latched() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.failed
}

// Close stops the watcher, releases the namespace and closes the pool.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.failed == nil {
		s.failed = queue.ErrFailed
	}
	s.mu.Unlock()

	select {
	case <-s.stop:
		return nil
	default:
		close(s.stop)
	}

	<-s.done
	s.pool.Close()

	return s.lock.Close(context.Background())
}

// errFenced: the namespace has a newer owner.
var errFenced = fmt.Errorf("%w: the namespace has a newer owner", queue.ErrFailed)

// errSchemaMoved stops a process whose schema a newer binary has moved on.
var errSchemaMoved = fmt.Errorf("%w: the database schema version changed; restart with a matching binary", queue.ErrFailed)

// inTx runs fn in one transaction that checks the owner epoch and commits
// synchronously. It is the only way to open a transaction in this package
// (TestTransactionsOnlyInInTx). A sentinel error from fn rolls back and is
// returned as is. Otherwise a failure before the commit is
// queue.ErrUnavailable (nothing applied); a failed commit is
// queue.ErrUnknownOutcome unless the server answered it with an error.
func (s *Store) inTx(ctx context.Context, op string, fn func(pgx.Tx) error) error {
	if err := s.latched(); err != nil {
		return err
	}

	done, err := s.admit(ctx, op)
	if err != nil {
		return err
	}
	defer done()

	// The connection is this transaction's until its commit is judged: a warning
	// that no standby has it belongs to this one alone.
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("%w: %s: connection: %s", queue.ErrUnavailable, op, sqlState(err))
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: %s: begin: %s", queue.ErrUnavailable, op, sqlState(err))
	}

	defer func() { _ = tx.Rollback(context.Background()) }()

	if err := s.fence(ctx, op, tx); err != nil {
		return err
	}

	if err := fn(tx); err != nil {
		if sentinel(err) {
			return err
		}

		return fmt.Errorf("%w: %s: %s", queue.ErrUnavailable, op, sqlState(err))
	}

	if op == "publish" {
		failpoint.Hit(failpoint.QueueBeforeReleaseRecord)
	}

	if s.beforeCommit != nil {
		s.beforeCommit(op, tx)
	}

	return s.end(ctx, op, tx)
}

// ownerOps write the owner's row.
var ownerOps = []string{"join", "phase", "empty", "complete"}

// fence checks in tx that this owner still is one and sets the commit level.
func (s *Store) fence(ctx context.Context, op string, tx pgx.Tx) error {
	// The fence also stops this process once a newer binary has moved the
	// schema on.
	var epoch, version int64
	// One that writes the owner's row takes it at once: two that share it first
	// would wait for each other.
	mode := "SHARE"
	if slices.Contains(ownerOps, op) {
		mode = "UPDATE"
	}

	var names string
	if err := tx.QueryRow(ctx, `SELECT o.epoch, (SELECT max(version) FROM sp_schema), current_setting('synchronous_standby_names') FROM sp_owner o WHERE o.namespace = $1 FOR `+mode+` OF o`,
		s.cfg.Namespace).Scan(&epoch, &version, &names); err != nil {
		return fmt.Errorf("%w: %s: fence: %s", queue.ErrUnavailable, op, sqlState(err))
	}

	if epoch != s.epoch {
		s.fail(errFenced)

		return errFenced
	}

	if version != schemaVersion {
		s.fail(errSchemaMoved)

		return errSchemaMoved
	}

	// Without standbys a remote level would confirm what the primary alone has.
	if s.remote() && names == "" {
		s.fail(errNotReplicated)

		return errNotReplicated
	}

	if _, err := tx.Exec(ctx, "SET LOCAL synchronous_commit = "+s.level()); err != nil {
		return fmt.Errorf("%w: %s: %s", queue.ErrUnavailable, op, sqlState(err))
	}

	return nil
}

// end commits tx and says what is known of it.
func (s *Store) end(ctx context.Context, op string, tx pgx.Tx) error {
	conn := tx.Conn().PgConn()
	s.lagging.Delete(conn)

	if err := s.commit(ctx, tx); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			return fmt.Errorf("%w: %s: commit refused: %s", queue.ErrUnavailable, op, pe.Code)
		}

		return fmt.Errorf("%w: %s: commit: %s", queue.ErrUnknownOutcome, op, sqlState(err))
	}

	if _, lagging := s.lagging.LoadAndDelete(conn); lagging && s.remote() {
		s.fail(errNotReplicated)

		return fmt.Errorf("%w: %s: %w", queue.ErrUnknownOutcome, op, errNotReplicated)
	}

	if s.afterCommit != nil {
		return s.afterCommit(op)
	}

	return nil
}

// sentinel reports an error that fn decided: a queue sentinel.
func sentinel(err error) bool {
	for _, e := range []error{
		queue.ErrUnknownAcceptance, queue.ErrAborted, queue.ErrReleased, queue.ErrConflict, queue.ErrFull, queue.ErrRateLimited, queue.ErrRateLimitExceeded, queue.ErrCopyConflict, queue.ErrCopyExpired,
		queue.ErrSubmissionConflict, queue.ErrSubmissionStale, queue.ErrNoSubmission,
		queue.ErrStaleToken, queue.ErrNotDue, queue.ErrRaced, queue.ErrPaced, queue.ErrFailed, queue.ErrHeld, queue.ErrNoJob, queue.ErrInvalid, queue.ErrStale, queue.ErrNoReport, queue.ErrMoved, errNoRow,
	} {
		if errors.Is(err, e) {
			return true
		}
	}

	return false
}

var errNoRow = errors.New("pgstore: no row")

// sqlState describes a database error by its SQLSTATE only: details and
// messages may carry values.
func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return "SQLSTATE " + pe.Code
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case pgconn.Timeout(err):
		return "timeout"
	}

	return "connection error"
}
