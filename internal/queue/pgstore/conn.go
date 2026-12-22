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
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/queue"
)

// Config configures a store. Every connection setting comes from here; the
// process environment and the user's files are never consulted.
type Config struct {
	// SocketDir and Port name the server's socket file
	// SocketDir/.s.PGSQL.Port.
	SocketDir string
	Port      uint16
	Database  string
	User      string
	// Namespace is the logical queue inside the database.
	Namespace        string
	ConnectTimeout   time.Duration
	StatementTimeout time.Duration
	// PoolSize bounds the pooled connections; the lock connection is extra.
	PoolSize int32

	Clock clock.Clock
	Retry queue.RetryPolicy
	// Rand is the jitter source; nil means queue.DefaultRand.
	Rand func() float64
	// MaxMessages and MaxBytes bound prepared acceptances and jobs that
	// hold content.
	MaxMessages int64
	MaxBytes    int64
	// PingInterval checks the lock connection and the server's durability
	// settings; zero means one second.
	PingInterval time.Duration
	// Quotas are the instance's admission quotas, charged in the release
	// transaction (M3.4 WP-8b).
	Quotas []queue.QuotaProfile
	// CopyEnded, when set, learns of every automatic copy that Expire
	// ends, after the transaction that ended it committed (ARCHITECTURE
	// "Archive copies and role-specific controls").
	CopyEnded func(queue.EndedCopy)
}

// Advisory lock keys: the two-key form with a fixed class keeps clear of
// other users of the database's advisory locks.
const (
	lockClass      int32 = 0x53505131 // "SPQ1": one owner per namespace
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
	cfg   Config
	pool  *pgxpool.Pool
	lock  *pgx.Conn
	epoch int64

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

type write struct{ dropped bool }

var _ queue.Store = (*Store)(nil)

// scrubEnv removes every PG* variable from the process environment: the
// queue role's database is configured only by its generation, and pgx
// reads 25 of them (pgconn/config.go, parseEnvSettings, v5.13.0).
func scrubEnv() {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PG") {
			_ = os.Unsetenv(name)
		}
	}
}

// poolConfig builds the pool configuration from cfg alone. pgx accepts only
// a configuration made by ParseConfig, so it parses a fully explicit
// string and then sets every field it uses again and checks them.
func poolConfig(cfg Config) (*pgxpool.Config, error) {
	scrubEnv()

	quote := func(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
	conn := strings.Join([]string{
		"host=" + quote(cfg.SocketDir), "port=" + strconv.Itoa(int(cfg.Port)),
		"dbname=" + quote(cfg.Database), "user=" + quote(cfg.User),
		"password=''", "passfile=''", "servicefile=''", "sslmode=disable",
		"sslcert=''", "sslkey=''", "sslrootcert=''", "target_session_attrs=any",
	}, " ")

	pc, err := pgxpool.ParseConfig(conn)
	if err != nil {
		// The parse error quotes the connection string: report none of it.
		return nil, errors.New("pgstore: connection settings refused by the driver")
	}

	cc := pc.ConnConfig
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = cfg.SocketDir, cfg.Port, cfg.Database, cfg.User, ""
	cc.TLSConfig, cc.Fallbacks, cc.ConnectTimeout = nil, nil, cfg.ConnectTimeout
	cc.KerberosSrvName, cc.KerberosSpn = "", ""
	cc.OnPgError = nil
	cc.Tracer = nil
	cc.RuntimeParams = map[string]string{
		"application_name":                    appName,
		"idle_in_transaction_session_timeout": strconv.FormatInt(idleInTx.Milliseconds(), 10),
		"statement_timeout":                   strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10),
		"lock_timeout":                        strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10),
		"TimeZone":                            "UTC",
		// Unqualified names resolve in public only (after pg_catalog),
		// whatever the role or database sets.
		"search_path": "public",
		// The lease and slot checks rely on each statement seeing what
		// committed before it.
		"default_transaction_isolation": "read committed",
	}

	if err := checkConfig(cfg, cc); err != nil {
		return nil, err
	}

	pc.MaxConns, pc.MinConns = cfg.PoolSize, 0
	pc.HealthCheckPeriod = time.Minute

	return pc, nil
}

// checkConfig asserts that the connection goes exactly where cfg says.
func checkConfig(cfg Config, cc *pgx.ConnConfig) error {
	switch {
	case cc.Host != cfg.SocketDir || !strings.HasPrefix(cc.Host, "/"), cc.Port != cfg.Port:
		return errors.New("pgstore: connection endpoint differs from the configuration")
	case cc.Database != cfg.Database, cc.User != cfg.User, cc.Password != "":
		return errors.New("pgstore: connection identity differs from the configuration")
	case cc.TLSConfig != nil, len(cc.Fallbacks) != 0:
		return errors.New("pgstore: connection has fallbacks or TLS")
	}

	return nil
}

// Open connects, checks the server's durability settings, takes the
// namespace and migrates the schema.
func Open(ctx context.Context, cfg Config) (*Store, error) {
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

	lock, err := pgx.ConnectConfig(ctx, pc.ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("%w: connect: %s", queue.ErrUnavailable, sqlState(err))
	}

	s := &Store{cfg: cfg, lock: lock, writing: map[string]*write{}, stop: make(chan struct{}), done: make(chan struct{})}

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

	// The watcher outlives Open's context: it runs until Close.
	go s.watch() //nolint:gosec // G118: bounded by s.stop, not by the caller's context

	return s, nil
}

// claim checks durability, takes the namespace lock, migrates and raises
// the owner epoch on the lock connection.
func (s *Store) claim(ctx context.Context) error {
	if err := durable(ctx, s.lock); err != nil {
		return err
	}

	var got bool
	if err := s.lock.QueryRow(ctx, "SELECT pg_try_advisory_lock($1, hashtext($2))", lockClass, s.cfg.Namespace).Scan(&got); err != nil {
		return fmt.Errorf("%w: namespace lock: %s", queue.ErrUnavailable, sqlState(err))
	}

	if !got {
		return fmt.Errorf("%w: namespace %q", queue.ErrLocked, s.cfg.Namespace)
	}

	return pgx.BeginFunc(ctx, s.lock, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, 0)", migrationClass); err != nil {
			return err
		}

		if err := migrate(ctx, tx); err != nil {
			return err
		}

		if err := backfill(ctx, tx, s.cfg.Namespace); err != nil {
			return err
		}

		if err := s.settle(ctx, tx); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `INSERT INTO sp_owner (namespace, epoch) VALUES ($1, 1)
			ON CONFLICT (namespace) DO UPDATE SET epoch = sp_owner.epoch + 1 RETURNING epoch`, s.cfg.Namespace).Scan(&s.epoch); err != nil {
			return err
		}

		return reconcile(ctx, tx, s.cfg.Namespace)
	})
}

// durable refuses a server that does not make commits durable.
func durable(ctx context.Context, c *pgx.Conn) error {
	var fsync, fpw string

	var recovery bool

	if err := c.QueryRow(ctx, "SELECT current_setting('fsync'), current_setting('full_page_writes'), pg_is_in_recovery()").Scan(&fsync, &fpw, &recovery); err != nil {
		return fmt.Errorf("%w: durability check: %s", queue.ErrUnavailable, sqlState(err))
	}

	switch {
	case fsync != "on":
		return fmt.Errorf("%w: the server runs with fsync off", queue.ErrFailed)
	case fpw != "on":
		return fmt.Errorf("%w: the server runs with full_page_writes off", queue.ErrFailed)
	case recovery:
		return fmt.Errorf("%w: the server is in recovery", queue.ErrFailed)
	}

	return nil
}

// watch pings the lock connection and re-checks durability; a failure
// latches the store: the lock may be gone.
func (s *Store) watch() {
	defer close(s.done)

	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()

	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}

		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.StatementTimeout)
		err := durable(ctx, s.lock)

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

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: %s: begin: %s", queue.ErrUnavailable, op, sqlState(err))
	}

	defer func() { _ = tx.Rollback(context.Background()) }()

	// The fence also stops this process once a newer binary has moved the
	// schema on.
	var epoch, version int64
	if err := tx.QueryRow(ctx, `SELECT o.epoch, (SELECT max(version) FROM sp_schema) FROM sp_owner o WHERE o.namespace = $1 FOR SHARE OF o`,
		s.cfg.Namespace).Scan(&epoch, &version); err != nil {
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

	if _, err := tx.Exec(ctx, "SET LOCAL synchronous_commit = on"); err != nil {
		return fmt.Errorf("%w: %s: %s", queue.ErrUnavailable, op, sqlState(err))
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

	if err := tx.Commit(ctx); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			return fmt.Errorf("%w: %s: commit refused: %s", queue.ErrUnavailable, op, pe.Code)
		}

		return fmt.Errorf("%w: %s: commit: %s", queue.ErrUnknownOutcome, op, sqlState(err))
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
		queue.ErrStaleToken, queue.ErrNotDue, queue.ErrFailed, queue.ErrHeld, queue.ErrNoJob, queue.ErrInvalid, queue.ErrStale, queue.ErrNoReport, errNoRow,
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
