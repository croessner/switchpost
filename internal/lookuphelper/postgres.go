package lookuphelper

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgreSQLConfig is one database of the helper: a Unix socket, a
// database and a role, as postgresql.profiles names them.
type PostgreSQLConfig struct {
	SocketDir                        string
	Port                             uint16
	Database, User                   string
	ConnectTimeout, StatementTimeout time.Duration
	PoolSize                         int32
}

// OpenPostgreSQL connects a pool. Every session is read-only: a map query
// can never change the directory.
func OpenPostgreSQL(ctx context.Context, cfg PostgreSQLConfig) (*pgxpool.Pool, error) {
	// pgx reads PG* variables; the helper's database comes from its
	// generation alone.
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PG") {
			_ = os.Unsetenv(name)
		}
	}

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
		return nil, errors.New("lookup helper: connection settings refused by the driver")
	}

	cc := pc.ConnConfig
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = cfg.SocketDir, cfg.Port, cfg.Database, cfg.User, ""
	cc.TLSConfig, cc.Fallbacks, cc.ConnectTimeout = nil, nil, cfg.ConnectTimeout
	cc.RuntimeParams = map[string]string{
		"application_name":              "switchpost-lookup",
		"statement_timeout":             strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10),
		"default_transaction_read_only": "on",
		"TimeZone":                      "UTC",
		"search_path":                   "public",
	}

	if cc.Host != cfg.SocketDir || !strings.HasPrefix(cc.Host, "/") || cc.Port != cfg.Port || cc.User != cfg.User || len(cc.Fallbacks) != 0 || cc.TLSConfig != nil {
		return nil, errors.New("lookup helper: connection differs from the configuration")
	}

	pc.MaxConns, pc.MinConns = cfg.PoolSize, 0
	pc.HealthCheckPeriod = time.Minute

	return pgxpool.NewWithConfig(ctx, pc)
}

// Querier is what a PostgreSQL map needs of a pool.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// PostgreSQLMap runs one fixed query with the key as $1.
type PostgreSQLMap struct {
	DB      Querier
	Query   string
	Timeout time.Duration
	MaxRows int
	// MaxBytes bounds the joined value; a larger result fails permanently
	// while the rows are read, before it is held whole.
	MaxBytes int
}

// Lookup answers the non-NULL text values of the first column of every
// row, joined by commas, as Postfix's pgsql table does. No row with a
// value is a genuine miss; an empty value is a hit. More rows than
// MaxRows fail permanently rather than answer a truncated list.
func (m PostgreSQLMap) Lookup(ctx context.Context, key string) Answer {
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()

	rows, err := m.DB.Query(ctx, m.Query, key)
	if err != nil {
		return failed(ctx, err)
	}
	defer rows.Close()

	var vals []string

	n, size := 0, 0

	for rows.Next() {
		n++
		if n > m.MaxRows {
			return Answer{Outcome: Permanent, Reason: "more rows than lookup.max_rows"}
		}

		var v *string
		if err := rows.Scan(&v); err != nil {
			return Answer{Outcome: Permanent, Reason: "the result is not one text column"}
		}

		if v != nil {
			if size += len(*v) + min(len(vals), 1); size > m.MaxBytes {
				return Answer{Outcome: Permanent, Reason: "reply over the limit"}
			}

			vals = append(vals, *v)
		}
	}

	if err := rows.Err(); err != nil {
		return failed(ctx, err)
	}

	if vals == nil {
		return Answer{Outcome: NotFound}
	}

	return Answer{Outcome: Found, Value: []byte(strings.Join(vals, ","))}
}

// failed classifies a database error without its text, which may quote
// data.
func failed(ctx context.Context, err error) Answer {
	var pe *pgconn.PgError

	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return Answer{Outcome: TimedOut, Reason: "query deadline"}
	case errors.As(err, &pe) && pe.Code == "57014":
		return Answer{Outcome: TimedOut, Reason: "statement timeout"}
	case errors.As(err, &pe) && (strings.HasPrefix(pe.Code, "42") || strings.HasPrefix(pe.Code, "22") || pe.Code == "25006"):
		// Syntax, undefined objects, privileges, data errors and a write
		// in the read-only session are the configuration's fault, not an
		// outage.
		return Answer{Outcome: Permanent, Reason: "query refused, SQLSTATE " + pe.Code}
	case errors.As(err, &pe):
		return Answer{Outcome: Temporary, Reason: "SQLSTATE " + pe.Code}
	default:
		return Answer{Outcome: Temporary, Reason: "database unavailable"}
	}
}
