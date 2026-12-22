package lookuphelper

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/pgpool"
)

// OpenPostgreSQL connects a pool. Every session is read-only: a map query
// can never change the directory.
func OpenPostgreSQL(ctx context.Context, cfg pgpool.Config) (*pgxpool.Pool, error) {
	cfg.App = "switchpost-lookup"
	cfg.Params = map[string]string{"default_transaction_read_only": "on"}

	pc, err := cfg.Pool()
	if err != nil {
		return nil, err
	}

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

	vals := values{maxRows: m.MaxRows, maxBytes: m.MaxBytes}

	for rows.Next() {
		if !vals.row() {
			return tooManyRows
		}

		var v *string
		if err := rows.Scan(&v); err != nil {
			return Answer{Outcome: Permanent, Reason: "the result is not one text column"}
		}

		if v != nil && !vals.add(*v) {
			return tooLong
		}
	}

	if err := rows.Err(); err != nil {
		return failed(ctx, err)
	}

	return vals.answer()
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
