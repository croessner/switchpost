package lookuphelper

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// MySQLConfig is one MySQL or MariaDB server, as mysql.profiles names it.
type MySQLConfig struct {
	// Endpoint is host:port or a socket path.
	Endpoint                 string
	Database, User, Password string
	TLS                      *tls.Config // nil without TLS
	// MariaDB selects its names of the session variables.
	MariaDB                          bool
	ConnectTimeout, StatementTimeout time.Duration
	PoolSize                         int
}

// OpenMySQL prepares a pool. Every session is read-only and bounds its
// statements at the server too.
func OpenMySQL(c MySQLConfig) (*sql.DB, error) {
	mc := mysql.NewConfig()
	mc.Net, mc.Addr = "tcp", c.Endpoint

	if strings.HasPrefix(c.Endpoint, "/") {
		mc.Net = "unix"
	}

	mc.User, mc.Passwd, mc.DBName = c.User, c.Password, c.Database
	mc.TLS, mc.Timeout = c.TLS, c.ConnectTimeout
	mc.Collation = "utf8mb4_general_ci"
	mc.Logger = &mysql.NopLogger{}
	mc.Params = map[string]string{"transaction_read_only": "1", "max_execution_time": strconv.FormatInt(c.StatementTimeout.Milliseconds(), 10)}

	if c.MariaDB {
		mc.Params = map[string]string{"tx_read_only": "1", "max_statement_time": strconv.FormatFloat(c.StatementTimeout.Seconds(), 'f', 3, 64)}
	}

	conn, err := mysql.NewConnector(mc)
	if err != nil {
		// The error may quote the settings: report none of it.
		return nil, errors.New("lookup helper: connection settings refused by the driver")
	}

	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(c.PoolSize)
	db.SetMaxIdleConns(c.PoolSize)
	db.SetConnMaxIdleTime(time.Minute)

	return db, nil
}

// MySQLMap runs one fixed query as a prepared statement with the key as each
// of its Params parameters.
type MySQLMap struct {
	DB       *sql.DB
	Query    string
	Params   int
	Timeout  time.Duration
	MaxRows  int
	MaxBytes int
}

// Lookup answers as PostgreSQLMap does.
func (m MySQLMap) Lookup(ctx context.Context, key string) Answer {
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()

	args := make([]any, m.Params)
	for i := range args {
		args[i] = key
	}

	rows, err := m.DB.QueryContext(ctx, m.Query, args...)
	if err != nil {
		return mysqlFailed(ctx, err)
	}
	defer func() { _ = rows.Close() }()

	if cols, err := rows.Columns(); err == nil && len(cols) != 1 {
		return Answer{Outcome: Permanent, Reason: "the result is not one text column"}
	}

	v := values{maxRows: m.MaxRows, maxBytes: m.MaxBytes}

	for rows.Next() {
		if !v.row() {
			return tooManyRows
		}

		var s sql.NullString
		if err := rows.Scan(&s); err != nil {
			return Answer{Outcome: Permanent, Reason: "the result is not one text column"}
		}

		if s.Valid && !v.add(s.String) {
			return tooLong
		}
	}

	if err := rows.Err(); err != nil {
		return mysqlFailed(ctx, err)
	}

	return v.answer()
}

// mysqlFailed classifies a database error without its text, which may quote
// data.
func mysqlFailed(ctx context.Context, err error) Answer {
	var me *mysql.MySQLError

	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return Answer{Outcome: TimedOut, Reason: "query deadline"}
	case !errors.As(err, &me):
		return Answer{Outcome: Temporary, Reason: "database unavailable"}
	}

	reason := fmt.Sprintf("error %d", me.Number)

	switch me.Number {
	case 3024, 1969, 1317: // max_execution_time, max_statement_time, interrupted
		return Answer{Outcome: TimedOut, Reason: "statement timeout, " + reason}
	case 1044, 1049, 1054, 1064, 1142, 1143, 1146, 1210, 1267, 1271, 1290, 1305, 1370, 1792:
		// Syntax, undefined objects, privileges, collations and a write in
		// the read-only session are the configuration's fault.
		return Answer{Outcome: Permanent, Reason: "query refused, " + reason}
	default:
		return Answer{Outcome: Temporary, Reason: reason}
	}
}
