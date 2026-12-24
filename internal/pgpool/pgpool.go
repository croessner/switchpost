// Package pgpool connects to a PostgreSQL server exactly as a
// postgresql.profiles entry says: over its Unix socket, or over TCP inside
// verified TLS. The process environment and the user's files, which the
// driver reads otherwise, never take part.
package pgpool

import (
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
)

// Config is one database and role.
type Config struct {
	// Host is the socket directory, an absolute path, or a host name or
	// address, which needs TLS.
	Host                             string
	Port                             uint16
	Database, User, Password         string
	TLS                              *tls.Config
	ConnectTimeout, StatementTimeout time.Duration
	PoolSize                         int32
	// App is the application name; Params are further session settings.
	App    string
	Params map[string]string
}

// FromProfile reads a configured profile with its password and certificates.
func FromProfile(p config.PostgreSQLProfile, profiles map[string]config.TLSProfile) (Config, error) {
	host, port, err := config.PostgreSQLEndpoint(p.Endpoint)
	if err != nil {
		return Config{}, err
	}

	c := Config{
		Host: host, Port: port, Database: p.Database, User: p.Username,
		ConnectTimeout: p.ConnectTimeout.Std(), StatementTimeout: p.StatementTimeout.Std(), PoolSize: int32(p.PoolSize), //nolint:gosec // bounded to 1000
	}

	if p.Password.IsSet() {
		if c.Password, err = credfile.ReadSecret(p.Password, "postgresql.password"); err != nil {
			return Config{}, err
		}
	}

	if !strings.HasPrefix(host, "/") {
		if c.TLS, err = credfile.ClientTLS(profiles[string(p.TLSProfile)], host); err != nil {
			return Config{}, fmt.Errorf("postgresql.tls_profile_ref: %w", err)
		}
	}

	return c, nil
}

// scrubEnv removes every PG* variable from the process environment: pgx
// reads 25 of them (pgconn/config.go, parseEnvSettings, v5.13.0).
func scrubEnv() {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PG") {
			_ = os.Unsetenv(name)
		}
	}
}

// Pool builds the pool configuration from c alone. pgx accepts only a
// configuration made by ParseConfig, so it parses a fully explicit string
// without the password, then sets every field again and checks them.
func (c Config) Pool() (*pgxpool.Config, error) {
	scrubEnv()

	quote := func(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
	conn := strings.Join([]string{
		"host=" + quote(c.Host), "port=" + strconv.Itoa(int(c.Port)),
		"dbname=" + quote(c.Database), "user=" + quote(c.User),
		"password=''", "passfile=''", "servicefile=''", "sslmode=disable",
		"sslcert=''", "sslkey=''", "sslrootcert=''", "target_session_attrs=any",
	}, " ")

	pc, err := pgxpool.ParseConfig(conn)
	if err != nil {
		// The parse error quotes the connection string: report none of it.
		return nil, errors.New("postgresql: connection settings refused by the driver")
	}

	cc := pc.ConnConfig
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = c.Host, c.Port, c.Database, c.User, c.Password
	cc.TLSConfig, cc.Fallbacks, cc.ConnectTimeout = nil, nil, c.ConnectTimeout
	cc.KerberosSrvName, cc.KerberosSpn = "", ""
	cc.OnPgError = nil
	cc.Tracer = nil

	if c.TLS != nil {
		cc.TLSConfig = c.TLS.Clone()
	}

	timeout := strconv.FormatInt(c.StatementTimeout.Milliseconds(), 10)
	cc.RuntimeParams = map[string]string{
		"application_name": c.App, "statement_timeout": timeout, "TimeZone": "UTC",
		// Unqualified names resolve in public only (after pg_catalog),
		// whatever the role or database sets.
		"search_path": "public",
		// Every statement here is short. Compiling one, which the server does
		// when it overrates its cost, takes far longer than running it.
		"jit": "off",
	}
	maps.Copy(cc.RuntimeParams, c.Params)

	if err := c.check(cc); err != nil {
		return nil, err
	}

	pc.MaxConns, pc.MinConns = c.PoolSize, 0
	pc.HealthCheckPeriod = time.Minute

	return pc, nil
}

// check asserts that the connection goes exactly where c says, and over the
// network only to a server whose certificate is verified.
func (c Config) check(cc *pgx.ConnConfig) error {
	socket := strings.HasPrefix(cc.Host, "/")

	switch {
	case cc.Host != c.Host || cc.Host == "", cc.Port != c.Port:
		return errors.New("postgresql: connection endpoint differs from the configuration")
	case cc.Database != c.Database, cc.User != c.User, cc.Password != c.Password:
		return errors.New("postgresql: connection identity differs from the configuration")
	case len(cc.Fallbacks) != 0, socket && cc.TLSConfig != nil:
		return errors.New("postgresql: connection has fallbacks or TLS on a socket")
	case !socket && (cc.TLSConfig == nil || cc.TLSConfig.InsecureSkipVerify || cc.TLSConfig.ServerName != c.Host):
		return errors.New("postgresql: a network connection needs verified TLS")
	}

	return nil
}

// Endpoint is the server for messages: the socket directory or host:port.
func (c Config) Endpoint() string {
	if strings.HasPrefix(c.Host, "/") {
		return c.Host
	}

	return net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port)))
}
