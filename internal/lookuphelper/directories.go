package lookuphelper

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
)

// directories holds one pool per profile in use, shared by its maps. Nothing
// connects before the first lookup, so an unreachable directory does not
// stop the helper.
type directories struct {
	c      config.Config
	pg     map[string]*pgxpool.Pool
	mysql  map[string]*sql.DB
	ldap   map[string]*pool[*ldap.Conn]
	redis  map[string]*pool[*redisConn]
	closes []func()
}

func newDirectories(c config.Config) *directories {
	return &directories{c: c, pg: map[string]*pgxpool.Pool{}, mysql: map[string]*sql.DB{}, ldap: map[string]*pool[*ldap.Conn]{}, redis: map[string]*pool[*redisConn]{}}
}

func (d *directories) close() {
	for _, f := range d.closes {
		f()
	}
}

// shared returns the profile's pool, opening it for its first map.
func shared[T any](d *directories, m map[string]T, ref string, open func() (T, func(), error)) (T, error) {
	if p, ok := m[ref]; ok {
		return p, nil
	}

	p, end, err := open()
	if err != nil {
		return p, err
	}

	m[ref] = p

	d.closes = append(d.closes, end)

	return p, nil
}

// provider builds one map; maxBytes bounds its value.
func (d *directories) provider(ctx context.Context, pc config.LookupProvider, maxBytes int) (Provider, error) {
	timeout, rows := pc.Timeout.Std(), int(pc.MaxRows)

	switch pc.Type {
	case "ldap":
		if sample, _ := substitute(pc.Query, "a@b", ldap.EscapeFilter); !validFilter(sample) {
			return nil, errors.New("lookup.query is not an LDAP filter")
		}

		db, err := shared(d, d.ldap, pc.ProfileRef, func() (*pool[*ldap.Conn], func(), error) { return d.openLDAP(d.c.LDAP[pc.ProfileRef]) })

		return LDAPMap{DB: db, BaseDN: pc.BaseDN, Scope: pc.Scope, Filter: pc.Query, Attributes: pc.Attributes, Timeout: timeout, MaxRows: rows, MaxBytes: maxBytes}, err
	case "mysql", "mariadb":
		// The two set different session variables, so they share no pool.
		db, err := shared(d, d.mysql, pc.Type+" "+pc.ProfileRef, func() (*sql.DB, func(), error) { return d.openMySQL(d.c.MySQL[pc.ProfileRef], pc.Type == "mariadb") })

		return MySQLMap{DB: db, Query: pc.Query, Params: config.MySQLParams(pc.Query), Timeout: timeout, MaxRows: rows, MaxBytes: maxBytes}, err
	case "redis":
		db, err := shared(d, d.redis, pc.ProfileRef, func() (*pool[*redisConn], func(), error) { return d.openRedis(d.c.Redis[pc.ProfileRef]) })

		return RedisMap{DB: db, Command: pc.Query, Timeout: timeout, MaxRows: rows, MaxBytes: maxBytes}, err
	default:
		db, err := shared(d, d.pg, pc.ProfileRef, func() (*pgxpool.Pool, func(), error) { return openPostgres(ctx, d.c.PostgreSQL[pc.ProfileRef]) })

		return PostgreSQLMap{DB: db, Query: pc.Query, Timeout: timeout, MaxRows: rows, MaxBytes: maxBytes}, err
	}
}

func openPostgres(ctx context.Context, p config.PostgreSQLProfile) (*pgxpool.Pool, func(), error) {
	dir, port, err := config.PostgreSQLSocket(p.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	db, err := OpenPostgreSQL(ctx, PostgreSQLConfig{
		SocketDir: dir, Port: port, Database: p.Database, User: p.Username,
		ConnectTimeout: p.ConnectTimeout.Std(), StatementTimeout: p.StatementTimeout.Std(),
		PoolSize: int32(p.PoolSize), //nolint:gosec // bounded to 1000
	})
	if err != nil {
		return nil, nil, err
	}

	return db, db.Close, nil
}

// clientTLS verifies the endpoint's host under the profile; nil without one.
func (d *directories) clientTLS(ref config.Ref, endpoint string) (*tls.Config, error) {
	if ref == "" {
		return nil, nil //nolint:nilnil // no profile is no error
	}

	host := ""
	if !strings.HasPrefix(endpoint, "/") {
		host, _, _ = net.SplitHostPort(endpoint)
	}

	return credfile.ClientTLS(d.c.TLS[string(ref)], host)
}

// secret reads an optional password file.
func secret(s config.Secret, field string) (string, error) {
	if !s.IsSet() {
		return "", nil
	}

	return credfile.ReadSecret(s, field)
}

func (d *directories) openLDAP(p config.LDAPProfile) (*pool[*ldap.Conn], func(), error) {
	c := LDAPConfig{
		Endpoints: p.Endpoints, StartTLS: p.TLSMode == "starttls", External: p.Bind == "external", BindDN: p.BindDN,
		ConnectTimeout: p.ConnectTimeout.Std(), IdleTimeout: p.IdleTimeout.Std(), PoolSize: int(p.PoolSize),
	}

	var err error
	if c.Password, err = secret(p.BindPassword, "ldap.bind_password"); err != nil {
		return nil, nil, err
	}

	if p.TLSProfile != "" {
		// Read now, so a wrong file stops the start and not a lookup.
		tlsFor := map[string]*tls.Config{}

		for _, e := range p.Endpoints {
			tc, err := d.clientTLS(p.TLSProfile, e)
			if err != nil {
				return nil, nil, err
			}

			tlsFor[tc.ServerName] = tc
		}

		c.TLS = func(host string) (*tls.Config, error) { return tlsFor[host], nil }
	}

	db := OpenLDAP(c)

	return db, db.Close, nil
}

func (d *directories) openMySQL(p config.MySQLProfile, mariadb bool) (*sql.DB, func(), error) {
	tc, err := d.clientTLS(p.TLSProfile, p.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	password, err := secret(p.Password, "mysql.password")
	if err != nil {
		return nil, nil, err
	}

	db, err := OpenMySQL(MySQLConfig{
		Endpoint: p.Endpoint, Database: p.Database, User: p.Username, Password: password, TLS: tc, MariaDB: mariadb,
		ConnectTimeout: p.ConnectTimeout.Std(), StatementTimeout: p.StatementTimeout.Std(), PoolSize: int(p.PoolSize),
	})
	if err != nil {
		return nil, nil, err
	}

	return db, func() { _ = db.Close() }, nil
}

func (d *directories) openRedis(p config.RedisProfile) (*pool[*redisConn], func(), error) {
	tc, err := d.clientTLS(p.TLSProfile, p.Addresses[0])
	if err != nil {
		return nil, nil, err
	}

	password, err := secret(p.Password, "redis.password")
	if err != nil {
		return nil, nil, err
	}

	db := OpenRedis(RedisConfig{
		Endpoint: p.Addresses[0], Username: p.Username, Password: password, Database: p.Database, TLS: tc,
		ConnectTimeout: p.ConnectTimeout.Std(), IdleTimeout: p.IdleTimeout.Std(), PoolSize: int(p.PoolSize),
	})

	return db, db.Close, nil
}
