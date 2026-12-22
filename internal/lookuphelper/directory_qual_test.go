//go:build lookupqual

// M10.5: the LDAP, MySQL, MariaDB and Redis maps against real servers,
// opened from configuration profiles and asked through SwitchPost's own
// Socketmap client (contrib/lookup-qual/run.sh). The cases are those of
// PostgreSQL (TestHelperPostgreSQL) as far as the store knows them.
package lookuphelper

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

const second = config.Duration(time.Second)

func qualConfig(t *testing.T) config.Config {
	t.Helper()

	dir := os.Getenv("SWITCHPOST_QUAL_DIR")
	if dir == "" {
		t.Fatal("SWITCHPOST_QUAL_DIR is not set: run contrib/lookup-qual/run.sh")
	}

	pass := config.SecretFile(filepath.Join(dir, "password"))
	wrong := filepath.Join(t.TempDir(), "wrong")

	if err := os.WriteFile(wrong, []byte("not-the-password"), 0o600); err != nil {
		t.Fatal(err)
	}

	ldap := func(endpoint, mode string, p config.Secret, tls config.Ref) config.LDAPProfile {
		return config.LDAPProfile{Endpoints: []string{endpoint}, TLSMode: mode, TLSProfile: tls, Bind: "simple", BindDN: "cn=maps,dc=example,dc=test", BindPassword: p, ConnectTimeout: 2 * second, IdleTimeout: 60 * second, PoolSize: 2}
	}
	sql := func(host string, p config.Secret, tls config.Ref) config.MySQLProfile {
		return config.MySQLProfile{Endpoint: host + ":3306", Database: "maps", Username: "maps", Password: p, TLSProfile: tls, ConnectTimeout: 2 * second, StatementTimeout: second, PoolSize: 2}
	}
	redis := func(user string, p config.Secret, tls config.Ref) config.RedisProfile {
		return config.RedisProfile{Addresses: []string{"redis:6379"}, Username: user, Password: p, TLSProfile: tls, ConnectTimeout: 2 * second, IdleTimeout: 60 * second, PoolSize: 2}
	}

	failover := ldap("ldap:636", "implicit", pass, "ca")
	failover.Endpoints = []string{"ldap:1", "ldap:636"}

	return config.Config{
		TLS: map[string]config.TLSProfile{"ca": {CAFile: filepath.Join(dir, "ca.pem")}, "system": {}},
		LDAP: map[string]config.LDAPProfile{
			"implicit": ldap("ldap:636", "implicit", pass, "ca"), "starttls": ldap("ldap:389", "starttls", pass, "ca"), "failover": failover,
			"wrong": ldap("ldap:636", "implicit", config.SecretFile(wrong), "ca"), "foreign": ldap("ldap:636", "implicit", pass, "system"),
		},
		MySQL: map[string]config.MySQLProfile{
			"mysql": sql("mysql", pass, "ca"), "mariadb": sql("mariadb", pass, "ca"), "wrong": sql("mysql", config.SecretFile(wrong), "ca"),
			"foreign": sql("mysql", pass, "system"), "down": sql("nowhere", pass, "ca"),
		},
		Redis: map[string]config.RedisProfile{"redis": redis("maps", pass, "ca"), "admin": redis("admin", pass, "ca"), "wrong": redis("maps", config.SecretFile(wrong), "ca"), "foreign": redis("maps", pass, "system")},
	}
}

// helper serves the maps and returns the client.
func helper(t *testing.T, c config.Config, providers map[string]config.LookupProvider) *lookup.Socketmap {
	t.Helper()

	dirs := newDirectories(c)
	t.Cleanup(dirs.close)

	maps := map[string]Provider{}

	for name, p := range providers {
		if p.Timeout == 0 {
			p.Timeout = 5 * second
		}

		if p.MaxRows == 0 {
			p.MaxRows = 20
		}

		m, err := dirs.provider(t.Context(), p, 997)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		maps[name] = m
	}

	path := filepath.Join(t.TempDir(), "maps.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	srv := &Server{Log: slog.New(slog.DiscardHandler), Maps: maps, Limits: Limits{MaxQuery: 10000, MaxReply: 1000, MaxDigits: 10, IdleTimeout: 30 * time.Second, MaxConnections: 8}}

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			go srv.Serve(t.Context(), conn)
		}
	}()

	client := lookup.NewSocketmap(lookup.SocketmapConfig{
		Network: "unix", Address: path, MaxQuery: 10000, MaxReply: 100000, MaxDigits: 10,
		ConnectTimeout: time.Second, WriteTimeout: time.Second, ReadTimeout: 10 * time.Second, LookupTimeout: 12 * time.Second,
		IdleTimeout: time.Minute, MaxAge: time.Minute,
	})
	t.Cleanup(client.Close)

	return client
}

type qualCase struct {
	name, m, key string
	kind         lookup.Kind
	value        string
}

func ask(t *testing.T, c *lookup.Socketmap, cases []qualCase) {
	t.Helper()

	for _, tc := range cases {
		r := c.Lookup(t.Context(), tc.m, tc.key)
		if r.Kind != tc.kind || string(r.Value) != tc.value {
			t.Errorf("%s: %v %q (%s), want %v %q", tc.name, r.Kind, r.Value, r.Detail, tc.kind, tc.value)
		}

		if strings.Contains(r.Detail, "example") || strings.Contains(r.Detail, "maps") {
			t.Errorf("%s: a diagnostic quotes data: %q", tc.name, r.Detail)
		}
	}
}

// ready waits until a map answers its first key.
func ready(t *testing.T, c *lookup.Socketmap, m, key string) {
	t.Helper()

	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(500 * time.Millisecond) {
		r := c.Lookup(t.Context(), m, key)
		if r.Kind == lookup.Hit || r.Kind == lookup.Miss {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s does not answer: %v %s", m, r.Kind, r.Detail)
		}
	}
}

// TestRealLDAP: both TLS modes, values in the order asked for, a filter that
// takes the key as data only, and errors without the directory's text.
func TestRealLDAP(t *testing.T) {
	p := func(profile, filter string, attrs ...string) config.LookupProvider {
		return config.LookupProvider{Type: "ldap", ProfileRef: profile, BaseDN: "ou=people,dc=example,dc=test", Query: filter, Attributes: attrs}
	}

	base := p("implicit", "(mail={key})", "description")
	base.BaseDN = "ou=nowhere,dc=example,dc=test"
	single := p("implicit", "(objectClass={key})", "cn")
	single.MaxRows = 3
	exact := p("implicit", "(objectClass={key})", "cn")
	exact.MaxRows = 4
	one := p("implicit", "(mail={key})", "description")
	one.BaseDN, one.Scope = "dc=example,dc=test", "one"

	c := helper(t, qualConfig(t), map[string]config.LookupProvider{
		"users": p("implicit", "(mail={key})", "description"), "both": p("implicit", "(mail={key})", "title", "description"), "starttls": p("starttls", "(mail={key})", "description"),
		"local": p("implicit", "(uid={local})", "description"), "failover": p("failover", "(mail={key})", "description"), "base": base, "single": single, "exact": exact, "one": one,
		"wrong": p("wrong", "(mail={key})", "description"), "foreign": p("foreign", "(mail={key})", "description"),
	})
	ready(t, c, "users", "anna@example.test")

	cases := []qualCase{
		{"hit", "users", "anna@example.test", lookup.Hit, "ok"},
		{"STARTTLS", "starttls", "anna@example.test", lookup.Hit, "ok"},
		{"second endpoint", "failover", "anna@example.test", lookup.Hit, "ok"},
		{"values joined", "users", "team@example.test", lookup.Hit, "anna@example.test,ben@example.test"},
		{"attribute order", "both", "team@example.test", lookup.Hit, "second,anna@example.test,ben@example.test"},
		{"local part", "local", "anna@other.test", lookup.Hit, "ok"},
		{"no address for a local part", "local", "anna", lookup.Miss, ""},
		{"entry without a value", "users", "nulls@example.test", lookup.Miss, ""},
		{"genuine miss", "users", "nobody@example.test", lookup.Miss, ""},
		{"wildcard is data", "users", "*", lookup.Miss, ""},
		{"filter is data", "users", "x)(objectClass=*", lookup.Miss, ""},
		{"special characters", "users", `a*b(c)\d@example.test`, lookup.Hit, "literal"},
		{"scope one", "one", "anna@example.test", lookup.Miss, ""},
		{"entries at the limit", "exact", "inetOrgPerson", lookup.Hit, "Anna,None,Star,Team"},
		{"more entries than max", "single", "inetOrgPerson", lookup.Config, ""},
		{"unknown base", "base", "anna@example.test", lookup.Config, ""},
		{"wrong password", "wrong", "anna@example.test", lookup.Unavailable, ""},
		{"foreign CA", "foreign", "anna@example.test", lookup.Unavailable, ""},
		{"still serving", "users", "anna@example.test", lookup.Hit, "ok"},
	}
	ask(t, c, cases)
}

// TestRealMySQL runs the same cases against MySQL and MariaDB.
func TestRealMySQL(t *testing.T) {
	for _, kind := range []string{"mysql", "mariadb"} {
		t.Run(kind, func(t *testing.T) {
			p := func(profile, q string) config.LookupProvider {
				return config.LookupProvider{Type: kind, ProfileRef: profile, Query: q}
			}

			const users = "SELECT target FROM users WHERE address = ?"

			c := helper(t, qualConfig(t), map[string]config.LookupProvider{
				"users": p(kind, users), "twice": p(kind, "SELECT CONCAT(target, '-', ?) FROM users WHERE address = ?"), "missing": p(kind, "SELECT target FROM nowhere WHERE address = ?"),
				"slow": p(kind, "SELECT SLEEP(3) FROM users WHERE address = ?"), "write": p(kind, "UPDATE users SET target = 'x' WHERE address = ?"),
				"hidden": p(kind, "SELECT target FROM hidden WHERE address = ?"), "wide": p(kind, "SELECT address, target FROM users WHERE address = ?"),
				"wrong": p("wrong", users), "foreign": p("foreign", users), "down": p("down", users),
			})
			ready(t, c, "users", "anna@example.test")

			ask(t, c, []qualCase{
				{"hit", "users", "anna@example.test", lookup.Hit, "ok"},
				{"key twice", "twice", "anna@example.test", lookup.Hit, "ok-anna@example.test"},
				{"rows joined", "users", "team@example.test", lookup.Hit, "anna@example.test,ben@example.test"},
				{"empty value is a hit", "users", "empty@example.test", lookup.Hit, ""},
				{"only NULL is a miss", "users", "nulls@example.test", lookup.Miss, ""},
				{"NULL skipped", "users", "mixed@example.test", lookup.Hit, "kept"},
				{"genuine miss", "users", "nobody@example.test", lookup.Miss, ""},
				{"key is data", "users", "x' OR '1'='1", lookup.Miss, ""},
				{"backslash is data", "users", `\' OR 1=1 -- `, lookup.Miss, ""},
				{"UTF-8 key", "users", "jürgen@example.test", lookup.Hit, "ok-utf8"},
				{"more rows than max", "users", "many@example.test", lookup.Config, ""},
				{"value over the reply limit", "users", "long@example.test", lookup.Config, ""},
				{"two columns", "wide", "anna@example.test", lookup.Config, ""},
				{"undefined table", "missing", "anna@example.test", lookup.Config, ""},
				{"no privilege", "hidden", "anna@example.test", lookup.Config, ""},
				{"write refused", "write", "anna@example.test", lookup.Config, ""},
				{"write refused, value kept", "users", "anna@example.test", lookup.Hit, "ok"},
				{"wrong password", "wrong", "anna@example.test", lookup.Unavailable, ""},
				{"foreign CA", "foreign", "anna@example.test", lookup.Unavailable, ""},
				{"unknown host", "down", "anna@example.test", lookup.Unavailable, ""},
			})

			start := time.Now()
			if r := c.Lookup(t.Context(), "slow", "anna@example.test"); r.Kind != lookup.Timeout || time.Since(start) > 2500*time.Millisecond {
				t.Errorf("statement timeout: %v %s after %s", r.Kind, r.Detail, time.Since(start))
			}
		})
	}
}

// TestRealRedis: strings, hashes, sets and lists, a user that may only read,
// and a pooled connection the server closed meanwhile.
func TestRealRedis(t *testing.T) {
	cfg := qualConfig(t)
	dirs := newDirectories(cfg)
	t.Cleanup(dirs.close)

	admin, end, err := dirs.openRedis(cfg.Redis["admin"])
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(end)

	do := func(args ...string) {
		t.Helper()

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		for {
			err := admin.use(ctx, func(c *redisConn) (bool, bool, error) {
				err := c.do(ctx, args, &values{maxRows: 10, maxBytes: 1000})

				return err == nil, false, err
			})
			if err == nil {
				return
			}

			if ctx.Err() != nil {
				t.Fatalf("%v: %v", args, err)
			}

			time.Sleep(200 * time.Millisecond)
		}
	}
	do("SET", "users:anna@example.test", "ok")
	do("SET", "users:empty@example.test", "")
	do("SET", "users:long@example.test", strings.Repeat("x", 1000))
	do("SET", "users:x y\r\nDEL z", "literal")
	do("HSET", "domain:example.test", "anna", "ok")
	do("RPUSH", "list:team", "anna@example.test", "ben@example.test")
	do("SADD", "set:one", "only")

	for i := range 21 {
		do("RPUSH", "list:many", strings.Repeat("v", i%3))
	}

	p := func(profile, cmd string) config.LookupProvider {
		return config.LookupProvider{Type: "redis", ProfileRef: profile, Query: cmd}
	}
	c := helper(t, cfg, map[string]config.LookupProvider{
		"users": p("redis", "GET users:{key}"), "hash": p("redis", "HGET domain:{domain} {local}"), "list": p("redis", "LRANGE list:{key} 0 -1"), "set": p("redis", "SMEMBERS set:{key}"),
		"wrong": p("wrong", "GET users:{key}"), "foreign": p("foreign", "GET users:{key}"),
	})

	cases := []qualCase{
		{"hit", "users", "anna@example.test", lookup.Hit, "ok"},
		{"empty value is a hit", "users", "empty@example.test", lookup.Hit, ""},
		{"genuine miss", "users", "nobody@example.test", lookup.Miss, ""},
		{"key is data", "users", "x y\r\nDEL z", lookup.Hit, "literal"},
		{"value over the reply limit", "users", "long@example.test", lookup.Config, ""},
		{"hash field", "hash", "anna@example.test", lookup.Hit, "ok"},
		{"no field", "hash", "ben@example.test", lookup.Miss, ""},
		{"no hash", "hash", "anna@other.test", lookup.Miss, ""},
		{"list", "list", "team", lookup.Hit, "anna@example.test,ben@example.test"},
		{"empty list", "list", "none", lookup.Miss, ""},
		{"more elements than max", "list", "many", lookup.Config, ""},
		{"set", "set", "one", lookup.Hit, "only"},
		{"wrong password", "wrong", "anna@example.test", lookup.Unavailable, ""},
		{"foreign CA", "foreign", "anna@example.test", lookup.Unavailable, ""},
	}
	ask(t, c, cases)

	do("CLIENT", "KILL", "USER", "maps")
	ask(t, c, cases[:1])

	do("DEL", "users:anna@example.test")
	do("SADD", "users:anna@example.test", "x")
	ask(t, c, []qualCase{{"wrong type", "users", "anna@example.test", lookup.Config, ""}, {"still serving", "users", "empty@example.test", lookup.Hit, ""}})
}
