package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLookupHelper (M4.4 WP-1): the helper's load checks.
func TestLookupHelper(t *testing.T) {
	base := readFixture(t, "valid.yaml")
	helper := `logging.format: json
postgresql.profiles:
  maps:
    postgresql.endpoint: "/run/postgresql/.s.PGSQL.5432"
    postgresql.database: directory
    postgresql.username: sp_maps
  qdb:
    postgresql.endpoint: "/run/postgresql/.s.PGSQL.5432"
    postgresql.database: queue
    postgresql.username: sp_maps
lookup.helper:
  lookup.socket: "/run/switchpost/maps.sock"
  lookup.peer_uids: [2001]
  lookup.providers:
    users:
      lookup.type: postgresql
      lookup.profile_ref: maps
      lookup.query: "SELECT 'ok' FROM mailboxes WHERE address = $1"`
	valid := strings.Replace(base, "logging.format: json", helper, 1)

	g := mustCompile(t, valid)
	if p := g.View("lookup").LookupHelper.Providers["users"]; p.MaxRows != 100 || p.Timeout.Std().Seconds() != 3 {
		t.Fatalf("defaults: %+v", p)
	}

	if g.View("receive").LookupHelper.Socket != "" {
		t.Fatal("the receive view sees the helper")
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"second parameter":             {"address = $1\"", "address = $1 OR x = $2\"", CodeInvalidValue, "lookup.helper/lookup.providers/users/lookup.query"},
		"no parameter":                 {"address = $1\"", "address = 'x'\"", CodeInvalidValue, "lookup.helper/lookup.providers/users/lookup.query"},
		"unknown profile":              {"lookup.profile_ref: maps", "lookup.profile_ref: other", CodeUnknownReference, "lookup.helper/lookup.providers/users/lookup.profile_ref"},
		"no socket":                    {"  lookup.socket: \"/run/switchpost/maps.sock\"\n", "", CodeRequired, "lookup.helper/lookup.socket"},
		"other type's profile":         {"lookup.type: postgresql", "lookup.type: ldap", CodeUnknownReference, "lookup.helper/lookup.providers/users/lookup.profile_ref"},
		"peer out of range":            {"[2001]", "[-1]", CodeInvalidValue, "lookup.helper/lookup.peer_uids/0"},
		"literal parameter only":       {"address = $1\"", "address = '$1'\"", CodeInvalidValue, "lookup.helper/lookup.providers/users/lookup.query"},
		"digits too few":               {"  lookup.peer_uids: [2001]\n", "  lookup.peer_uids: [2001]\n  lookup.max_length_digits: 5\n", CodeConflict, "lookup.helper/lookup.max_length_digits"},
		"queue's role, other database": {"    queue.type: file\n      queue.directory: \"/var/spool/switchpost-test/queue\"", "    queue.type: postgresql\n      queue.profile_ref: qdb", CodeConflict, "lookup.helper/lookup.providers/users/lookup.profile_ref"},
		"queue's own role":             {"    queue.type: file\n      queue.directory: \"/var/spool/switchpost-test/queue\"", "    queue.type: postgresql\n      queue.profile_ref: maps", CodeConflict, "lookup.helper/lookup.providers/users/lookup.profile_ref"},
		"map name with colon":          {"    users:\n      lookup.type", "    \"us:ers\":\n      lookup.type", CodeInvalidValue, "lookup.helper/lookup.providers/us:ers"},
	} {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestQueryParams: parameters inside literals, quoted
// identifiers, dollar quotes and comments do not count.
func TestQueryParams(t *testing.T) {
	for q, want := range map[string]string{
		"SELECT 'ok' WHERE a = $1":                 "$1",
		"SELECT 'ok' WHERE a = '$1'":               "",
		"SELECT 'it''s $2' WHERE a = $1":           "$1",
		`SELECT "$2" FROM t WHERE a = $1`:          "$1",
		"SELECT $tag$ $2 $tag$ WHERE a = $1":       "$1",
		"SELECT $$ $2 $$ WHERE a = $1":             "$1",
		"SELECT 1 -- $2\nWHERE a = $1":             "$1",
		"SELECT 1 /* $2 */ WHERE a = $1":           "$1",
		"SELECT 1 WHERE a = $1 OR b = $2":          "$1 $2",
		`SELECT E'it\'s $2' WHERE a = $1`:          "$1",
		`SELECT e'\\' WHERE a = $1`:                "$1",
		`SELECT 'ok' WHERE a = 'x\' OR b = $1`:     "$1",
		"SELECT 'ok' /* outer /* inner */ $1 */":   "",
		"SELECT 1 /* a /* b */ $2 */ WHERE a = $1": "$1",
		"SELECT 1 WHERE a = $1 -- unterminated $2": "$1",
	} {
		if got := strings.Join(queryParams(q), " "); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
}

// TestDirectoryProviders (M10.5): the LDAP, MySQL, MariaDB and Redis maps
// with their profiles; a credential needs verified TLS outside the host, and
// a query takes the key in its type's form only.
func TestDirectoryProviders(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")

	if err := os.WriteFile(secret, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	valid := strings.ReplaceAll(readFixture(t, "valid.yaml")+`
tls.profiles:
  dir: {}
ldap.profiles:
  staff:
    ldap.endpoints: ["ldap1.example.test:636", "ldap2.example.test:636"]
    ldap.tls_profile_ref: dir
    ldap.bind_dn: "cn=maps,dc=example,dc=test"
    ldap.bind_password: "${file:SECRET}"
  local:
    ldap.endpoints: ["/run/slapd/ldapi"]
    ldap.tls_mode: none
    ldap.bind: external
mysql.profiles:
  maps:
    mysql.endpoint: "db.example.test:3306"
    mysql.database: mail
    mysql.username: maps
    mysql.password: "${file:SECRET}"
    mysql.tls_profile_ref: dir
redis.profiles:
  cache:
    redis.addresses: ["127.0.0.1:6379"]
lookup.helper:
  lookup.socket: "/run/switchpost/maps.sock"
  lookup.providers:
    people:
      lookup.type: ldap
      lookup.profile_ref: staff
      lookup.base_dn: "ou=people,dc=example,dc=test"
      lookup.query: "(&(objectClass=person)(mail={key}))"
      lookup.attributes: [mailHost]
    groups:
      lookup.type: ldap
      lookup.profile_ref: local
      lookup.base_dn: "ou=groups,dc=example,dc=test"
      lookup.scope: one
      lookup.query: "(cn={local})"
      lookup.attributes: [member]
    my:
      lookup.type: mysql
      lookup.profile_ref: maps
      lookup.query: "SELECT target FROM users WHERE address = ? OR alias = ?"
    maria:
      lookup.type: mariadb
      lookup.profile_ref: maps
      lookup.query: "SELECT '?' FROM users WHERE address = ? -- why?"
    quick:
      lookup.type: redis
      lookup.profile_ref: cache
      lookup.query: "HGET users:{domain} {local}"
`, "SECRET", secret)

	if g := mustCompile(t, valid); len(g.View("lookup").LDAP) != 2 || len(g.View("receive").LDAP)+len(g.View("receive").MySQL)+len(g.View("receive").Redis) != 0 {
		t.Fatal("a directory login outside the lookup view")
	}

	const prov = "lookup.helper/lookup.providers/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"ldap without TLS":     {"    ldap.tls_profile_ref: dir\n    ldap.bind_dn", "    ldap.tls_mode: none\n    ldap.bind_dn", CodeRequired, "ldap.tls_profile_ref"},
		"ldap no profile":      {"    ldap.tls_profile_ref: dir\n", "", CodeRequired, "ldap.tls_profile_ref"},
		"ldap no password":     {"    ldap.bind_dn: \"cn=maps,dc=example,dc=test\"\n", "", CodeRequired, "ldap.bind_dn"},
		"external over TCP":    {"\"/run/slapd/ldapi\"", "\"127.0.0.1:389\"", CodeConflict, "ldap.bind"},
		"ldap endpoint":        {"\"ldap2.example.test:636\"", "\"ldaps://x\"", CodeInvalidValue, "ldap.endpoints/1"},
		"mysql without TLS":    {"    mysql.tls_profile_ref: dir\n", "", CodeRequired, "mysql.tls_profile_ref"},
		"mysql no password":    {"    mysql.password: \"${file:" + secret + "}\"\n", "", CodeRequired, "mysql.password"},
		"redis over a network": {"127.0.0.1:6379", "192.0.2.7:6379", CodeRequired, "redis.tls_profile_ref"},
		"redis cluster":        {"    redis.addresses", "    redis.mode: cluster\n    redis.addresses", CodeValueNotImplemented, "redis.mode"},
		"redis write":          {"HGET users:{domain} {local}", "SET users:{domain} {local}", CodeInvalidValue, prov + "quick/lookup.query"},
		"redis arguments":      {"HGET users:{domain} {local}", "HGET users:{domain}", CodeInvalidValue, prov + "quick/lookup.query"},
		"redis no key":         {"HGET users:{domain} {local}", "HGET users x", CodeInvalidValue, prov + "quick/lookup.query"},
		"unknown placeholder":  {"(cn={local})", "(cn={user})", CodeInvalidValue, prov + "groups/lookup.query"},
		"no filter":            {"(cn={local})", "cn={local}", CodeInvalidValue, prov + "groups/lookup.query"},
		"no base":              {"      lookup.base_dn: \"ou=people,dc=example,dc=test\"\n", "", CodeRequired, prov + "people/lookup.base_dn"},
		"no attributes":        {"      lookup.attributes: [mailHost]\n", "", CodeRequired, prov + "people/lookup.attributes"},
		"base for SQL":         {"      lookup.type: mysql\n", "      lookup.type: mysql\n      lookup.base_dn: \"dc=test\"\n", CodeConflict, prov + "my/lookup.base_dn"},
		"placeholder quoted":   {"address = ? -- why?", "address = '?' # why?", CodeInvalidValue, prov + "maria/lookup.query"},
		"profile of mysql":     {"lookup.profile_ref: maps", "lookup.profile_ref: staff", CodeUnknownReference, prov + "my/lookup.profile_ref"},
	} {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestMySQLParams: placeholders inside strings, quoted identifiers and
// comments do not count.
func TestMySQLParams(t *testing.T) {
	for q, want := range map[string]int{
		"SELECT a FROM t WHERE k = ?": 1, "SELECT ? , ?": 2, "SELECT '?'": 0, `SELECT '\'?' , ?`: 1, "SELECT 'it''s ?', ?": 1, "SELECT \"?\", `?`, ?": 1,
		"SELECT 1 -- ?": 0, "SELECT 1 # ?\n, ?": 1, "SELECT /* ? */ ?": 1, "SELECT 1--?": 1, "SELECT /* ?": 0, "SELECT '?": 0,
	} {
		if got := MySQLParams(q); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
}
