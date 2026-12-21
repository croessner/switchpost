package config

import (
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
		"ldap later":                   {"lookup.type: postgresql", "lookup.type: ldap", CodeValueNotImplemented, "lookup.helper/lookup.providers/users/lookup.type"},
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
