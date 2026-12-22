//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/lmdb"
)

func buildMap(t *testing.T, path string, kv ...string) {
	t.Helper()

	es := make([]lmdb.Entry, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		es = append(es, lmdb.Entry{Key: []byte(kv[i]), Value: []byte(kv[i+1])})
	}

	if err := lmdb.Build(path, es, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLMDBMaps (M9.1): LMDB files serve as recipients, alias, access and
// transport maps. A new file counts from the next reload on; a damaged one
// is refused and leaves the active maps, and a file overwritten in place
// defers instead of answering.
func TestLMDBMaps(t *testing.T) {
	var dir string

	users := func() string { return filepath.Join(dir, "users.lmdb") }

	e := startConfig(t, "1m", func(cfg, d string) string {
		dir = d

		buildMap(t, users(), "anna@example.test", "x", "empty@example.test", "")
		buildMap(t, filepath.Join(d, "alias.lmdb"), "team@example.test", "anna@example.test, ben@example.net")
		buildMap(t, filepath.Join(d, "access.lmdb"), "blocked.test", "REJECT", "odd@example.org", "NONSENSE")
		buildMap(t, filepath.Join(d, "transport.lmdb"), "example.net", "relay")

		cfg = mustReplace(cfg, "      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: mailbox\n",
			"      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: mailbox\n        smtpd.recipients_map_ref: users\n")

		return mustReplace(cfg, "    smtpd.limits:\n", fmt.Sprintf(`    lookup.maps:
      users: {lookup.type: lmdb, lookup.path: "%[1]s/users.lmdb"}
      aliases: {lookup.type: lmdb, lookup.path: "%[1]s/alias.lmdb"}
      access: {lookup.type: lmdb, lookup.path: "%[1]s/access.lmdb"}
      transport: {lookup.type: lmdb, lookup.path: "%[1]s/transport.lmdb"}
    lookup.alias_map_ref: aliases
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: transport
        smtp.route_allowlist_ref: [relay]
    smtpd.mail_from_rules:
      - smtpd.use: access_map
        smtpd.map_ref: access
    smtpd.limits:
`, d))
	})

	rcpt := func(addr string) string {
		c := e.dialWhenReady()
		expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

		return c.cmd("RCPT TO:<" + addr + ">")
	}

	expect(t, rcpt("anna@example.test"), "250 ")
	expect(t, rcpt("carl@example.test"), "550 ")
	expect(t, rcpt("empty@example.test"), "451 4.3.0")
	expect(t, e.dialWhenReady().cmd("MAIL FROM:<x@blocked.test>"), "553 5.7.1")
	expect(t, e.dialWhenReady().cmd("MAIL FROM:<odd@example.org>"), "451 4.7.1")

	queuedID(t, send(t, e.dialWhenReady(), "sender@example.org", []string{"team@example.test"}, message))
	e.lmtp.wait(t, 1)

	if got := e.relay.wait(t, 1)[0].to; len(got) != 1 || got[0] != "ben@example.net" {
		t.Errorf("transport map: %q", got)
	}

	// Published, but not active before the reload.
	buildMap(t, users(), "carl@example.test", "x")
	expect(t, rcpt("anna@example.test"), "250 ")
	e.hup(t, "receive", "reload activated", 1)
	expect(t, rcpt("carl@example.test"), "250 ")
	expect(t, rcpt("anna@example.test"), "550 ")

	b, err := os.ReadFile(users())
	if err != nil {
		t.Fatal(err)
	}

	broken := users() + ".new"
	if err := os.WriteFile(broken, b[:len(b)-100], 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Rename(broken, users()); err != nil {
		t.Fatal(err)
	}

	e.hup(t, "receive", "reload refused, keeping the active generation", 1)
	expect(t, rcpt("carl@example.test"), "250 ")

	// Overwritten in place: the open file no longer is what was checked.
	buildMap(t, users(), "carl@example.test", "x")
	e.hup(t, "receive", "reload activated", 2)

	f, err := os.OpenFile(users(), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.WriteString(strings.Repeat("x", 10)); err != nil {
		t.Fatal(err)
	}

	_ = f.Close()

	expect(t, rcpt("carl@example.test"), "451 4.3.0")
	expect(t, rcpt("anna@example.test"), "451 4.3.0")
}
