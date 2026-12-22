//go:build lookupqual

package pgpool

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/config"
)

// TestRealPostgreSQL (M12.3, contrib/lookup-qual) connects over TCP with a
// password inside verified TLS, and not with another password, to another
// name than the certificate's or without TLS.
func TestRealPostgreSQL(t *testing.T) {
	dir := os.Getenv("SWITCHPOST_QUAL_DIR")
	if dir == "" {
		t.Fatal("SWITCHPOST_QUAL_DIR is not set: run contrib/lookup-qual/run.sh")
	}

	profile := func(host, password string) Config {
		t.Helper()

		secret := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(secret, []byte(password), 0o600); err != nil {
			t.Fatal(err)
		}

		c, err := FromProfile(config.PostgreSQLProfile{
			Endpoint: host + ":5432", Password: config.SecretFile(secret), TLSProfile: "ca", Database: "maps", Username: "maps",
			ConnectTimeout: config.Duration(2 * time.Second), StatementTimeout: config.Duration(2 * time.Second), PoolSize: 2,
		}, map[string]config.TLSProfile{"ca": {CAFile: filepath.Join(dir, "ca.pem"), VerifyServer: true}})
		if err != nil {
			t.Fatal(err)
		}

		return c
	}

	// ask reports whether the session is encrypted for the server.
	ask := func(c Config) (bool, error) {
		pc, err := c.Pool()
		if err != nil {
			return false, err
		}

		pool, err := pgxpool.NewWithConfig(t.Context(), pc)
		if err != nil {
			return false, err
		}
		defer pool.Close()

		var ssl bool

		return ssl, pool.QueryRow(t.Context(), "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&ssl)
	}

	password, err := os.ReadFile(filepath.Join(dir, "password"))
	if err != nil {
		t.Fatal(err)
	}

	good := profile("postgres", string(password))

	// The server needs a moment after its container started.
	for range 100 {
		if _, err = ask(good); err == nil {
			break
		}

		time.Sleep(200 * time.Millisecond)
	}

	if ssl, err := ask(good); err != nil || !ssl {
		t.Fatalf("encrypted %v: %v", ssl, err)
	}

	if _, err := ask(profile("postgres", "wrong")); err == nil {
		t.Error("a wrong password was accepted")
	}

	if _, err := ask(profile("postgres-alias", string(password))); err == nil {
		t.Error("a certificate for another name was accepted")
	}

	plain := good
	plain.TLS = nil

	if _, err := ask(plain); err == nil {
		t.Error("a connection without TLS")
	}

	plain.TLS = &tls.Config{InsecureSkipVerify: true, ServerName: "postgres"} //nolint:gosec // must be refused
	if _, err := ask(plain); err == nil {
		t.Error("a connection without verification")
	}
}
