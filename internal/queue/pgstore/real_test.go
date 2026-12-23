//go:build lookupqual

package pgstore

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/queue"
)

// TestRealQueueStore (M15.3, contrib/lookup-qual): a queue on a server reached
// over TCP inside verified TLS, with a password: accepted, leased, read back and
// done, and found again by the next owner.
func TestRealQueueStore(t *testing.T) {
	dir := os.Getenv("SWITCHPOST_QUAL_DIR")
	if dir == "" {
		t.Fatal("SWITCHPOST_QUAL_DIR is not set: run contrib/lookup-qual/run.sh")
	}

	conn, err := pgpool.FromProfile(config.PostgreSQLProfile{
		Endpoint: "postgres:5432", Password: config.SecretFile(filepath.Join(dir, "password")), TLSProfile: "ca", Database: "maps", Username: "maps",
		ConnectTimeout: config.Duration(2 * time.Second), StatementTimeout: config.Duration(3 * time.Second), PoolSize: 4,
	}, map[string]config.TLSProfile{"ca": {CAFile: filepath.Join(dir, "ca.pem"), VerifyServer: true}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, retry := context.Background(), queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour}
	cfg := Config{Conn: conn, Namespace: "qual", Clock: clock.System{}, Retry: retry, MaxMessages: 10, MaxBytes: 1 << 20}

	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}

	body, acc := []byte("Subject: t\r\n\r\nbody\r\n"), queue.NewAcceptanceID()
	if _, err := s.Prepare(ctx, acc, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	qid, err := s.Publish(ctx, acc, queue.Envelope{From: "a@example.org", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "r"}}}, n, sum, retry)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if s, err = Open(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = s.Close() }()

	l, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	rc, _, _, err := s.OpenContent(ctx, queue.Token(l.Token))
	if err != nil {
		t.Fatal(err)
	}

	if got, err := io.ReadAll(rc); err != nil || !bytes.Equal(got, body) {
		t.Errorf("read back %q: %v", got, err)
	}

	_ = rc.Close()

	if err := s.Report(ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeRelayed, Code: 250}}); err != nil {
		t.Error(err)
	}
}
