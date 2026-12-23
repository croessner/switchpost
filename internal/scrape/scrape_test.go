package scrape

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestServeWithoutListener: an empty listen serves nothing and is done
// at once; a missing TLS profile logs and serves nothing either.
func TestServeWithoutListener(t *testing.T) {
	var logs bytes.Buffer

	log := slog.New(slog.NewTextHandler(&logs, nil))

	select {
	case <-Serve(t.Context(), log, config.Prometheus{}, nil, "", NewRegistry("queue", config.Config{})):
	case <-time.After(time.Second):
		t.Fatal("no listener, but not done")
	}

	select {
	case <-Serve(t.Context(), log, config.Prometheus{TLSProfile: "scrape"}, nil, "127.0.0.1:0", NewRegistry("queue", config.Config{})):
	case <-time.After(5 * time.Second):
		t.Fatal("a listener without its TLS profile started")
	}

	if !strings.Contains(logs.String(), "metrics listener not started") {
		t.Fatalf("not logged: %s", logs.String())
	}
}

// TestRegistryBuildInfo: every role registry carries its build series.
func TestRegistryBuildInfo(t *testing.T) {
	var b bytes.Buffer
	if err := NewRegistry("deliver", config.Config{}).WriteText(&b); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(b.String(), `switchpost_build_info{role="deliver",version="`) || !strings.Contains(b.String(), `switchpost_process_start_time_seconds{role="deliver"} `) {
		t.Fatal(b.String())
	}
}

// TestRotating: the listener reads
// its TLS files again, so a renewed certificate at the same path serves
// the next handshake; an unreadable renewal keeps the last good one.
func TestRotating(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "scrape CA")
	chain, key := ca.Server(t, "127.0.0.1").Write(t, dir)

	caFile := filepath.Join(dir, "client-ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	p := config.TLSProfile{
		Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}},
		ClientAuth:   "require_and_verify", ClientCAFile: caFile,
	}

	cfg, err := rotating(t.Context(), slog.New(slog.DiscardHandler), p, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	serial := func() string {
		c, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
		if err != nil || c.ClientAuth != tls.RequireAndVerifyClientCert {
			t.Fatalf("config: %v", err)
		}

		cert, err := c.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}

		return cert.Leaf.SerialNumber.String()
	}

	first := serial()

	// A renewal at the same paths.
	ca.Server(t, "127.0.0.1").Write(t, dir)

	deadline := time.Now().Add(5 * time.Second)
	for serial() == first {
		if time.Now().After(deadline) {
			t.Fatal("the renewed certificate was not read")
		}

		time.Sleep(10 * time.Millisecond)
	}

	renewed := serial()

	// A broken renewal keeps the last good certificate.
	if err := os.WriteFile(key, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	if serial() != renewed {
		t.Fatal("a broken renewal replaced the certificate")
	}
}

// TestRotatingNeedsClientAuth: a profile without a
// required client certificate does not serve scrapes.
func TestRotatingNeedsClientAuth(t *testing.T) {
	dir := t.TempDir()
	chain, key := testpki.NewCA(t, "scrape CA").Server(t, "127.0.0.1").Write(t, dir)

	p := config.TLSProfile{Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}}}
	if _, err := rotating(t.Context(), slog.New(slog.DiscardHandler), p, time.Minute); err == nil {
		t.Fatal("served without client authentication")
	}
}
