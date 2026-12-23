package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestRunRole: the role serves the batch endpoint with the configured
// server certificate and client CA, refuses a client without a
// certificate, stores a batch in the organization's directory and stops
// cleanly.
func TestRunRole(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "tlsrpt CA")
	chain, key := ca.Server(t, "127.0.0.1").Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().String()
	_ = ln.Close()

	c := config.Config{
		TLS: map[string]config.TLSProfile{"srv": {
			Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}},
			ClientAuth:   "require_and_verify", ClientCAFile: caFile,
		}},
		DNS:           map[string]config.DNSProfile{"r": {Servers: []string{"127.0.0.1"}, Transport: "udp", Attempts: 1, Timeout: config.Duration(time.Second)}},
		TLSRPT:        map[string]config.TLSRPTOrganization{"example": {Sender: "r@example.org", Sources: []string{"mx1"}, Directory: filepath.Join(dir, "journal"), Retention: config.Duration(168 * time.Hour), RetryWindow: config.Duration(24 * time.Hour)}},
		TLSRPTService: config.TLSRPTService{Listen: addr, TLSProfile: "srv", DNSProfile: "r", FollowUp: config.Duration(time.Hour)},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- RunRole(ctx, c, slog.New(slog.DiscardHandler)) }()

	b := batch("mx1", 1, 1)
	b.Day = time.Now().UTC().Format(time.DateOnly)
	raw, _ := json.Marshal(b)

	post := func(certs []tls.Certificate) (int, error) {
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: certs, MinVersion: tls.VersionTLS12}}}

		req, _ := http.NewRequest(http.MethodPost, "https://"+addr+BatchPath, bytes.NewReader(raw))
		req.Header.Set("Idempotency-Key", b.ID)

		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}

		_ = resp.Body.Close()

		return resp.StatusCode, nil
	}

	var status int

	for range 50 {
		if status, err = post([]tls.Certificate{ca.Client(t, "mx1").Cert}); err == nil {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	if status != http.StatusCreated {
		t.Fatalf("batch: %d %v", status, err)
	}

	if _, err := post(nil); err == nil {
		t.Fatal("client without a certificate admitted")
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if fi, err := os.Stat(filepath.Join(dir, "journal", journalName)); err != nil || fi.Size() == 0 {
		t.Fatalf("journal: %v", err)
	}
}

// TestRunReceive (M12.4): the role takes foreign reports on a listener of
// their own, where nobody needs a certificate and no batch is accepted.
func TestRunReceive(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "tlsrpt CA")
	chain, key := ca.Server(t, "127.0.0.1").Write(t, dir)

	addrs := make([]string, 2)

	for i := range addrs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		addrs[i] = ln.Addr().String()
		_ = ln.Close()
	}

	org := config.TLSRPTOrganization{
		Sender: "r@example.org", Sources: []string{"mx1"}, Directory: filepath.Join(dir, "journal"), Retention: config.Duration(168 * time.Hour), RetryWindow: config.Duration(24 * time.Hour),
		Receive: true, ReceiveDomains: []string{"company-y.example"}, ReceiveDirectory: filepath.Join(dir, "in"), ReceiveMaxBytes: 1 << 20,
	}
	c := config.Config{
		TLS:           map[string]config.TLSProfile{"srv": {Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}}}},
		DNS:           map[string]config.DNSProfile{"r": {Servers: []string{"127.0.0.1"}, Transport: "udp", Attempts: 1, Timeout: config.Duration(time.Second)}},
		TLSRPT:        map[string]config.TLSRPTOrganization{"example": org},
		TLSRPTService: config.TLSRPTService{Listen: addrs[0], TLSProfile: "srv", DNSProfile: "r", FollowUp: config.Duration(time.Hour), ReceiveListen: addrs[1], ReceiveTLS: "srv"},
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- RunRole(ctx, c, slog.New(slog.DiscardHandler)) }()

	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
	post := func(path string) int {
		resp, err := cl.Post("https://"+addrs[1]+path, "application/tlsrpt+json", strings.NewReader(foreignReport))
		if err != nil {
			return 0
		}

		_ = resp.Body.Close()

		return resp.StatusCode
	}

	if !eventually(func() bool { return post(ReceivePath) != 0 }) || post(ReceivePath) != http.StatusOK || post(BatchPath) != http.StatusNotFound {
		t.Errorf("report %d, batch %d", post(ReceivePath), post(BatchPath))
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if files := kept(t, filepath.Join(dir, "in")); len(files) != 1 {
		t.Errorf("kept %v", files)
	}
}

// reloadConfig is a complete configuration around the reporting service,
// so a reload compares real generations.
const reloadConfig = `
tls.profiles:
  srv:
    tls.certificates:
      - tls.chain: "${file:%[1]s/chain.pem}"
        tls.private_key: "${file:%[1]s/key.pem}"
    tls.client_auth: require_and_verify
    tls.client_ca_file: "%[1]s/clients.pem"
dns.profiles:
  r:
    dns.servers: ["127.0.0.1"]
    dns.transport: udp
tlsrpt.service:
  tlsrpt.listen: "%[2]s"
  tlsrpt.tls_profile_ref: srv
  tlsrpt.dns_profile_ref: r
  tlsrpt.follow_up: "%[3]s"
routing.routes:
  box:
    routing.transport: smtp
    smtp.next_hop: "127.0.0.1:2526"
core.instances:
  mx1:
    core.hostname: "mx.example.test"
    core.postmaster: "postmaster@example.test"
    smtpd.listeners:
      test:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: 2525
    smtpd.inbound_domains:
      - smtpd.domain: "example.test"
        smtpd.route_ref: box
    cleanup.staging:
      cleanup.directory: "%[1]s/staging"
    queue.store:
      queue.type: file
      queue.directory: "%[1]s/spool"
`

// TestRunReload (M4.5 WP-1): SIGHUP reads the TLS profile's files again,
// so a rotated server certificate serves the next connection; a change
// of a restart-class value is refused and the active certificate stays.
func TestRunReload(t *testing.T) {
	dir := t.TempDir()
	ca1, ca2 := testpki.NewCA(t, "tlsrpt CA one"), testpki.NewCA(t, "tlsrpt CA two")
	ca1.Server(t, "127.0.0.1").Write(t, dir)

	clients := testpki.NewCA(t, "tlsrpt sources")
	if err := os.WriteFile(filepath.Join(dir, "clients.pem"), clients.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	source := clients.Client(t, "mx1").Cert

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().String()
	_ = ln.Close()

	follow := "1h"
	compile := func() (config.Config, *config.Generation, error) {
		path := filepath.Join(dir, "sp.yaml")
		if err := os.WriteFile(path, fmt.Appendf(nil, reloadConfig, dir, addr, follow), 0o600); err != nil {
			return config.Config{}, nil, err
		}

		g, diags := config.Compile(config.Options{Path: path})
		if g == nil {
			return config.Config{}, nil, fmt.Errorf("%v", diags)
		}

		return g.View("tlsrpt"), g, nil
	}

	c, g, err := compile()
	if err != nil {
		t.Fatal(err)
	}

	reload := make(chan struct{})
	outcome := make(chan error, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- Run(ctx, RoleOptions{Config: c, Gen: g, Log: slog.New(slog.DiscardHandler), Reload: reload, Candidates: compile, Reloaded: func(err error) { outcome <- err }})
	}()

	trusts := func(ca *testpki.CA) bool {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{source}, MinVersion: tls.VersionTLS12})
		if err != nil {
			return false
		}

		_ = conn.Close()

		return true
	}

	if !eventually(func() bool { return trusts(ca1) }) {
		t.Fatal("service not serving the first certificate")
	}

	ca2.Server(t, "127.0.0.1").Write(t, dir)

	if trusts(ca2) {
		t.Fatal("rotated certificate served before the reload")
	}

	reload <- struct{}{}

	if err := <-outcome; err != nil || !trusts(ca2) {
		t.Fatalf("reload: %v", err)
	}

	follow = "2h"

	reload <- struct{}{}

	if err := <-outcome; err == nil || !strings.Contains(err.Error(), "tlsrpt.follow_up") {
		t.Fatalf("restart-class change: %v", err)
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestReloadAllTLS: a reload reads the files of every TLS profile the service
// uses, the submission server's CA included, or replaces none of them.
func TestReloadAllTLS(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "first")
	chain, key := ca.Server(t, "127.0.0.1").Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	write := func(pem []byte) {
		t.Helper()

		if err := os.WriteFile(caFile, pem, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(ca.PEM)

	srv := config.TLSProfile{Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}}}
	c := config.Config{
		TLS:           map[string]config.TLSProfile{"srv": srv, "out": {CAFile: caFile}},
		TLSRPTService: config.TLSRPTService{Listen: "x", TLSProfile: "srv", ReceiveListen: "y", ReceiveTLS: "srv", Submission: "mail.test:25", SubmissionTLS: "out"},
	}

	var s tlsSettings
	if err := s.load(c); err != nil {
		t.Fatal(err)
	}

	before := []*tls.Config{s.batches.Load(), s.receiving.Load(), s.submission.Load()}

	write([]byte("no certificate"))

	if err := s.load(c); err == nil || s.batches.Load() != before[0] || s.receiving.Load() != before[1] || s.submission.Load() != before[2] {
		t.Fatalf("a refused reload changed something: %v", err)
	}

	second := testpki.NewCA(t, "second")
	write(second.PEM)

	if err := s.load(c); err != nil || s.receiving.Load() == before[1] || !s.submission.Load().RootCAs.Equal(second.Pool()) || s.submission.Load().ServerName != "mail.test" {
		t.Errorf("after the reload: %v", err)
	}
}

// eventually polls ok for up to 2.5 s.
func eventually(ok func() bool) bool {
	for range 50 {
		if ok() {
			return true
		}

		time.Sleep(50 * time.Millisecond)
	}

	return false
}
