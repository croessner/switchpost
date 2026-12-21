//go:build unix

package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/testpki"
)

// remoteServer serves the API over mutual TLS on a loopback port and
// returns its address, the CA and the audit log.
func remoteServer(t *testing.T, principals map[string][]string) (string, *testpki.CA, *syncBuffer) {
	t.Helper()

	ca := testpki.NewCA(t, "admin test CA")
	srv := ca.Server(t, "admin.example.test")

	var logs syncBuffer

	s := &Server{
		Store: &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}, Instance: "mx1", Generation: func() uint64 { return 3 },
		Log:        slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Grants:     map[uint32][]string{uint32(0): {PermInspect, PermMutate}},
		Principals: principals,
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srv.Cert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- s.ServeRemote(ctx, l, cfg) }()

	t.Cleanup(func() {
		cancel()

		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	return l.Addr().String(), ca, &logs
}

func remoteClient(ca *testpki.CA, cert *testpki.Leaf, addr string) *Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: ca.Pool(), ServerName: "admin.example.test"}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{cert.Cert}
	}

	return &Client{Remote: addr, TLS: cfg, Timeout: 5 * time.Second}
}

// TestRemote (M4.5 WP-2d): a remote peer is its verified certificate's
// name, gets the rights its principal grants and nothing a local user ID
// would; a certificate the roles do not name, or none, gets nothing.
func TestRemote(t *testing.T) {
	addr, ca, logs := remoteServer(t, map[string][]string{"ops.example.test": {PermInspect}})
	ops := ca.Client(t, "ops.example.test")

	c := remoteClient(ca, &ops, addr)

	st, err := c.Status(t.Context())
	if err != nil || st.UID != nil || st.Principal != "ops.example.test" || !slices.Equal(st.Permissions, []string{PermInspect}) {
		t.Fatalf("remote status: %+v %v", st, err)
	}

	if j, err := c.Job(t.Context(), "Q1"); err != nil || j.QueueID != "Q1" {
		t.Fatalf("remote inspect: %+v %v", j, err)
	}

	if _, err := c.Hold(t.Context(), "Q1", Mutation{Reason: "r", ExpectedVersion: "0000000000000000"}); !isCode(err, CodeForbidden) {
		t.Fatalf("remote hold without queue_mutate: %v", err)
	}

	// Another name of the same CA: verified, but no role names it.
	other := ca.Client(t, "intruder.example.test")
	if _, err := remoteClient(ca, &other, addr).Status(t.Context()); !isCode(err, CodeForbidden) {
		t.Fatalf("unnamed certificate: %v", err)
	}

	// No certificate: the handshake fails.
	if _, err := remoteClient(ca, nil, addr).Status(t.Context()); err == nil {
		t.Fatal("a remote call without a client certificate succeeded")
	}

	// A certificate of another CA: the handshake fails.
	foreign := testpki.NewCA(t, "foreign CA").Client(t, "ops.example.test")
	if _, err := remoteClient(ca, &foreign, addr).Status(t.Context()); err == nil {
		t.Fatal("a certificate of another CA was accepted")
	}

	if !strings.Contains(logs.String(), `"principal":"intruder.example.test"`) {
		t.Fatalf("refusal not logged with the certificate name: %s", logs.String())
	}
}

// TestRemoteAudit: a remote mutation is audited with the principal.
func TestRemoteAudit(t *testing.T) {
	addr, ca, logs := remoteServer(t, map[string][]string{"ops.example.test": {PermInspect, PermMutate}})
	ops := ca.Client(t, "ops.example.test")
	c := remoteClient(ca, &ops, addr)

	j, err := c.Job(t.Context(), "Q1")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Hold(t.Context(), "Q1", Mutation{Reason: "remote hold", ExpectedVersion: j.Version}); err != nil {
		t.Fatalf("remote hold: %v", err)
	}

	if !strings.Contains(logs.String(), `"principal":"ops.example.test","operation":"hold"`) {
		t.Fatalf("audit: %s", logs.String())
	}
}

// TestServeRemoteNeedsClientCertificates: a listener that would not
// verify client certificates is refused before it serves.
func TestServeRemoteNeedsClientCertificates(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{Store: &fakeStore{}, Log: slog.New(slog.DiscardHandler)}
	if err := s.ServeRemote(t.Context(), l, &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven}); err == nil {
		t.Fatal("served without required client certificates")
	}
}

// syncBuffer is a log buffer the server's connection goroutines write
// while the test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.b.String()
}

// TestRemoteNames: names match without case, a server-only certificate
// is no client certificate, and a request for another instance is
// refused.
func TestRemoteNames(t *testing.T) {
	addr, ca, _ := remoteServer(t, map[string][]string{"ops.example.test": {PermInspect}})

	upper := ca.Client(t, "OPS.Example.Test")

	c := remoteClient(ca, &upper, addr)
	if st, err := c.Status(t.Context()); err != nil || st.Principal != "ops.example.test" {
		t.Fatalf("name in another case: %+v %v", st, err)
	}

	c.Instance = "mx1"
	if _, err := c.Status(t.Context()); err != nil {
		t.Fatalf("own instance: %v", err)
	}

	c.Instance = "mx2"
	if _, err := c.Status(t.Context()); !isCode(err, CodeForbidden) {
		t.Fatalf("another instance: %v", err)
	}

	server := ca.Server(t, "ops.example.test")
	if _, err := remoteClient(ca, &server, addr).Status(t.Context()); err == nil {
		t.Fatal("a server-only certificate was accepted as a client certificate")
	}
}

// TestLimitListener: a remote listener holds at most its bound of open
// connections; the next is accepted once one closes.
func TestLimitListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	l := limit(raw, 1)
	defer func() { _ = l.Close() }()

	for range 2 {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = c.Close() }()
	}

	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)

	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()

	select {
	case <-accepted:
		t.Fatal("a second connection was accepted beyond the bound")
	case <-time.After(200 * time.Millisecond):
	}

	_ = first.Close()

	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the freed slot was not reused")
	}
}
