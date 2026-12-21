package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// tlsHandler records the TLS states it was told about.
type tlsHandler struct {
	recHandler
	states []tls.ConnectionState
}

func (h *tlsHandler) TLSStarted(_ context.Context, st tls.ConnectionState) {
	h.states = append(h.states, st)
}

type tlsPeer struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	pool *x509.CertPool
}

// reply reads one complete reply and returns its lines joined by "|".
func (p *tlsPeer) reply() string {
	p.t.Helper()

	var got []string

	for {
		l, err := p.r.ReadString('\n')
		if err != nil {
			got = append(got, "ERR "+err.Error())

			return strings.Join(got, "|")
		}

		l = strings.TrimRight(l, "\r\n")
		got = append(got, l)

		if len(l) < 4 || l[3] != '-' {
			return strings.Join(got, "|")
		}
	}
}

func (p *tlsPeer) cmd(line string) string {
	p.t.Helper()

	if _, err := p.conn.Write([]byte(line + "\r\n")); err != nil {
		p.t.Fatal(err)
	}

	return p.reply()
}

// upgrade runs the client handshake on the peer's connection.
func (p *tlsPeer) upgrade() error {
	tc := tls.Client(p.conn, &tls.Config{RootCAs: p.pool, ServerName: "mx.example.test", MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		return err
	}

	p.conn = tc
	p.r = bufio.NewReader(tc)

	return nil
}

func tlsSetup(t *testing.T, mutate func(*ServerConfig)) (*tlsPeer, *tlsHandler, chan error) {
	t.Helper()

	ca, leaf := serverCert(t)

	cfg := testConfig()
	cfg.Now = time.Now
	cfg.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}

	if mutate != nil {
		mutate(&cfg)
	}

	srv, cli := net.Pipe()
	h := &tlsHandler{}
	done := make(chan error, 1)

	go func() {
		done <- cfg.Serve(context.Background(), srv, h)

		_ = srv.Close()
	}()

	t.Cleanup(func() { _ = cli.Close() })

	p := &tlsPeer{t: t, conn: cli, r: bufio.NewReader(cli), pool: ca}
	if !cfg.ImplicitTLS {
		if g := p.reply(); !strings.HasPrefix(g, "220 ") {
			t.Fatalf("greeting: %q", g)
		}
	}

	return p, h, done
}

// rehello checks the hello after STARTTLS: no STARTTLS again, and LIMITS
// is announced again (RFC 3207 §4.2, RFC 9422 §3.6).
func rehello(t *testing.T, p *tlsPeer) {
	t.Helper()

	if got := p.cmd("EHLO client.example.test"); strings.Contains(got, "STARTTLS") || !strings.Contains(got, "|250-LIMITS RCPTMAX=") {
		t.Fatalf("STARTTLS offered again or LIMITS missing: %q", got)
	}
}

func TestStartTLSResetsSession(t *testing.T) {
	p, h, done := tlsSetup(t, nil)

	if got := p.cmd("EHLO client.example.test"); !strings.Contains(got, "250-ENHANCEDSTATUSCODES|250 STARTTLS") {
		t.Fatalf("EHLO before TLS: %q", got)
	}

	if got := p.cmd("STARTTLS"); got != "220 2.0.0 Ready to start TLS" {
		t.Fatalf("STARTTLS: %q", got)
	}

	if err := p.upgrade(); err != nil {
		t.Fatal(err)
	}

	// The hello learned before TLS is gone (RFC 3207 §4.2).
	if got := p.cmd("MAIL FROM:<a@example.test>"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("MAIL without a new EHLO: %q", got)
	}

	rehello(t, p)

	if got := p.cmd("STARTTLS"); !strings.HasPrefix(got, "502 5.5.1") {
		t.Fatalf("second STARTTLS: %q", got)
	}

	for _, c := range []string{"MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "DATA"} {
		if got := p.cmd(c); got[0] != '2' && got[0] != '3' {
			t.Fatalf("%s: %q", c, got)
		}
	}

	if got := p.cmd("hello\r\n."); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("end of data: %q", got)
	}

	if got := p.cmd("QUIT"); !strings.HasPrefix(got, "221 ") {
		t.Fatalf("QUIT: %q", got)
	}

	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}

	if len(h.states) != 1 || !h.states[0].HandshakeComplete {
		t.Fatalf("TLS states: %d", len(h.states))
	}
}

func TestStartTLSPipelinedInputIsNeverRun(t *testing.T) {
	p, h, done := tlsSetup(t, nil)

	p.cmd("EHLO client.example.test")

	if _, err := p.conn.Write([]byte("STARTTLS\r\nMAIL FROM:<a@example.test>\r\n")); err != nil {
		t.Fatal(err)
	}

	if got := p.reply(); !strings.HasPrefix(got, "421 ") {
		t.Fatalf("reply: %q", got)
	}

	if err := <-done; !errors.Is(err, ErrPipelinedTLS) {
		t.Fatalf("Serve: %v", err)
	}

	for _, c := range h.calls {
		if strings.HasPrefix(c, "MAIL") {
			t.Fatalf("plaintext command executed: %v", h.calls)
		}
	}
}

func TestStartTLSSequence(t *testing.T) {
	p, _, _ := tlsSetup(t, nil)

	if got := p.cmd("STARTTLS"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("STARTTLS before EHLO: %q", got)
	}

	p.cmd("HELO client.example.test")

	if got := p.cmd("STARTTLS"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("STARTTLS after HELO: %q", got)
	}

	p.cmd("EHLO client.example.test")
	p.cmd("MAIL FROM:<a@example.test>")

	if got := p.cmd("STARTTLS"); !strings.HasPrefix(got, "503 5.5.1") {
		t.Fatalf("STARTTLS in a transaction: %q", got)
	}

	if got := p.cmd("STARTTLS now"); !strings.HasPrefix(got, "501 ") {
		t.Fatalf("STARTTLS with an argument: %q", got)
	}
}

func TestTLSRequired(t *testing.T) {
	p, _, _ := tlsSetup(t, func(c *ServerConfig) { c.TLSRequired = true })

	p.cmd("EHLO client.example.test")

	for _, c := range []string{"MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "DATA", "AUTH PLAIN", "RSET", "VRFY x", "HELP"} {
		if got := p.cmd(c); got != "530 5.7.0 Must issue a STARTTLS command first" {
			t.Fatalf("%s before TLS: %q", c, got)
		}
	}

	for _, c := range []string{"NOOP"} {
		if got := p.cmd(c); got[0] != '2' {
			t.Fatalf("%s before TLS: %q", c, got)
		}
	}

	p.cmd("STARTTLS")

	if err := p.upgrade(); err != nil {
		t.Fatal(err)
	}

	p.cmd("EHLO client.example.test")

	if got := p.cmd("MAIL FROM:<a@example.test>"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("MAIL after TLS: %q", got)
	}
}

func TestImplicitTLS(t *testing.T) {
	p, h, done := tlsSetup(t, func(c *ServerConfig) { c.ImplicitTLS = true })

	if err := p.upgrade(); err != nil {
		t.Fatal(err)
	}

	if g := p.reply(); !strings.HasPrefix(g, "220 mx.example.test") {
		t.Fatalf("greeting: %q", g)
	}

	if got := p.cmd("EHLO client.example.test"); strings.Contains(got, "STARTTLS") {
		t.Fatalf("STARTTLS offered under implicit TLS: %q", got)
	}

	p.cmd("QUIT")

	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}

	if len(h.states) != 1 {
		t.Fatalf("TLS states: %d", len(h.states))
	}
}

func TestHandshakeFailure(t *testing.T) {
	p, _, done := tlsSetup(t, func(c *ServerConfig) { c.ImplicitTLS = true })

	go func() { _, _ = p.conn.Write([]byte("EHLO plaintext.example.test\r\n")) }()

	if err := <-done; !errors.Is(err, ErrHandshake) {
		t.Fatalf("Serve: %v", err)
	}
}

func TestTLSConfigPanics(t *testing.T) {
	for name, c := range map[string]ServerConfig{
		"implicit without TLS": {Hostname: "h", MaxMessageBytes: 1, ImplicitTLS: true},
		"required without TLS": {Hostname: "h", MaxMessageBytes: 1, TLSRequired: true},
		"LMTP with TLS":        {Hostname: "h", MaxMessageBytes: 1, LMTP: true, TLS: &tls.Config{MinVersion: tls.VersionTLS12}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()

			_ = c.withDefaults()
		}()
	}
}

type panicTLSHandler struct{ recHandler }

func (h *panicTLSHandler) TLSStarted(context.Context, tls.ConnectionState) { panic("boom") }

// TestTLSStartedPanicCloses: a handler that failed to take the TLS state
// must not serve further commands.
func TestTLSStartedPanicCloses(t *testing.T) {
	ca, leaf := serverCert(t)
	cfg := testConfig()
	cfg.Now = time.Now
	cfg.ImplicitTLS = true
	cfg.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}

	srv, cli := net.Pipe()
	defer cli.Close()

	done := make(chan error, 1)

	go func() { done <- cfg.Serve(context.Background(), srv, &panicTLSHandler{}) }()

	p := &tlsPeer{t: t, conn: cli, r: bufio.NewReader(cli), pool: ca}
	if err := p.upgrade(); err != nil {
		t.Fatal(err)
	}

	if g := p.reply(); !strings.HasPrefix(g, "421 ") {
		t.Fatalf("reply: %q", g)
	}

	if err := <-done; !errors.Is(err, ErrHandlerPanic) {
		t.Fatalf("Serve: %v", err)
	}
}

// TestHandshakeTimeout: a silent client on an implicit-TLS listener is
// dropped after the handshake bound.
func TestHandshakeTimeout(t *testing.T) {
	_, _, done := tlsSetup(t, func(c *ServerConfig) {
		c.ImplicitTLS = true
		c.CommandTimeout = 100 * time.Millisecond
	})

	select {
	case err := <-done:
		if !errors.Is(err, ErrHandshake) || !errors.Is(err, ErrSessionTimeout) {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handshake not bounded")
	}
}
