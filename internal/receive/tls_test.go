//go:build unix

package receive

import (
	"bufio"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/testpki"
)

func tlsProfiles(t *testing.T, clientAuth string) (*testpki.CA, map[string]config.TLSProfile) {
	t.Helper()

	ca := testpki.NewCA(t, "receive test CA")
	dir := t.TempDir()
	chain, key := ca.Server(t, "mx.example.test").Write(t, dir)

	p := config.TLSProfile{MinVersion: "1.2", ClientAuth: clientAuth,
		Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}}}

	if clientAuth != "none" {
		caFile := dir + "/ca.pem"
		if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		p.ClientCAFile = caFile
	}

	return ca, map[string]config.TLSProfile{"mail": p}
}

func tlsListeners(ic *config.Instance) {
	ic.Listeners = map[string]config.Listener{
		"mx":       {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 25, MaxConnections: 10, TLSMode: "starttls", TLSProfile: "mail"},
		"required": {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, TLSMode: "starttls_required", TLSProfile: "mail"},
		"implicit": {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 465, MaxConnections: 10, TLSMode: "implicit", TLSProfile: "mail"},
	}
}

func (s *smtpClient) startTLS(ca *testpki.CA, cert *tls.Certificate) {
	s.t.Helper()

	expect(s.t, s.cmd("STARTTLS"), "220 2.0.0")
	s.upgrade(ca, cert)
}

func (s *smtpClient) upgrade(ca *testpki.CA, cert *tls.Certificate) {
	s.t.Helper()

	cfg := &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}

	tc := tls.Client(s.c, cfg)
	if err := tc.Handshake(); err != nil {
		s.t.Fatalf("handshake: %v", err)
	}

	s.c, s.r = tc, bufio.NewReader(tc)
}

func TestReceiveTLSListeners(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	addrs, st := pipelineWith(t, tlsListeners, profiles)

	// STARTTLS: the stored trace names ESMTPS and the negotiated version.
	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	c.startTLS(ca, nil)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	qid := send(t, c)

	b := readStored(t, st, qid)
	if !strings.HasPrefix(b, "Received: from client.example.test ([127.0.0.1])\r\n\tby mx.example.test with ESMTPS (TLS 1.3 TLS_") {
		t.Fatalf("trace field: %q", strings.SplitN(b, "\r\n", 3)[:2])
	}

	// starttls_required: no transaction before TLS.
	r := dial(t, addrs["required"])
	expect(t, r.cmd("EHLO client.example.test"), "250 ")
	expect(t, r.cmd("MAIL FROM:<a@example.org>"), "530 5.7.0")
	r.startTLS(ca, nil)
	expect(t, r.cmd("EHLO client.example.test"), "250 ")
	send(t, r)

	// Implicit TLS: the greeting arrives over TLS.
	nc, err := net.Dial("tcp", addrs["implicit"])
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = nc.Close() })

	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))

	i := &smtpClient{t: t, c: nc}
	i.upgrade(ca, nil)
	expect(t, i.reply(), "220 ")
	expect(t, i.cmd("EHLO client.example.test"), "250 ")
	send(t, i)
}

func TestReceiveTLSRefusesBadProfile(t *testing.T) {
	_, profiles := tlsProfiles(t, "none")
	p := profiles["mail"]
	other := testpki.NewCA(t, "other").Server(t, "x")
	_, key := other.Write(t, t.TempDir())
	p.Certificates[0].PrivateKey = config.SecretFile(key)
	profiles["mail"] = p

	ic := instance(shortDir(t))
	tlsListeners(&ic)

	_, err := buildTLS(ic.Listeners, profiles)
	if err == nil || !strings.Contains(err.Error(), "do not form a key pair") {
		t.Fatalf("mismatched key: %v", err)
	}

	p.Certificates[0].PrivateKey = config.SecretFile("/nonexistent/key.pem")

	if _, err := buildTLS(ic.Listeners, profiles); err == nil || strings.Contains(err.Error(), "nonexistent") {
		t.Fatalf("missing key: %v", err)
	}
}

func TestClientCertificateVerification(t *testing.T) {
	ca, profiles := tlsProfiles(t, "verify_if_given")
	ic := instance(shortDir(t))
	tlsListeners(&ic)

	lts, err := buildTLS(ic.Listeners, profiles)
	if err != nil {
		t.Fatal(err)
	}

	lt := lts["mx"]
	good := ca.Client(t, "client.example.test")
	foreign := testpki.NewCA(t, "foreign").Client(t, "client.example.test")

	for name, tc := range map[string]struct {
		cert *tls.Certificate
		want bool
	}{"verified": {&good.Cert, true}, "foreign": {&foreign.Cert, false}, "none": {nil, false}} {
		st := handshakeState(t, ca, lt.cfg, tc.cert)
		if got := lt.clientVerified(st); got != tc.want {
			t.Errorf("%s: verified %v", name, got)
		}
	}
}

// handshakeState runs one handshake over a pipe and returns the server's
// view.
func handshakeState(t *testing.T, ca *testpki.CA, cfg *tls.Config, cert *tls.Certificate) tls.ConnectionState {
	t.Helper()

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ccfg := &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12}
	if cert != nil {
		ccfg.Certificates = []tls.Certificate{*cert}
	}

	go func() { _ = tls.Client(b, ccfg).Handshake() }()

	s := tls.Server(a, cfg)
	if err := s.Handshake(); err != nil {
		t.Fatal(err)
	}

	return s.ConnectionState()
}

// send runs one transaction and returns the queue ID.
func send(t *testing.T, c *smtpClient) string {
	t.Helper()

	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	return strings.TrimPrefix(got, "250 2.0.0 Queued as ")
}

// TestTLSProfileEnforcement: require_and_verify refuses a missing or
// foreign client certificate in the handshake, and a TLS 1.3 profile
// refuses a TLS 1.2 client.
func TestTLSProfileEnforcement(t *testing.T) {
	ca, profiles := tlsProfiles(t, "require_and_verify")
	ic := instance(shortDir(t))
	tlsListeners(&ic)

	lts, err := buildTLS(ic.Listeners, profiles)
	if err != nil {
		t.Fatal(err)
	}

	good := ca.Client(t, "client.example.test")
	foreign := testpki.NewCA(t, "foreign").Client(t, "client.example.test")

	for name, tc := range map[string]struct {
		cert *tls.Certificate
		ok   bool
	}{"verified": {&good.Cert, true}, "foreign": {&foreign.Cert, false}, "missing": {nil, false}} {
		if err := tryHandshake(ca, lts["mx"].cfg, tc.cert, tls.VersionTLS12); (err == nil) != tc.ok {
			t.Errorf("%s: handshake error %v", name, err)
		}
	}

	_, p13 := tlsProfiles(t, "none")
	pr := p13["mail"]
	pr.MinVersion = "1.3"
	p13["mail"] = pr

	lts, err = buildTLS(ic.Listeners, p13)
	if err != nil {
		t.Fatal(err)
	}

	if err := tryHandshake(ca, lts["mx"].cfg, nil, tls.VersionTLS12); err == nil {
		t.Error("TLS 1.2 client accepted by a 1.3 profile")
	}
}

// tryHandshake runs a client handshake capped at maxVersion and returns
// the server's error.
func tryHandshake(ca *testpki.CA, cfg *tls.Config, cert *tls.Certificate, maxVersion uint16) error {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ccfg := &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
	if cert != nil {
		ccfg.Certificates = []tls.Certificate{*cert}
	}

	go func() {
		c := tls.Client(b, ccfg)
		_ = c.Handshake()
		_, _ = c.Read(make([]byte, 1)) // TLS 1.3 reports a refused certificate after the handshake
		_ = b.Close()
	}()

	s := tls.Server(a, cfg)
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))

	return s.Handshake()
}

// TestSubmissionNeedsLogin: a submission listener accepts no transaction
// before AUTH (RFC 6409 §4.3).
func TestSubmissionNeedsLogin(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners = map[string]config.Listener{
			"mx": {Protocol: "submission", Addresses: []string{"127.0.0.1"}, Port: 587, MaxConnections: 10, TLSMode: "starttls_required", TLSProfile: "mail"},
		}
	}, profiles)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	c.startTLS(ca, nil)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "530 5.7.0")
}

// TestReceiveRequireTLS (M3.4 WP-5): REQUIRETLS is offered and accepted
// only inside TLS (RFC 8689 §4.1), and the published job keeps it; a
// message without the parameter does not get it.
func TestReceiveRequireTLS(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	addrs, st := pipelineWith(t, tlsListeners, profiles)

	c := dial(t, addrs["mx"])
	if got := c.cmd("EHLO client.example.test"); strings.Contains(got, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS before TLS: %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<sender@example.org> REQUIRETLS"), "555 ")
	c.startTLS(ca, nil)

	if got := c.cmd("EHLO client.example.test"); !strings.Contains(got, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS not offered inside TLS: %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<sender@example.org> REQUIRETLS"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	if j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as "))); !j.Env.RequireTLS {
		t.Fatal("the job lost REQUIRETLS")
	}

	if j, _ := st.Job(queue.QueueID(send(t, c))); j.Env.RequireTLS {
		t.Fatal("REQUIRETLS carried into the next transaction")
	}
}
