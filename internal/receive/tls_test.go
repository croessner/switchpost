//go:build unix

package receive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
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

	return handshake(t, ca, cfg, cert, false)
}

// handshake is handshakeState that may also return a failed handshake.
func handshake(t *testing.T, ca *testpki.CA, cfg *tls.Config, cert *tls.Certificate, allowFail bool) tls.ConnectionState {
	t.Helper()

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ccfg := &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12}
	if cert != nil {
		// Sent even when the server names other CAs, as many SMTP clients do.
		ccfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}

	go func() {
		c := tls.Client(b, ccfg)
		if c.Handshake() == nil {
			_, _ = io.Copy(io.Discard, c) // reads a late alert so the server never blocks
		}
	}()

	s := tls.Server(a, cfg)
	if err := s.Handshake(); err != nil && !allowFail {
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
// message without the parameter does not get it. A listener with
// smtpd.offer_requiretls off neither offers nor accepts it.
func TestReceiveRequireTLS(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		tlsListeners(ic)

		l := ic.Listeners["mx"]
		l.OfferRequireTLS = true
		ic.Listeners["mx"] = l
	}, profiles)

	off := dial(t, addrs["required"])
	expect(t, off.cmd("EHLO client.example.test"), "250")
	off.startTLS(ca, nil)

	if got := off.cmd("EHLO client.example.test"); strings.Contains(got, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS offered with offer_requiretls off: %q", got)
	}

	expect(t, off.cmd("MAIL FROM:<sender@example.org> REQUIRETLS"), "555 ")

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

// TestClientCertificateRevocation: tls.client_crl_file revokes a client
// certificate (it neither verifies nor keeps its fingerprint), an expired
// CRL fails closed, a renewed file applies without a restart, a
// certificate outside the CA keeps its fingerprint, and require_and_verify
// ends the handshake of a revoked one.
func TestClientCertificateRevocation(t *testing.T) {
	ca, profiles := tlsProfiles(t, "verify_if_given")
	good, bad := ca.Client(t, "good.example.test"), ca.Client(t, "bad.example.test")
	foreign := testpki.NewCA(t, "foreign").Client(t, "foreign.example.test")

	crlFile := t.TempDir() + "/crl.pem"
	write := func(b []byte) {
		if err := os.WriteFile(crlFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A CA and CRL bundle, as Postfix deployments keep it.
	write(append(append([]byte{}, ca.PEM...), ca.CRL(t, time.Now().Add(time.Hour), bad)...))

	p := profiles["mail"]
	p.ClientCRLFile = crlFile
	profiles["mail"] = p

	ic := instance(shortDir(t))
	tlsListeners(&ic)

	lts, err := buildTLS(ic.Listeners, profiles)
	if err != nil {
		t.Fatal(err)
	}

	lt := lts["mx"]
	clock := time.Now()
	lt.crl.now = func() time.Time { return clock }

	var logged bytes.Buffer

	lt.crl.log = slog.New(slog.NewTextHandler(&logged, nil))

	check := func(name string, cert testpki.Leaf, verified, withFP bool) {
		t.Helper()

		v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, &cert.Cert))
		if v != verified || (fp == certFingerprint(cert.Cert.Certificate[0])) != withFP {
			t.Errorf("%s: verified %v, fingerprint %q", name, v, fp)
		}
	}

	check("good", good, true, true)
	check("revoked", bad, false, false)
	check("foreign", foreign, false, true)

	// An expired CRL fails closed for its issuer.
	clock = clock.Add(2 * time.Hour)

	check("good under an expired CRL", good, false, false)

	// A renewed file applies after the recheck interval.
	write(ca.CRL(t, time.Now().Add(48*time.Hour)))

	future := time.Now().Add(3 * time.Hour)
	if err := os.Chtimes(crlFile, future, future); err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(crlRecheck)

	check("bad after the renewal", bad, true, true)

	// A renewal that does not parse keeps the last good lists.
	write([]byte("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"))

	later := future.Add(time.Hour)
	if err := os.Chtimes(crlFile, later, later); err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(crlRecheck)

	check("bad after a broken renewal", bad, true, true)

	clock = clock.Add(crlRecheck) // the same broken file: no second warning

	check("bad after a broken renewal, again", bad, true, true)

	if n := strings.Count(logged.String(), "client CRL renewal refused"); n != 1 {
		t.Errorf("%d warnings: %s", n, logged.String())
	}

	// require_and_verify refuses a revoked certificate in the handshake.
	write(ca.CRL(t, time.Now().Add(time.Hour), bad))

	p.ClientAuth = "require_and_verify"
	profiles["mail"] = p

	strict, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	if st := handshake(t, ca, strict.cfg, &bad.Cert, true); st.HandshakeComplete {
		t.Error("revoked certificate passed require_and_verify")
	}

	if st := handshakeState(t, ca, strict.cfg, &good.Cert); !st.HandshakeComplete {
		t.Error("valid certificate refused")
	}

	// A file without a CRL does not load.
	write(ca.PEM)

	if _, err := serverTLS(p); err == nil || !strings.Contains(err.Error(), "no CRL") {
		t.Errorf("no CRL: %v", err)
	}
}

// TestClientCertificateRequest: tls.client_auth request asks for any
// certificate and reports only its fingerprint.
func TestClientCertificateRequest(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	p := profiles["mail"]
	p.ClientAuth = "request"

	lt, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	self := testpki.NewCA(t, "self").Client(t, "client.example.test")

	v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, &self.Cert))
	if v || fp != certFingerprint(self.Cert.Certificate[0]) {
		t.Errorf("request: verified %v, fingerprint %q", v, fp)
	}

	if v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, nil)); v || fp != "" {
		t.Errorf("no certificate: %v %q", v, fp)
	}
}

// TestClientCertificateRules: smtpd.tls_client_fingerprint_in permits
// relay and scopes RCPT rules by the session's certificate, with or
// without colons in any case; without a certificate nothing matches.
func TestClientCertificateRules(t *testing.T) {
	fp := certFingerprint([]byte("client certificate"))

	var colons []string
	for i := 0; i < len(fp); i += 2 {
		colons = append(colons, strings.ToUpper(fp[i:i+2]))
	}

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.RelayDefault = "reject"
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{ClientCerts: []string{strings.Join(colons, ":")}}, Action: "permit"}}
		ic.RcptDefault = "permit"
		ic.RcptRules = []config.RcptRule{
			{ID: "pinned", Mode: "enforce", When: config.RcptCondition{ClientCerts: []string{fp}}, Action: "permit"},
			{ID: "rest", Mode: "enforce", Action: "defer"},
		}
	})

	ctx := context.Background()
	with := sessionFacts{listener: "mx", certFP: fp}
	other := sessionFacts{listener: "mx", certFP: certFingerprint([]byte("other"))}

	if _, _, ok := r.relay(ctx, with, destExternal, "x@example.net", false); !ok {
		t.Error("pinned certificate may not relay")
	}

	for name, f := range map[string]sessionFacts{"other": other, "none": {listener: "mx"}} {
		if _, _, ok := r.relay(ctx, f, destExternal, "x@example.net", false); ok {
			t.Errorf("%s certificate relays", name)
		}

		if rp := r.rcpt(ctx, f, "a@example.test", "a@example.test", true, false); rp.Code/100 != 4 {
			t.Errorf("%s certificate at RCPT: %+v", name, rp)
		}
	}

	if rp := r.rcpt(ctx, with, "a@example.test", "a@example.test", true, false); rp.Code != 0 {
		t.Errorf("pinned certificate at RCPT: %+v", rp)
	}
}

// TestClientCertificateXClient: after XCLIENT the certificate belongs
// to the intermediary, so no fingerprint rule matches the named client.
func TestClientCertificateXClient(t *testing.T) {
	r, _ := testRules(t, nil)
	s := newSession(&Policy{Rules: r}, "127.0.0.1", false)
	s.certFP = certFingerprint([]byte("intermediary"))

	if rp := s.XClient(context.Background(), smtp.XClient{Attrs: map[string]string{"ADDR": "198.51.100.7"}}); rp.Code != 0 && rp.Code/100 != 2 {
		t.Fatalf("XCLIENT: %+v", rp)
	}

	if s.certFP != "" || s.facts().certFP != "" {
		t.Errorf("fingerprint kept: %q", s.certFP)
	}
}

// TestClientCertificateRelay: over the wire, a pinned certificate on a
// request listener permits relay; the same session without it does not.
func TestClientCertificateRelay(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	p := profiles["mail"]
	p.ClientAuth = "request"
	profiles["mail"] = p

	client := testpki.NewCA(t, "self").Client(t, "client.example.test")
	fp := certFingerprint(client.Cert.Certificate[0])

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		tlsListeners(ic)
		ic.RelayDefault = "reject"
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{ClientCerts: []string{fp}}, Action: "permit"}}
	}, profiles)

	for name, cert := range map[string]*tls.Certificate{"pinned": &client.Cert, "none": nil} {
		c := dial(t, addrs["mx"])
		c.ehlo()
		c.startTLS(ca, cert)
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

		// Past the relay check this instance has no route; that is enough.
		got := c.cmd("RCPT TO:<x@example.net>")
		if denied := strings.Contains(got, "Relaying denied"); denied != (cert == nil) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestClientCertificateSubmission: on a submission listener a relay
// permit for the client's certificate stands in for the login, like
// Postfix permit_tls_clientcerts; another certificate, none, or a permit
// kept to another listener still needs AUTH (RFC 6409 §4.3).
func TestClientCertificateSubmission(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	p := profiles["mail"]
	p.ClientAuth = "request"
	profiles["mail"] = p

	self := testpki.NewCA(t, "self")
	client, other := self.Client(t, "client.example.test"), self.Client(t, "other.example.test")
	fp := certFingerprint(client.Cert.Certificate[0])
	certPermit := config.RelayRule{When: config.RelayCondition{ClientCerts: []string{fp}}, Action: "permit"}

	for _, tc := range []struct {
		name   string
		rules  []config.RelayRule
		cert   *tls.Certificate
		waived bool
	}{
		{"pinned", []config.RelayRule{certPermit}, &client.Cert, true},
		{"other", []config.RelayRule{certPermit}, &other.Cert, false},
		{"none", []config.RelayRule{certPermit}, nil, false},
		{"elsewhere", []config.RelayRule{{When: config.RelayCondition{Listeners: []string{"mx"}, ClientCerts: []string{fp}}, Action: "permit"}}, &client.Cert, false},
		// A permit by address names no certificate: still a login.
		{"address", []config.RelayRule{{When: config.RelayCondition{ClientIPs: []string{"127.0.0.0/8"}}, Action: "permit"}}, &client.Cert, false},
		// A permit for served domains does not decide external
		// recipients; an earlier refusal that does shadows the permit.
		{"after final", []config.RelayRule{{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "permit"}, certPermit}, &client.Cert, true},
		{"shadowed", []config.RelayRule{{When: config.RelayCondition{ClientIPs: []string{"127.0.0.0/8"}}, Action: "reject"}, certPermit}, &client.Cert, false},
	} {
		addrs, _ := pipelineWith(t, func(ic *config.Instance) {
			tlsListeners(ic)
			ic.Listeners["sub"] = config.Listener{Protocol: "submission", Addresses: []string{"127.0.0.1"}, Port: 587, MaxConnections: 10, TLSMode: "starttls_required", TLSProfile: "mail"}
			ic.RelayDefault = "reject"
			ic.RelayRules = tc.rules
		}, profiles)

		c := dial(t, addrs["sub"])
		c.ehlo()
		c.startTLS(ca, tc.cert)
		c.ehlo()

		got := c.cmd("MAIL FROM:<sender@example.org>")
		if !tc.waived {
			if !strings.HasPrefix(got, "530 5.7.0") {
				t.Errorf("%s: %q", tc.name, got)
			}

			continue
		}

		expect(t, got, "250 ")

		if got := c.cmd("RCPT TO:<x@example.net>"); strings.Contains(got, "Relaying denied") {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

// TestClientCertificateWaiverReload: the transaction checks the waiver
// again with the generation MAIL pins, so a reload that drops the
// certificate permit after LoginWaived still ends in 530.
func TestClientCertificateWaiverReload(t *testing.T) {
	fp := certFingerprint([]byte("client certificate"))

	for _, permit := range []bool{true, false} {
		r, _ := testRules(t, func(ic *config.Instance) {
			ic.RelayDefault = "reject"
			if permit {
				ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{ClientCerts: []string{fp}}, Action: "permit"}}
			}
		})

		s := newSession(&Policy{Rules: r}, "127.0.0.1", false)
		s.ingress, s.certFP = "submission", fp

		got := s.Mail(context.Background(), smtp.MailFrom{Path: smtp.Path{Local: "a", Domain: "example.org"}})
		if (got.Code == 530) == permit || s.LoginWaived(context.Background()) != permit {
			t.Errorf("permit %v: %+v", permit, got)
		}
	}

	// A session pinned to an old generation asks the active one, so a
	// permit added by a reload takes effect before its first MAIL.
	mk := func(id uint64, permit bool) *generation {
		r, _ := testRules(t, func(ic *config.Instance) {
			ic.RelayDefault = "reject"
			if permit {
				ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{ClientCerts: []string{fp}}, Action: "permit"}}
			}
		})

		return &generation{id: id, lk: &lookups{}, p: &Policy{Rules: r}, cfg: config.Instance{Listeners: map[string]config.Listener{"sub": {}}}}
	}

	g := &gens{cur: mk(1, false)}
	s := newSession(g.cur.p, "127.0.0.1", false)
	s.gens, s.listener, s.ingress, s.certFP = g, "sub", "submission", fp

	if s.LoginWaived(context.Background()) {
		t.Error("waived without a permit")
	}

	g.swap(mk(2, true))

	if !s.LoginWaived(context.Background()) {
		t.Error("the reloaded permit is not seen")
	}

	// A reload that drops the permit after the waiver, while the session
	// is still pinned to the permitting generation by an earlier
	// transaction: MAIL pins the new generation and refuses.
	s.pinTransaction()
	g.swap(mk(3, false))

	if got := s.Mail(context.Background(), smtp.MailFrom{Path: smtp.Path{Local: "a", Domain: "example.org"}}); got.Code != 530 {
		t.Errorf("MAIL after the permit was dropped: %+v", got)
	}

	s.releaseTransaction()
	g.stop()
}

// TestClientCertificateCRLChecks: a CRL must be signed by the client CA
// and decode completely, or the file is refused and a renewal keeps the
// last lists; a CRL not yet current fails closed; and a certificate
// naming the CRL's issuer that does not chain keeps no fingerprint.
func TestClientCertificateCRLChecks(t *testing.T) {
	ca, profiles := tlsProfiles(t, "verify_if_given")
	good := ca.Client(t, "good.example.test")
	// Same issuer name as the client CA, other key: it cannot chain.
	impostor := testpki.NewCA(t, "receive test CA")
	fake := impostor.Client(t, "fake.example.test")

	crlFile := t.TempDir() + "/crl.pem"
	write := func(b []byte) {
		if err := os.WriteFile(crlFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	valid := ca.CRL(t, time.Now().Add(time.Hour))

	p := profiles["mail"]
	p.ClientCRLFile = crlFile
	profiles["mail"] = p

	for name, data := range map[string][]byte{
		"foreign signature": impostor.CRL(t, time.Now().Add(time.Hour)),
		"truncated block":   append(append([]byte{}, valid...), []byte("-----BEGIN X509 CRL-----\nAAAA")...),
		"bad base64":        append(append([]byte{}, valid...), []byte("-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n")...),
	} {
		write(data)

		if _, err := serverTLS(p); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}

	if err := checkCRL(&x509.RevocationList{}, nil); err == nil || !strings.Contains(err.Error(), "next update") {
		t.Errorf("CRL without next update: %v", err)
	}

	// Text around the blocks, as openssl -text writes it, is allowed.
	write(append(append([]byte("Certificate Revocation List (CRL):\n"), valid...), "trailing text\n"...))

	lt, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	clock := time.Now()
	lt.crl.now = func() time.Time { return clock }

	if v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, &good.Cert)); !v || fp == "" {
		t.Errorf("good: %v %q", v, fp)
	}

	if v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, &fake.Cert)); v || fp != "" {
		t.Errorf("unchainable certificate of a covered issuer: %v %q", v, fp)
	}

	// A renewal signed by another key keeps the last good lists.
	write(impostor.CRL(t, time.Now().Add(time.Hour), good))

	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(crlFile, future, future); err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(crlRecheck)

	if v, _ := lt.clientCert(handshakeState(t, ca, lt.cfg, &good.Cert)); !v {
		t.Error("forged renewal applied")
	}

	// A CRL issued after the clock's present fails closed.
	clock = time.Now().Add(-3 * time.Hour)

	if v, fp := lt.clientCert(handshakeState(t, ca, lt.cfg, &good.Cert)); v || fp != "" {
		t.Errorf("CRL not yet current: %v %q", v, fp)
	}
}

// TestClientCertificateXClientTLS: XCLIENT before STARTTLS keeps the
// fingerprint suppressed, since the handshake is the intermediary's.
func TestClientCertificateXClientTLS(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	p := profiles["mail"]
	p.ClientAuth = "request"

	lt, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	client := testpki.NewCA(t, "self").Client(t, "client.example.test")
	r, _ := testRules(t, nil)
	s := newSession(&Policy{Rules: r}, "127.0.0.1", false)
	s.tlsInfo, s.delegated = lt, true

	s.TLSStarted(context.Background(), handshakeState(t, ca, lt.cfg, &client.Cert))

	if s.certFP != "" {
		t.Errorf("fingerprint after XCLIENT then STARTTLS: %q", s.certFP)
	}
}

// TestClientCertificateCRLRollover: during a CA key rollover two CA
// certificates share a name and each signs CRLs; every CRL of the name
// applies to the certificates of both keys. A renewal whose second CRL
// lost a delimiter hyphen keeps the last lists.
func TestClientCertificateCRLRollover(t *testing.T) {
	old, profiles := tlsProfiles(t, "verify_if_given")
	next := testpki.NewCA(t, "receive test CA") // same name, new key
	a, b := old.Client(t, "a.example.test"), next.Client(t, "b.example.test")
	revoked := next.Client(t, "revoked.example.test")

	dir := t.TempDir()
	caFile, crlFile := dir+"/ca.pem", dir+"/crl.pem"
	write := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(caFile, append(append([]byte{}, old.PEM...), next.PEM...))

	oldCRL, nextCRL := old.CRL(t, time.Now().Add(time.Hour)), next.CRL(t, time.Now().Add(time.Hour), revoked)
	write(crlFile, append(append([]byte{}, oldCRL...), nextCRL...))

	p := profiles["mail"]
	p.ClientCAFile, p.ClientCRLFile = caFile, crlFile

	lt, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	clock := time.Now()
	lt.crl.now = func() time.Time { return clock }

	for name, tc := range map[string]struct {
		cert testpki.Leaf
		ok   bool
	}{"old key": {a, true}, "new key": {b, true}, "revoked by the new key": {revoked, false}} {
		if v, _ := lt.clientCert(handshakeState(t, old, lt.cfg, &tc.cert.Cert)); v != tc.ok {
			t.Errorf("%s: verified %v", name, v)
		}
	}

	// A second issuer by another name: its CRL revokes one certificate.
	// A renewal whose second CRL lost a delimiter hyphen (pem.Decode
	// skips it) is refused, so that revocation stays.
	partner := testpki.NewCA(t, "partner CA")
	gone := partner.Client(t, "gone.example.test")
	partnerCRL := partner.CRL(t, time.Now().Add(time.Hour), gone)

	write(caFile, append(append([]byte{}, old.PEM...), partner.PEM...))
	write(crlFile, append(append([]byte{}, oldCRL...), partnerCRL...))

	two, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	clock = time.Now()
	two.crl.now = func() time.Time { return clock }

	if v, _ := two.clientCert(handshakeState(t, old, two.cfg, &gone.Cert)); v {
		t.Fatal("revoked partner certificate verified")
	}

	for i, damaged := range [][]byte{
		bytes.Replace(partnerCRL, []byte("-----BEGIN X509 CRL-----"), []byte("-----BEGIN X509 CRL----"), 1),
		append([]byte("\ufeff"), partnerCRL...), // a byte order mark from a concatenated file
		bytes.Replace(partnerCRL, []byte("-----BEGIN X509 CRL-----"), []byte("--BEGIN X509 CRL-----"), 1),
		bytes.Replace(partnerCRL, []byte("-----BEGIN X509 CRL-----"), []byte("BEGIN X509 CRL"), 1),
		bytes.Replace(partnerCRL, []byte("-----BEGIN X509 CRL-----\n"), []byte("-----BEGIN X509 CRL\n"), 1),
		[]byte("-----BEGIN X509 CRL"), // truncated
		bytes.ReplaceAll(partnerCRL, []byte("X509 CRL"), []byte("X509  CRL")),
		append([]byte("# Format - BEGIN X509 CRL\n"), partnerCRL...), // an annotation naming the label
	} {
		write(crlFile, append(append([]byte{}, old.CRL(t, time.Now().Add(time.Hour))...), damaged...))

		future := time.Now().Add(time.Duration(i+1) * time.Hour)
		if err := os.Chtimes(crlFile, future, future); err != nil {
			t.Fatal(err)
		}

		clock = clock.Add(crlRecheck)

		if v, _ := two.clientCert(handshakeState(t, old, two.cfg, &gone.Cert)); v {
			t.Errorf("damaged renewal %d dropped the partner CRL", i)
		}
	}

	write(caFile, append(append([]byte{}, old.PEM...), next.PEM...))

	// Revocation is by issuer name and serial: a CRL of the new key
	// revokes a certificate of the old key, and the old key's CRL covers
	// the new key's certificates. An annotated bundle naming the marker in
	// its text still loads.
	write(crlFile, append(append([]byte("Next revocation list, renewed hourly.\n# issuer: partner CA\n"), oldCRL...), next.CRL(t, time.Now().Add(time.Hour), a)...))

	cross, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	if v, fp := cross.clientCert(handshakeState(t, old, cross.cfg, &a.Cert)); v || fp != "" {
		t.Errorf("old key's certificate revoked by the new key: %v %q", v, fp)
	}

	write(crlFile, oldCRL)

	only, err := serverTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	if v, _ := only.clientCert(handshakeState(t, old, only.cfg, &b.Cert)); !v {
		t.Error("new key's certificate refused under the old key's CRL")
	}
}
