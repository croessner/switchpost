package receive

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
)

// fakePaths answer by user name or token and record the calls.
type fakePaths struct {
	mu     sync.Mutex
	users  map[string]nauthilus.Verdict // username or token → verdict
	facts  []nauthilus.Facts
	tokens []string
	calls  int
}

func (f *fakePaths) verdict(key string) nauthilus.Verdict {
	f.calls++
	if v, ok := f.users[key]; ok {
		return v
	}

	return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseRefused}
}

type fakePassword struct{ *fakePaths }

func (p fakePassword) Check(_ context.Context, username, _ string, f nauthilus.Facts) nauthilus.Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.facts = append(p.facts, f)

	return p.verdict(username)
}

// Lookup answers from the same map under "lookup:" + username, as
// Nauthilus resolves an identity without a password.
func (p fakePassword) Lookup(_ context.Context, username string, f nauthilus.Facts) nauthilus.Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.facts = append(p.facts, f)

	return p.verdict("lookup:" + username)
}

type fakeToken struct{ *fakePaths }

func (p fakeToken) Check(_ context.Context, token, authzid string) nauthilus.Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.tokens = append(p.tokens, token+"|"+authzid)

	return p.verdict(token)
}

func (f *fakePaths) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

const marker = "SECRET-MARK-7f3a"

func plain(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
}

// authPipeline runs the pipeline with an implicit-TLS submission listener
// "s465" (PLAIN only), a STARTTLS-required one "s587" (all four) and the
// MX listener, with fake Nauthilus paths. Logs go to the returned buffer.
func authPipeline(t *testing.T, clientAuth string, mutate func(*config.Instance)) (map[string]string, *testpki.CA, *fakePaths, *bytes.Buffer) {
	t.Helper()

	addrs, ca, f, logs, _ := authPipelineStore(t, clientAuth, mutate)

	return addrs, ca, f, logs
}

// authPipelineStore is authPipeline that also returns the store.
func authPipelineStore(t *testing.T, clientAuth string, mutate func(*config.Instance)) (map[string]string, *testpki.CA, *fakePaths, *bytes.Buffer, *filestore.Store) {
	t.Helper()

	ca, profiles := tlsProfiles(t, clientAuth)
	f := &fakePaths{users: map[string]nauthilus.Verdict{
		"anna@example.test":         {Result: nauthilus.OK, Account: "u-anna", Cause: nauthilus.CauseOK},
		"ben@example.test":          {Result: nauthilus.Unavailable, Cause: nauthilus.CauseTimeout},
		"tok-anna":                  {Result: nauthilus.OK, Account: "u-anna", Cause: nauthilus.CauseOK},
		"relay@example.test":        {Result: nauthilus.OK, Account: "svc-relay", Cause: nauthilus.CauseOK},
		"lookup:anna@example.test":  {Result: nauthilus.OK, Account: "u-anna", Cause: nauthilus.CauseOK},
		"lookup:ben@example.test":   {Result: nauthilus.Unavailable, Cause: nauthilus.CauseTimeout},
		"lookup:other@example.test": {Result: nauthilus.OK, Account: "svc-other", Cause: nauthilus.CauseOK},
		"lookup:anna@example.org":   {Result: nauthilus.OK, Account: "u-anna-org", Cause: nauthilus.CauseOK},
	}}

	var logs bytes.Buffer

	var mu sync.Mutex

	logLocks.Store(&logs, &mu)

	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &mu}, &slog.HandlerOptions{Level: slog.LevelDebug}))

	addrs, st := pipelineOpts(t, func(ic *config.Instance) {
		ic.Listeners = map[string]config.Listener{
			"mx":   {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 25, MaxConnections: 10},
			"s465": {Protocol: "submission", Addresses: []string{"127.0.0.1"}, Port: 465, MaxConnections: 10, TLSMode: "implicit", TLSProfile: "mail", AuthMechanisms: []string{"PLAIN"}},
			"s587": {Protocol: "submission", Addresses: []string{"127.0.0.1"}, Port: 587, MaxConnections: 10, TLSMode: "starttls_required", TLSProfile: "mail",
				AuthMechanisms: []string{"OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"}},
		}
		ic.Authentication = config.Authentication{Provider: "nauthilus", ProfileRef: "auth", Timeout: config.Duration(time.Second), MaxAttempts: 3}

		if mutate != nil {
			mutate(ic)
		}
	}, func(o *RoleOptions) {
		o.TLS, o.Log = profiles, log
		o.Nauthilus = map[string]config.NauthilusProfile{"auth": {}}
		// The served domain's route counts as an srsmail return route
		// here, so a job shows the routes receive names (M6.1).
		o.Routes = map[string]config.Route{"srs-out": {Transport: "srsmail", SRSMail: config.SRSMailRoute{Mode: "redirect", MarkerField: "X-Sieve-Redirected-From"}},
			"mailbox": {Transport: "srsmail", SRSMail: config.SRSMailRoute{Mode: "return"}}}
		o.authHook = func(a *authService) { a.password, a.token = fakePassword{f}, fakeToken{f} }
	})

	return addrs, ca, f, &logs, st
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.w.Write(p)
}

// ehlo sends EHLO and returns every reply line.
func (s *smtpClient) ehlo() string {
	s.t.Helper()

	if _, err := s.c.Write([]byte("EHLO client.example.test\r\n")); err != nil {
		s.t.Fatal(err)
	}

	var b strings.Builder

	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			s.t.Fatalf("EHLO: %v", err)
		}

		b.WriteString(line)

		if len(line) < 4 || line[3] != '-' {
			return b.String()
		}
	}
}

// dialTLS connects to an implicit-TLS listener and reads the greeting.
func dialTLS(t *testing.T, addr string, ca *testpki.CA) *smtpClient {
	t.Helper()

	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = nc.Close() })

	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))

	c := &smtpClient{t: t, c: nc}
	c.upgrade(ca, nil)
	expect(t, c.reply(), "220 ")

	return c
}

func TestSubmissionAuthentication(t *testing.T) {
	addrs, ca, f, logs := authPipeline(t, "none", nil)

	// 587: nothing offered before TLS; AUTH before TLS is 530.
	c := dial(t, addrs["s587"])
	if r := c.ehlo(); strings.Contains(r, "AUTH") {
		t.Fatalf("AUTH offered before TLS: %q", r)
	}

	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "530 5.7.0")
	c.startTLS(ca, nil)

	if r := c.ehlo(); !strings.Contains(r, "250 AUTH OAUTHBEARER XOAUTH2 PLAIN LOGIN\r\n") {
		t.Fatalf("EHLO after TLS: %q", r)
	}

	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "530 5.7.0")
	expect(t, c.cmd("AUTH PLAIN "+plain("nobody@example.test", marker)), "535 5.7.8")
	expect(t, c.cmd("AUTH PLAIN "+plain("ben@example.test", marker)), "454 4.7.0")
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "503 5.5.1")
	expect(t, c.cmd("RSET"), "250")
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250")
	expect(t, c.cmd("RCPT TO:<rcpt@example.test>"), "250")
	expect(t, c.cmd("QUIT"), "221")

	// 465: implicit TLS, PLAIN only; LOGIN is never checked.
	before := f.count()
	d := dialTLS(t, addrs["s465"], ca)

	if r := d.ehlo(); !strings.Contains(r, "250 AUTH PLAIN\r\n") {
		t.Fatalf("EHLO on 465: %q", r)
	}

	expect(t, d.cmd("AUTH LOGIN"), "504 5.5.4")
	expect(t, d.cmd("AUTH XOAUTH2 "+base64.StdEncoding.EncodeToString([]byte("user=a\x01auth=Bearer tok-anna\x01\x01"))), "504 5.5.4")

	if f.count() != before {
		t.Fatalf("hidden mechanism reached Nauthilus")
	}

	// The MX listener offers no AUTH at all.
	m := dial(t, addrs["mx"])
	if r := m.ehlo(); strings.Contains(r, "AUTH") {
		t.Fatalf("AUTH on the MX: %q", r)
	}

	expect(t, m.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "502")

	checkFactsAndLogs(t, f, logs)
}

// checkFactsAndLogs checks the last password check's facts and that the
// log holds outcomes but no credential or user name.
func checkFactsAndLogs(t *testing.T, f *fakePaths, logs *bytes.Buffer) {
	t.Helper()

	f.mu.Lock()
	facts := f.facts[len(f.facts)-1]
	f.mu.Unlock()

	if facts.Method != "plain" || facts.Attempt != 3 || facts.SessionID == "" || facts.ClientIP != "127.0.0.1" || facts.LocalIP != "127.0.0.1" ||
		facts.TLSProtocol != "TLSv1.3" || facts.ClientVerify != "NONE" || facts.TLSCipher == "" {
		t.Fatalf("facts: %+v", facts)
	}

	waitLog(t, logs, "authentication succeeded")

	out := logs.String()

	logins := linesWith(out, "authentication")

	for in, bad := range map[string]string{
		marker: out, "anna@example.test": logins, "nobody@example.test": out, plain("anna@example.test", marker): out,
	} {
		if strings.Contains(bad, in) {
			t.Fatalf("log reveals %q:\n%s", in, bad)
		}
	}

	if !strings.Contains(out, "account=u-anna") || !strings.Contains(out, "cause=timeout") || !strings.Contains(out, "cause=refused") {
		t.Fatalf("log lacks outcomes:\n%s", out)
	}
}

// linesWith are the lines of a log that contain text. A login's own lines name no
// user, whose address may still be the sender of a request.
func linesWith(log, text string) string {
	var out strings.Builder

	for line := range strings.Lines(log) {
		if strings.Contains(line, text) {
			out.WriteString(line)
		}
	}

	return out.String()
}

// logLocks holds the mutex that guards each pipeline's log buffer, so a
// test can read the buffer while the roles still write to it.
var logLocks sync.Map // *bytes.Buffer → *sync.Mutex

// logText reads a log buffer under its writer's lock.
func logText(logs *bytes.Buffer) string {
	if mu, ok := logLocks.Load(logs); ok {
		mu.(*sync.Mutex).Lock()
		defer mu.(*sync.Mutex).Unlock()
	}

	return logs.String()
}

func waitLog(t *testing.T, logs *bytes.Buffer, s string) {
	t.Helper()

	for range 100 {
		if strings.Contains(logText(logs), s) {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// TestAuthenticatedMessage: the account travels with the job, the trace
// says ESMTPSA and never names the account.
func TestAuthenticatedMessage(t *testing.T) {
	addrs, ca, _, _, st := authPipelineStore(t, "none", nil)
	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

	qid := send(t, c)
	b := readStored(t, st, qid)

	if !strings.Contains(strings.SplitN(b, "\r\n\r\n", 2)[0], "with ESMTPSA (TLS 1.3 ") || strings.Contains(b, "u-anna") {
		t.Fatalf("trace: %q", strings.SplitN(b, "\r\n\r\n", 2)[0])
	}

	if j, ok := st.Job(queue.QueueID(qid)); !ok || j.Env.Account != "u-anna" {
		t.Fatalf("job account: %+v", j.Env)
	}
}

func TestAuthTokenMechanisms(t *testing.T) {
	addrs, ca, f, _ := authPipeline(t, "none", nil)
	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()

	expect(t, c.cmd("AUTH OAUTHBEARER "+base64.StdEncoding.EncodeToString([]byte("n,a=anna@example.test,\x01auth=Bearer tok-anna\x01\x01"))), "235 2.7.0")

	if f.tokens[0] != "tok-anna|anna@example.test" {
		t.Fatalf("token check: %q", f.tokens)
	}
}

func TestAuthAttemptLimitAndRules(t *testing.T) {
	addrs, ca, f, _ := authPipeline(t, "verify_if_given", func(ic *config.Instance) {
		ic.Authentication.MaxAttempts = 2
		ic.AuthDefaultMechs = []string{"OAUTHBEARER", "XOAUTH2"}
		ic.AuthCapabilityRule = []config.AuthCapability{
			{When: config.AuthCondition{Listeners: []string{"s587"}, ClientIPs: []string{"10.42.0.0/16"}}, Allow: []string{"OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"}},
			{When: config.AuthCondition{Listeners: []string{"s587"}, CertVerified: true}, Allow: []string{"OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"}},
		}
	})

	// No certificate, client 127.0.0.1 outside 10.42/16: token methods only.
	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)

	if r := c.ehlo(); !strings.Contains(r, "250 AUTH OAUTHBEARER XOAUTH2\r\n") {
		t.Fatalf("default mechanisms: %q", r)
	}

	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "504 5.5.4")

	if f.count() != 0 {
		t.Fatal("narrowed mechanism reached Nauthilus")
	}

	// A verified client certificate opens the password methods; it is no
	// login by itself.
	good := ca.Client(t, "client.example.test")
	d := dial(t, addrs["s587"])
	d.ehlo()
	d.startTLS(ca, &good.Cert)

	if r := d.ehlo(); !strings.Contains(r, "250 AUTH OAUTHBEARER XOAUTH2 PLAIN LOGIN\r\n") {
		t.Fatalf("verified certificate: %q", r)
	}

	expect(t, d.cmd("MAIL FROM:<anna@example.test>"), "530 5.7.0")

	// Two checks, then the next AUTH closes the session without a call.
	expect(t, d.cmd("AUTH PLAIN "+plain("nobody@example.test", marker)), "535")
	expect(t, d.cmd("AUTH PLAIN "+plain("ben@example.test", marker)), "454")
	expect(t, d.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "421 4.7.0")

	if f.count() != 2 {
		t.Fatalf("%d checks", f.count())
	}
}

func TestCapabilityRuleMatch(t *testing.T) {
	r := capabilityRule{listeners: []string{"s587"}, prefixes: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("2001:db8:42::/48")}}

	for addr, want := range map[string]bool{"10.42.1.7": true, "2001:db8:42::7": true, "192.0.2.7": false, "2001:db8:43::7": false} {
		if got := r.matches("s587", netip.MustParseAddr(addr), false); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}

	if r.matches("s465", netip.MustParseAddr("10.42.1.7"), false) {
		t.Error("other listener matched")
	}

	if (capabilityRule{verified: true}).matches("s587", netip.MustParseAddr("10.42.1.7"), false) {
		t.Error("unverified client matched a certificate rule")
	}
}

// TestBuildAuth reads the service secrets at role start: an empty or
// missing file stops the role, and the error names the field only.
func TestBuildAuth(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "auth CA")

	write := func(name, v string) config.Secret {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}

		return config.SecretFile(p)
	}

	caFile := dir + "/ca.pem"
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ic := instance(dir)
	ic.Listeners = map[string]config.Listener{"s": {Protocol: "submission", AuthMechanisms: []string{"PLAIN", "XOAUTH2"}}}
	ic.Authentication = config.Authentication{ProfileRef: "auth", Timeout: config.Duration(time.Second), MaxAttempts: 3}
	tlsp := map[string]config.TLSProfile{"client": {CAFile: caFile}}

	profile := func(user config.Secret) map[string]config.NauthilusProfile {
		return map[string]config.NauthilusProfile{"auth": {
			Password: config.NauthilusPassword{Endpoint: "auth.example.test:9443", TLSProfile: "client",
				ServiceAuth: config.NauthilusServiceAuth{Method: "basic", Username: user, Password: write("pass", "p\n")}},
			OAuth: config.NauthilusOAuth{IntrospectionURL: "https://id.example.test/i", AccountClaim: "sub",
				ServiceAuth: config.IntrospectionClient{ClientID: write("cid", "c"), ClientSecret: write("cs", "s")}},
		}}
	}

	a, err := buildAuth(ic, profile(write("user", "switchpost\n")), tlsp, quiet)
	if err != nil || a.password == nil || a.token == nil || a.attempts != 3 {
		t.Fatalf("build: %v %+v", err, a)
	}

	a.close()

	for name, s := range map[string]config.Secret{"empty": write("empty", "\n"), "missing": config.SecretFile(dir + "/none"), "two lines": write("two", "a\nb\n")} {
		_, err := buildAuth(ic, profile(s), tlsp, quiet)
		if err == nil || !strings.Contains(err.Error(), "nauthilus.username") || strings.Contains(err.Error(), dir) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// No listener offers AUTH: no service.
	ic.Listeners = map[string]config.Listener{"mx": {Protocol: "smtp"}}
	if a, err := buildAuth(ic, nil, nil, quiet); a != nil || err != nil {
		t.Fatalf("without AUTH: %v %v", a, err)
	}
}

// TestBuildClientCredentials: the grant's secrets are read at role
// start, and nauthilus.server_name replaces the endpoint's host.
func TestBuildClientCredentials(t *testing.T) {
	dir := t.TempDir()
	srv := nauthilustest.Start(t, "switchpost", "service-secret", map[string]nauthilustest.Identity{"anna@example.test": {Password: "p", Account: "a1"}})

	mux := http.NewServeMux()
	mux.HandleFunc("/oidc/token", srv.Token)

	leaf := srv.CA.Server(t, "127.0.0.1")
	id := httptest.NewUnstartedServer(mux)
	id.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}
	id.StartTLS()
	t.Cleanup(id.Close)

	for name, v := range map[string]string{"ca.pem": string(srv.CA.PEM), "id": "switchpost\n", "secret": "service-secret\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ic := instance(dir)
	ic.Listeners = map[string]config.Listener{"s": {Protocol: "submission", AuthMechanisms: []string{"PLAIN"}}}
	ic.Authentication = config.Authentication{ProfileRef: "auth", Timeout: config.Duration(5 * time.Second), MaxAttempts: 3}
	_, port, _ := net.SplitHostPort(srv.Addr)

	build := func(serverName, idFile string) (*authService, error) {
		return buildAuth(ic, map[string]config.NauthilusProfile{"auth": {Password: config.NauthilusPassword{
			Endpoint: "localhost:" + port, ServerName: serverName, TLSProfile: "client",
			ServiceAuth: config.NauthilusServiceAuth{Method: "client_credentials", TokenURL: id.URL + "/oidc/token", ClientAuth: "client_secret_post",
				ClientID: config.SecretFile(filepath.Join(dir, idFile)), ClientSecret: config.SecretFile(filepath.Join(dir, "secret"))},
		}}}, map[string]config.TLSProfile{"client": {CAFile: filepath.Join(dir, "ca.pem")}}, quiet)
	}

	// The certificate names 127.0.0.1, not localhost.
	for serverName, want := range map[string]nauthilus.Result{"127.0.0.1": nauthilus.OK, "": nauthilus.Unavailable} {
		a, err := build(serverName, "id")
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if v := a.password.Check(ctx, "anna@example.test", "p", nauthilus.Facts{Method: "plain"}); v.Result != want {
			t.Errorf("server name %q: %+v", serverName, v)
		}

		cancel()
		a.close()
	}

	if _, err := build("127.0.0.1", "none"); err == nil || !strings.Contains(err.Error(), "nauthilus.client_id") || strings.Contains(err.Error(), dir) {
		t.Errorf("missing client ID: %v", err)
	}
}

// TestPlaintextSessionAction: REJECT_PLAINTEXT_SESSION from an access
// map (Postfix reject_plaintext_session) defers a session without TLS
// and lets the rule list go on in one with TLS.
func TestPlaintextSessionAction(t *testing.T) {
	addrs, ca, _, _ := authPipeline(t, "none", func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"sacc": {Type: "static", Entries: map[string][]string{"tls@example.test": {"REJECT_PLAINTEXT_SESSION"}}}}
		ic.MailFromRules = []config.MailFromRule{{ID: "tls", Mode: "enforce", Use: "access_map", MapRef: "sacc"}}
	})

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<tls@example.test>"), "451 4.7.1")

	d := dialTLS(t, addrs["s465"], ca)
	d.ehlo()
	expect(t, d.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")
	expect(t, d.cmd("MAIL FROM:<tls@example.test>"), "250")
}

// TestEveryMechanismOnBothListeners: each mechanism takes the right credential and
// refuses a wrong one, with implicit TLS as after STARTTLS.
func TestEveryMechanismOnBothListeners(t *testing.T) {
	addrs, ca, _, _ := authPipeline(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s465"]
		l.AuthMechanisms = ic.Listeners["s587"].AuthMechanisms
		ic.Listeners["s465"] = l
	})

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	open := map[string]func() *smtpClient{
		"s465": func() *smtpClient {
			c := dialTLS(t, addrs["s465"], ca)
			c.ehlo()

			return c
		},
		"s587": func() *smtpClient {
			c := dial(t, addrs["s587"])
			c.ehlo()
			c.startTLS(ca, nil)
			c.ehlo()

			return c
		},
	}

	login := func(c *smtpClient, user string) string {
		expect(t, c.cmd("AUTH LOGIN"), "334 ")
		expect(t, c.cmd(b64(user)), "334 ")

		return c.cmd(b64(marker))
	}

	oauth := func(c *smtpClient, line string) string {
		r := c.cmd(line)
		if strings.HasPrefix(r, "334 ") {
			// The client acknowledges the error object.
			r = c.cmd("AQ==")
		}

		return r
	}

	for name, dialed := range open {
		for mech, try := range map[string]func(c *smtpClient, good bool) string{
			"PLAIN": func(c *smtpClient, good bool) string {
				return c.cmd("AUTH PLAIN " + plain(map[bool]string{true: "anna@example.test", false: "nobody@example.test"}[good], marker))
			},
			"LOGIN": func(c *smtpClient, good bool) string {
				return login(c, map[bool]string{true: "anna@example.test", false: "nobody@example.test"}[good])
			},
			"XOAUTH2": func(c *smtpClient, good bool) string {
				return oauth(c, "AUTH XOAUTH2 "+b64("user=anna@example.test\x01auth=Bearer "+map[bool]string{true: "tok-anna", false: "tok-none"}[good]+"\x01\x01"))
			},
			"OAUTHBEARER": func(c *smtpClient, good bool) string {
				return oauth(c, "AUTH OAUTHBEARER "+b64("n,,\x01auth=Bearer "+map[bool]string{true: "tok-anna", false: "tok-none"}[good]+"\x01\x01"))
			},
		} {
			c := dialed()

			if r := try(c, false); !strings.HasPrefix(r, "535 5.7.8") {
				t.Errorf("%s %s with a wrong credential: %q", name, mech, r)
			}

			if r := try(c, true); !strings.HasPrefix(r, "235 2.7.0") {
				t.Errorf("%s %s: %q", name, mech, r)
			}
		}
	}
}
