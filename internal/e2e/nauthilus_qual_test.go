//go:build e2e && unix && nauthilusqual

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// M3.1 WP-6: qualification against a real Nauthilus built from a pinned
// source export, reachable only on the internal network of
// contrib/nauthilus-qual/run.sh. The identities are synthetic and exist
// for one run.
const (
	qualService = "switchpost-qual"
	qualLogin   = "qual-anna@example.test"
	qualAccount = "u-qual-anna"
)

// qualTarget reads the run's endpoint and generated secrets.
func qualTarget(t *testing.T) authTarget {
	t.Helper()

	endpoint, dir := os.Getenv("SWITCHPOST_QUAL_ENDPOINT"), os.Getenv("SWITCHPOST_QUAL_DIR")
	if endpoint == "" || dir == "" {
		t.Fatal("SWITCHPOST_QUAL_ENDPOINT and SWITCHPOST_QUAL_DIR: run contrib/nauthilus-qual/run.sh")
	}

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}

	return authTarget{
		endpoint: endpoint, caPEM: read("ca.pem"), serviceUser: qualService, servicePass: read("service-pass"),
		login: qualLogin, password: read("anna-pass"), account: qualAccount,
	}
}

func qualClient(t *testing.T, tgt authTarget, servicePass string, pool *x509.CertPool) *nauthilus.Password {
	t.Helper()

	return qualTenantClient(t, tgt, servicePass, pool, "")
}

func qualTenantClient(t *testing.T, tgt authTarget, servicePass string, pool *x509.CertPool, tenant string) *nauthilus.Password {
	t.Helper()

	host := tgt.endpoint[:strings.LastIndexByte(tgt.endpoint, ':')]

	p, err := nauthilus.NewPassword(nauthilus.PasswordConfig{
		Endpoint: tgt.endpoint, BasicUser: tgt.serviceUser, BasicPassword: servicePass, Tenant: tenant,
		TLS: &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}

// TestRealNauthilusDecisions maps each answer of the real service: an
// account from the named attribute, a refusal, an unknown user, a
// backend failure, a wrong service credential and a foreign CA.
func TestRealNauthilusDecisions(t *testing.T) {
	tgt := qualTarget(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(tgt.caPEM))
	p := qualClient(t, tgt, tgt.servicePass, pool)

	facts := nauthilus.Facts{ClientIP: "192.0.2.7", ClientPort: "50123", LocalIP: "127.0.0.1", LocalPort: "465",
		SessionID: "qual", Method: "plain", TLSProtocol: "TLSv1.3", TLSCipher: "TLS_AES_128_GCM_SHA256", ClientVerify: "NONE", Attempt: 1}
	check := func(p *nauthilus.Password, user, pass string) nauthilus.Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		return p.Check(ctx, user, pass, facts)
	}

	for name, tc := range map[string]struct {
		user, pass string
		want       nauthilus.Verdict
	}{
		"valid login":     {qualLogin, tgt.password, nauthilus.Verdict{Result: nauthilus.OK, Account: qualAccount, Cause: nauthilus.CauseOK}},
		"changed alias":   {"qual-annika@example.test", tgt.password, nauthilus.Verdict{Result: nauthilus.OK, Account: qualAccount, Cause: nauthilus.CauseOK}},
		"wrong password":  {qualLogin, "not-the-password", nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseRefused}},
		"unknown user":    {"nobody@example.test", "x", nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseRefused}},
		"backend failure": {"qual-tempfail@example.test", "x", nauthilus.Verdict{Result: nauthilus.Unavailable, Cause: nauthilus.CauseTempFail}},
	} {
		if got := check(p, tc.user, tc.pass); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}

	// Delegated identity (M4.2 WP-2): LookupIdentity resolves a user
	// without a password, as for a service that already logged in.
	lookup := func(user string) nauthilus.Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		return p.Lookup(ctx, user, facts)
	}

	for user, want := range map[string]nauthilus.Result{qualLogin: nauthilus.OK, "qual-annika@example.test": nauthilus.OK, "nobody@example.test": nauthilus.Invalid, "qual-tempfail@example.test": nauthilus.Unavailable} {
		if got := lookup(user); got.Result != want || (want == nauthilus.OK && got.Account != qualAccount) {
			t.Errorf("lookup %s: %+v", user, got)
		}
	}

	if got := check(qualClient(t, tgt, "wrong-service-secret", pool), qualLogin, tgt.password); got.Result != nauthilus.Unavailable || got.Cause != nauthilus.CauseServiceAuth {
		t.Errorf("wrong service credential: %+v", got)
	}

	if got := check(qualClient(t, tgt, tgt.servicePass, x509.NewCertPool()), qualLogin, tgt.password); got.Result != nauthilus.Unavailable {
		t.Errorf("foreign CA: %+v", got)
	}
}

// TestRealNauthilusTenants (M10.4): nauthilus.tenant selects the tenant of a
// password check and a lookup; another tenant's user is unknown there, and a
// tenant Nauthilus does not have is an outage, never the default tenant.
func TestRealNauthilusTenants(t *testing.T) {
	tgt := qualTarget(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(tgt.caPEM))

	for tenant, want := range map[string]map[string]nauthilus.Result{
		"second": {"qual-two@example.test": nauthilus.OK, qualLogin: nauthilus.Invalid},
		"":       {qualLogin: nauthilus.OK},
		"absent": {qualLogin: nauthilus.Unavailable, "qual-two@example.test": nauthilus.Unavailable},
	} {
		p := qualTenantClient(t, tgt, tgt.servicePass, pool, tenant)

		for user, res := range want {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			facts := nauthilus.Facts{ClientIP: "192.0.2.7", Method: "plain", TLSProtocol: "TLSv1.3"}

			if got := p.Check(ctx, user, tgt.password, facts); got.Result != res {
				t.Errorf("tenant %q, %s: %+v, want %v", tenant, user, got, res)
			}

			if got := p.Lookup(ctx, user, facts); got.Result != res {
				t.Errorf("tenant %q, lookup %s: %+v, want %v", tenant, user, got, res)
			}

			cancel()
		}
	}
}

// TestRealNauthilusNoCertificateLogin records why AUTH EXTERNAL stays off
// (ARCHITECTURE "Deferred option for SASL EXTERNAL"): a verified client
// certificate without a password logs nobody in, and the lookup without a
// password answers for any name whether a certificate verified or not, so
// nothing ties the certificate to the account. If either half fails,
// Nauthilus has gained a rule for it and the option can be taken up.
func TestRealNauthilusNoCertificateLogin(t *testing.T) {
	tgt := qualTarget(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(tgt.caPEM))
	p := qualClient(t, tgt, tgt.servicePass, pool)

	for _, verify := range []string{"SUCCESS", "NONE"} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		facts := nauthilus.Facts{ClientIP: "192.0.2.7", Method: "external", TLSProtocol: "TLSv1.3", ClientVerify: verify}

		if got := p.Check(ctx, qualLogin, "", facts); got.Result == nauthilus.OK {
			t.Errorf("%s: login without a password: %+v", verify, got)
		}

		if got := p.Lookup(ctx, qualLogin, facts); got.Result != nauthilus.OK {
			t.Errorf("%s: lookup depends on the certificate: %+v", verify, got)
		}

		cancel()
	}
}

// TestRealNauthilusSubmission runs the four roles against the real
// service: PLAIN on implicit TLS and LOGIN after STARTTLS succeed, a
// wrong password is 535, and an authenticated message to a served and
// an external recipient keeps the account in the job.
func TestRealNauthilusSubmission(t *testing.T) {
	a := startAuthTarget(t, "1m", qualTarget(t))
	a.waitSocket("cleanup.sock")

	if _, r := a.dialSubmission(t, "not-the-password"); !strings.HasPrefix(r, "535 5.7.8") {
		t.Fatalf("wrong password: %q", r)
	}

	c, r := a.dialLogin(t, a.tgt.password)
	expect(t, r, "235 2.7.0")
	expect(t, c.cmd("QUIT"), "221 ")

	c, r = a.dialSubmission(t, a.tgt.password)
	expect(t, r, "235 2.7.0")
	expect(t, c.cmd("MAIL FROM:<other@example.test>"), "553 5.7.1")

	reply := send(t, c, qualLogin, []string{"anna@example.net", "ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	if got := a.mx.wait(t, 1); !strings.Contains(got[0].data, "with ESMTPSA (TLS 1.3 ") {
		t.Fatalf("trace field: %q", strings.SplitN(got[0].data, "\r\n\r\n", 2)[0])
	}

	a.relay.wait(t, 1)
	a.stopAll()

	if got := a.store.account(t, a.dir, qid); got != qualAccount {
		t.Fatalf("job account %q", got)
	}

	ok := a.logLines("receive", "authentication succeeded")
	if len(ok) != 2 || ok[0]["account"] != qualAccount {
		t.Fatalf("login log: %v", ok)
	}

	a.noCredentials(t)
}

// TestRealNauthilusTokenSubmission closes the M3.1 deviation for the
// token mechanisms: Nauthilus is the run's identity provider, the test
// logs Anna in at its login page as a mail client does (authorization
// code with PKCE) and submits with the user access token. XOAUTH2 with
// the login name and OAUTHBEARER with and without an authorization
// identity succeed and the account reaches the job; a token of a client
// SwitchPost may not inspect, an ID token and a foreign authorization
// identity are
// refused with the RFC 7628 error exchange.
func TestRealNauthilusTokenSubmission(t *testing.T) {
	tgt := qualTarget(t)
	idp := nauthilustest.StartIDP(t)

	dir := t.TempDir()
	id, secret := filepath.Join(dir, "introspection-id"), filepath.Join(dir, "introspection-secret")

	for p, v := range map[string]string{id: "switchpost-qual-introspect", secret: idp.Read(t, "introspect-secret")} {
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tgt.oauth = fmt.Sprintf(`    nauthilus.oauth:
      nauthilus.introspection_url: %q
      nauthilus.tls_profile_ref: nauthilus-client
      nauthilus.service_auth:
        nauthilus.method: client_secret_basic
        nauthilus.client_id: "${file:%s}"
        nauthilus.client_secret: "${file:%s}"
      nauthilus.audience: qual-mail
      nauthilus.scope: mail.submit
      nauthilus.account_claim: sub
`, idp.Metadata.Introspection, id, secret)

	a := startAuthTarget(t, "1m", tgt)
	a.waitSocket("cleanup.sock")

	login := idp.UserTokens(t, "qual-mail", qualLogin, tgt.password)
	token := login.Access
	xoauth2 := func(user, tok string) string {
		return base64.StdEncoding.EncodeToString([]byte("user=" + user + "\x01auth=Bearer " + tok + "\x01\x01"))
	}
	bearer := func(authzid, tok string) string {
		gs2 := "n,,"
		if authzid != "" {
			gs2 = "n,a=" + authzid + ","
		}

		return base64.StdEncoding.EncodeToString([]byte(gs2 + "\x01auth=Bearer " + tok + "\x01\x01"))
	}

	refused := func(name string, c *client, r string) {
		t.Helper()

		if !strings.HasPrefix(r, "334 ") {
			t.Fatalf("%s: %q", name, r)
		}

		if challenge, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r, "334 ")); !strings.Contains(string(challenge), `"invalid_token"`) {
			t.Fatalf("%s: challenge %q", name, challenge)
		}

		expect(t, c.cmd(base64.StdEncoding.EncodeToString([]byte("\x01"))), "535 5.7.8")
	}

	c, r := a.dialAuth(t, "OAUTHBEARER", bearer("", idp.UserToken(t, "qual-other", qualLogin, tgt.password)))
	refused("untrusted client", c, r)

	c, r = a.dialAuth(t, "OAUTHBEARER", bearer(qualLogin, login.ID))
	refused("ID token", c, r)

	c, r = a.dialAuth(t, "XOAUTH2", xoauth2("qual-ben@example.test", token))
	refused("foreign authorization identity", c, r)

	c, r = a.dialAuth(t, "OAUTHBEARER", bearer(qualLogin, token))
	expect(t, r, "235 2.7.0")
	expect(t, c.cmd("QUIT"), "221 ")

	c, r = a.dialAuth(t, "OAUTHBEARER", bearer("", token))
	expect(t, r, "235 2.7.0")
	expect(t, c.cmd("QUIT"), "221 ")

	c, r = a.dialAuth(t, "XOAUTH2", xoauth2(qualLogin, token))
	expect(t, r, "235 2.7.0")

	reply := send(t, c, qualLogin, []string{"anna@example.net"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	a.mx.wait(t, 1)
	a.stopAll()

	if got := a.store.account(t, a.dir, qid); got != qualAccount {
		t.Fatalf("job account %q", got)
	}

	if ok := a.logLines("receive", "authentication succeeded"); len(ok) != 3 || ok[2]["account"] != qualAccount {
		t.Fatalf("login log: %v", ok)
	}

	a.noCredentials(t, token, login.ID, idp.Read(t, "introspect-secret"))
}
