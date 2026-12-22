//go:build unix && nauthilusqual

package nauthilus

import (
	"context"
	"crypto/tls"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// The XOAUTH2 and OAUTHBEARER path against real user access tokens (M3.1
// deviation, closed 2026-12-19). Nauthilus is the identity provider of
// contrib/nauthilus-qual/run.sh: the test logs the synthetic identity in
// through the login page with the authorization code flow and PKCE, as a
// mail client does, and SwitchPost introspects the token at the same
// Nauthilus as the resource server switchpost-qual-introspect.

const (
	qualLogin   = "qual-anna@example.test"
	qualAccount = "u-qual-anna"
)

// introspector is SwitchPost's introspection client as the resource
// server switchpost-qual-introspect.
func introspector(t *testing.T, q *nauthilustest.IDP, c OAuthConfig) *OAuth {
	t.Helper()

	c.URL = q.Metadata.Introspection
	c.TLS = &tls.Config{RootCAs: q.Pool, ServerName: "nauthilus", MinVersion: tls.VersionTLS12}
	c.ClientID, c.AccountClaim = "switchpost-qual-introspect", "sub"

	if c.ClientSecret == "" {
		c.ClientSecret = q.Read(t, "introspect-secret")
	}

	o, err := NewOAuth(c)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(o.Close)

	return o
}

func qualCheck(o *OAuth, token, authzid string) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return o.Check(ctx, token, authzid)
}

// TestRealNauthilusOAuth: a user access token of a trusted mail client
// yields the account, with the audience and scope SwitchPost requires; a
// token of a client the resource server may not inspect, a service
// token, an expired or changed token, a foreign authorization identity, a
// missing scope or audience and a wrong introspection secret do not.
func TestRealNauthilusOAuth(t *testing.T) {
	q := nauthilustest.StartIDP(t)
	anna := q.Read(t, "anna-pass")
	o := introspector(t, q, OAuthConfig{Audience: "qual-mail", Scope: "mail.submit"})

	login := q.UserTokens(t, "qual-mail", qualLogin, anna)

	user := login.Access
	if v := qualCheck(o, user, ""); v.Result != OK || v.Account != qualAccount {
		t.Fatalf("user token: %+v", v)
	}

	// A login under a changed alias names the same account.
	if v := qualCheck(o, q.UserToken(t, "qual-mail", "qual-annika@example.test", anna), ""); v.Result != OK || v.Account != qualAccount {
		t.Fatalf("token of a login under another alias: %+v", v)
	}

	// Mail clients send the login name as XOAUTH2 user= or OAUTHBEARER
	// a=; Nauthilus maps it into the username member.
	for _, id := range []string{qualLogin, qualAccount} {
		if v := qualCheck(o, user, id); v.Result != OK {
			t.Errorf("own authorization identity %s: %+v", id, v)
		}
	}

	refused := map[string]struct {
		o              *OAuth
		token, authzid string
		cause          string
	}{
		"untrusted client": {o, q.UserToken(t, "qual-other", qualLogin, anna), "", CauseInactive},
		"service token":    {o, q.Token(t, "qual-service", url.Values{"grant_type": {"client_credentials"}, "scope": {"qual:service"}}), "", CauseInactive},
		// The mistake real clients make: the ID token as bearer token.
		"ID token":        {o, login.ID, "", CauseInactive},
		"changed token":   {o, user[:len(user)-2] + "xx", "", CauseInactive},
		"foreign authzid": {o, user, "u-qual-ben", CauseAuthzIDMismatch},
		"missing scope":   {introspector(t, q, OAuthConfig{Audience: "qual-mail", Scope: "mail.admin"}), user, "", CauseMissingScope},
		"wrong audience":  {introspector(t, q, OAuthConfig{Audience: "submission"}), user, "", CauseWrongAudience},
		// Opaque Nauthilus tokens carry no iss: a configured issuer
		// refuses them, so it belongs to JWT access tokens only.
		"issuer on opaque": {introspector(t, q, OAuthConfig{Issuer: q.Issuer}), user, "", CauseWrongIssuer},
	}

	for name, tc := range refused {
		if v := qualCheck(tc.o, tc.token, tc.authzid); v.Result != Invalid || (tc.cause != "" && v.Cause != tc.cause) {
			t.Errorf("%s: %+v", name, v)
		}
	}

	if v := qualCheck(introspector(t, q, OAuthConfig{ClientSecret: "not-the-secret"}), user, ""); v.Result != Unavailable {
		t.Errorf("wrong introspection secret: %+v", v)
	}
}

// TestRealNauthilusOAuthLifetime: a JWT access token carries the issuer
// and is accepted with it and refused for another; a short-lived token
// is accepted while valid and refused once expired.
func TestRealNauthilusOAuthLifetime(t *testing.T) {
	q := nauthilustest.StartIDP(t)
	anna := q.Read(t, "anna-pass")
	o := introspector(t, q, OAuthConfig{Audience: "qual-mail", Scope: "mail.submit"})

	jwt := q.UserToken(t, "qual-jwt", qualLogin, anna)
	if v := qualCheck(introspector(t, q, OAuthConfig{Issuer: q.Issuer, Audience: "qual-jwt", Scope: "mail.submit"}), jwt, ""); v.Result != OK || v.Account != qualAccount {
		t.Errorf("JWT access token with issuer: %+v", v)
	}

	if v := qualCheck(introspector(t, q, OAuthConfig{Issuer: "https://id.example.test"}), jwt, ""); v.Result != Invalid || v.Cause != CauseWrongIssuer {
		t.Errorf("JWT access token, other issuer: %+v", v)
	}

	short := q.UserToken(t, "qual-short", qualLogin, anna)
	if v := qualCheck(o, short, ""); v.Result != Invalid || v.Cause != CauseWrongAudience {
		t.Errorf("short-lived token for another audience: %+v", v)
	}

	plain := introspector(t, q, OAuthConfig{})
	if v := qualCheck(plain, short, ""); v.Result != OK {
		t.Fatalf("short-lived token while valid: %+v", v)
	}

	time.Sleep(3 * time.Second)

	if v := qualCheck(plain, short, ""); v.Result != Invalid {
		t.Errorf("expired token: %+v", v)
	}
}

// TestRealNauthilusClientCredentials: SwitchPost logs itself in with the
// client credentials grant, checks passwords, resolves an identity and
// renews the short-lived token; a wrong secret or a client without the
// scope never decides on a user.
func TestRealNauthilusClientCredentials(t *testing.T) {
	q := nauthilustest.StartIDP(t)
	anna := q.Read(t, "anna-pass")

	login := func(client, secret string, post bool, scopes ...string) *Password {
		tc := &tls.Config{RootCAs: q.Pool, ServerName: "nauthilus", MinVersion: tls.VersionTLS12}

		p, err := NewPassword(PasswordConfig{Endpoint: os.Getenv("SWITCHPOST_QUAL_ENDPOINT"), TLS: tc,
			Client: &ClientCredentials{TokenURL: q.Metadata.Token, TLS: tc, ClientID: client, ClientSecret: secret, Post: post, Scopes: scopes}})
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = p.Close() })

		return p
	}

	verify := func(p *Password, password string) Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		return p.Check(ctx, qualLogin, password, Facts{ClientIP: "192.0.2.7", ClientPort: "50123", LocalIP: "127.0.0.1", LocalPort: "587", SessionID: "Q1", Method: "plain", TLSProtocol: "TLSv1.3"})
	}

	p := login("qual-login", q.Read(t, "client-qual-login"), true, "nauthilus:authenticate", "nauthilus:lookup_identity")

	if v := verify(p, anna); v.Result != OK || v.Account != qualAccount {
		t.Fatalf("password: %+v", v)
	}

	if v := verify(p, "wrong"); v.Result != Invalid {
		t.Errorf("wrong password: %+v", v)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if v := p.Lookup(ctx, qualLogin, Facts{ClientIP: "192.0.2.7", SessionID: "Q2", Method: "plain"}); v.Result != OK || v.Account != qualAccount {
		t.Errorf("lookup: %+v", v)
	}

	held := func() string {
		v, err := p.tokens.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}

		return v
	}
	first := held()

	time.Sleep(5 * time.Second)

	if v := verify(p, anna); v.Result != OK || held() == first {
		t.Errorf("after the token's life: %+v, renewed %v", v, held() != first)
	}

	for name, bad := range map[string]*Password{
		"wrong secret":  login("qual-login", "not-the-secret", true, "nauthilus:authenticate"),
		"missing scope": login("qual-service", q.Read(t, "client-qual-service"), false, "qual:service"),
	} {
		if v := verify(bad, anna); v != (Verdict{Unavailable, "", CauseServiceAuth}) {
			t.Errorf("%s: %+v", name, v)
		}
	}
}
