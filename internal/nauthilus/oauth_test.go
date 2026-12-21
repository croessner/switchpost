package nauthilus

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

var testNow = time.Unix(1_800_000_000, 0)

// startIntrospection serves body with status at /introspect over TLS and
// records the last request's form and Authorization header.
func startIntrospection(t *testing.T, status int, body string) (*OAuth, *http.Request, *atomic.Int32) {
	t.Helper()

	ca := testpki.NewCA(t, "id CA")
	leaf := ca.Server(t, "id.example.test")
	seen := &http.Request{}
	redirected := &atomic.Int32{}

	mux := http.NewServeMux()
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		*seen = *r.Clone(context.Background())

		if status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", status)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { redirected.Add(1) })

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	o, err := NewOAuth(OAuthConfig{
		URL: srv.URL + "/introspect", TLS: &tls.Config{RootCAs: ca.Pool(), ServerName: "id.example.test", MinVersion: tls.VersionTLS12},
		ClientID: "switch post", ClientSecret: "s:ecret", AccountClaim: "sub",
		Issuer: "https://id.example.test", Audience: "submission", Scope: "mail.submit",
		Now: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(o.Close)

	return o, seen, redirected
}

func introspect(o *OAuth, authzid string) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return o.Check(ctx, "tok-123", authzid)
}

const goodClaims = `"active":true,"token_type":"Bearer","sub":"u-anna","username":"anna@example.test","iss":"https://id.example.test","aud":"submission","scope":"openid mail.submit","exp":1800000600,"nbf":1799999000`

func TestOAuthDecisions(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		body    string
		authzid string
		want    Verdict
	}{
		"active":                 {200, "{" + goodClaims + "}", "", Verdict{OK, "u-anna", CauseOK}},
		"authzid is the account": {200, "{" + goodClaims + "}", "u-anna", Verdict{OK, "u-anna", CauseOK}},
		"authzid is the user":    {200, "{" + goodClaims + "}", "anna@example.test", Verdict{OK, "u-anna", CauseOK}},
		"authzid of another":     {200, "{" + goodClaims + "}", "ben@example.test", Verdict{Invalid, "", CauseAuthzIDMismatch}},
		"audience array":         {200, "{" + strings.Replace(goodClaims, `"aud":"submission"`, `"aud":["api","submission"]`, 1) + "}", "", Verdict{OK, "u-anna", CauseOK}},
		"inactive":               {200, `{"active":false}`, "", Verdict{Invalid, "", CauseInactive}},
		"expired":                {200, "{" + strings.Replace(goodClaims, "1800000600", "1800000000", 1) + "}", "", Verdict{Invalid, "", CauseExpired}},
		"not yet valid":          {200, "{" + strings.Replace(goodClaims, "1799999000", "1800000001", 1) + "}", "", Verdict{Invalid, "", CauseNotYetValid}},
		"other issuer":           {200, "{" + strings.Replace(goodClaims, "https://id.example.test", "https://evil.example", 1) + "}", "", Verdict{Invalid, "", CauseWrongIssuer}},
		"other audience":         {200, "{" + strings.Replace(goodClaims, `"aud":"submission"`, `"aud":"api"`, 1) + "}", "", Verdict{Invalid, "", CauseWrongAudience}},
		"no scope":               {200, "{" + strings.Replace(goodClaims, "openid mail.submit", "openid mail.submitter", 1) + "}", "", Verdict{Invalid, "", CauseMissingScope}},
		"other token type":       {200, "{" + strings.Replace(goodClaims, `"Bearer"`, `"refresh_token"`, 1) + "}", "", Verdict{Invalid, "", CauseWrongTokenType}},
		"no account claim":       {200, "{" + strings.Replace(goodClaims, `"sub":"u-anna",`, "", 1) + "}", "", Verdict{Unavailable, "", CauseContract}},
		"numeric account claim":  {200, "{" + strings.Replace(goodClaims, `"sub":"u-anna"`, `"sub":42`, 1) + "}", "", Verdict{Unavailable, "", CauseContract}},
		"no active member":       {200, `{"sub":"u-anna"}`, "", Verdict{Unavailable, "", CauseContract}},
		"not JSON":               {200, `<html>`, "", Verdict{Unavailable, "", CauseContract}},
		"oversized":              {200, `{"active":true,"x":"` + strings.Repeat("a", maxIntrospectionBytes) + `"}`, "", Verdict{Unavailable, "", CauseContract}},
		"server error":           {500, `{}`, "", Verdict{Unavailable, "", CauseUnavailable}},
		"client refused":         {401, `{"error":"invalid_client"}`, "", Verdict{Unavailable, "", CauseServiceAuth}},
	} {
		o, _, _ := startIntrospection(t, tc.status, tc.body)
		if got := introspect(o, tc.authzid); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestOAuthRequest(t *testing.T) {
	o, seen, _ := startIntrospection(t, 200, "{"+goodClaims+"}")
	introspect(o, "")

	if seen.Method != http.MethodPost || seen.PostForm.Get("token") != "tok-123" || seen.PostForm.Get("token_type_hint") != "access_token" ||
		seen.URL.RawQuery != "" {
		t.Fatalf("request: %s %v %q", seen.Method, seen.PostForm, seen.URL.RawQuery)
	}

	// RFC 6749 §2.3.1: id and secret form-encoded, then Basic.
	if u, p, ok := seen.BasicAuth(); !ok || u != "switch+post" || p != "s%3Aecret" {
		t.Fatalf("client authentication: %q %q", u, p)
	}

	o, _, redirected := startIntrospection(t, http.StatusFound, "")
	if got := introspect(o, ""); got.Result != Unavailable || redirected.Load() != 0 {
		t.Fatalf("redirect followed: %+v %d", got, redirected.Load())
	}
}

func TestOAuthOutages(t *testing.T) {
	o, _, _ := startIntrospection(t, 200, "{}")

	// A foreign CA is never trusted.
	o.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = testpki.NewCA(t, "other").Pool()
	if got := introspect(o, ""); got.Result != Unavailable {
		t.Fatalf("foreign certificate: %+v", got)
	}

	for name, c := range map[string]OAuthConfig{
		"plaintext":  {URL: "http://id.example.test/i", ClientID: "c", ClientSecret: "s", AccountClaim: "sub"},
		"no secret":  {URL: "https://id.example.test/i", ClientID: "c", AccountClaim: "sub"},
		"no claim":   {URL: "https://id.example.test/i", ClientID: "c", ClientSecret: "s"},
		"bad URL":    {URL: "://", ClientID: "c", ClientSecret: "s", AccountClaim: "sub"},
		"empty conf": {},
	} {
		if _, err := NewOAuth(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	slow := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(time.Second) }))
	defer slow.Close()

	so, err := NewOAuth(OAuthConfig{URL: slow.URL, TLS: slow.Client().Transport.(*http.Transport).TLSClientConfig, ClientID: "c", ClientSecret: "s", AccountClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if got := so.Check(ctx, "t", ""); got != (Verdict{Unavailable, "", CauseTimeout}) {
		t.Fatalf("slow: %+v", got)
	}
}
