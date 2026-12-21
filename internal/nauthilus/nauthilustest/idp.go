//go:build unix && nauthilusqual

package nauthilustest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Redirect is the redirect URI of the qualification's mail clients;
// nothing serves it, the flow stops at it.
const Redirect = "http://127.0.0.1:9/callback"

// IDP is the identity provider of a qualification run: a real Nauthilus
// on the isolated network of contrib/nauthilus-qual/run.sh.
type IDP struct {
	Issuer string
	Dir    string
	Pool   *x509.CertPool
	// Metadata is the provider's discovery document.
	Metadata struct {
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		Introspection string `json:"introspection_endpoint"`
	}
}

// StartIDP reads the run's issuer, generated secrets and discovery
// document.
func StartIDP(t testing.TB) *IDP {
	t.Helper()

	q := &IDP{Issuer: os.Getenv("SWITCHPOST_QUAL_ISSUER"), Dir: os.Getenv("SWITCHPOST_QUAL_DIR")}
	if q.Issuer == "" || q.Dir == "" {
		t.Fatal("SWITCHPOST_QUAL_ISSUER and SWITCHPOST_QUAL_DIR: run contrib/nauthilus-qual/run.sh")
	}

	q.Pool = x509.NewCertPool()
	q.Pool.AppendCertsFromPEM([]byte(q.Read(t, "ca.pem")))

	resp, err := q.client(nil).Get(q.Issuer + "/.well-known/openid-configuration") //nolint:gosec // the run's own issuer on its isolated network
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if err := json.NewDecoder(resp.Body).Decode(&q.Metadata); err != nil || q.Metadata.Token == "" || q.Metadata.Introspection == "" {
		t.Fatalf("discovery: %v %+v", err, q.Metadata)
	}

	return q
}

// Read returns a file of the run's secret directory.
func (q *IDP) Read(t testing.TB, name string) string {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(q.Dir, name)) //nolint:gosec // the run's secret directory
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// client stops at the mail client's redirect URI, which nothing serves.
func (q *IDP) client(jar http.CookieJar) *http.Client {
	return &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: q.Pool, ServerName: "nauthilus", MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(r.URL.String(), Redirect) {
				return http.ErrUseLastResponse
			}

			return nil
		},
	}
}

var (
	formAction = regexp.MustCompile(`<form action="([^"]*)" method="POST">`)
	formField  = regexp.MustCompile(`<input name="(csrf_token|flow)" type="hidden" value="([^"]*)"/>`)
)

// UserToken logs login in at the login page as client does, through the
// authorization code flow with PKCE, and exchanges the code for an
// access token.
func (q *IDP) UserToken(t testing.TB, client, login, password string) string {
	t.Helper()

	return q.UserTokens(t, client, login, password).Access
}

// UserTokens is UserToken with the ID token as well.
func (q *IDP) UserTokens(t testing.TB, client, login, password string) Tokens {
	t.Helper()

	verifier := rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))

	jar, _ := cookiejar.New(nil)
	hc := q.client(jar)

	resp, err := hc.Get(q.Metadata.Authorization + "?" + url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {Redirect}, "scope": {"openid email mail.submit"},
		"state": {rand.Text()}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}

	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	action := formAction.FindSubmatch(page)
	if action == nil {
		t.Fatalf("no login form (%d at %s)", resp.StatusCode, resp.Request.URL.Path)
	}

	form := url.Values{"username": {login}, "password": {password}}
	for _, f := range formField.FindAllSubmatch(page, -1) {
		form.Set(string(f[1]), html.UnescapeString(string(f[2])))
	}

	target, err := resp.Request.URL.Parse(html.UnescapeString(string(action[1])))
	if err != nil {
		t.Fatal(err)
	}

	// As a browser does: the login page's CSRF check wants the Origin
	// and Referer of a secure form post.
	post, err := http.NewRequest(http.MethodPost, target.String(), strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}

	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", q.Issuer)
	post.Header.Set("Referer", resp.Request.URL.String())

	resp, err = hc.Do(post)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("no code: %d at %s", resp.StatusCode, resp.Request.URL.Path)
	}

	return q.Tokens(t, client, url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {Redirect}, "code_verifier": {verifier},
	})
}

// Token asks the token endpoint as client.
func (q *IDP) Token(t testing.TB, client string, form url.Values) string {
	t.Helper()

	return q.Tokens(t, client, form).Access
}

// Tokens are a token endpoint answer.
type Tokens struct {
	Access, ID string
}

// Tokens asks the token endpoint as client and returns the access token
// and, for an OpenID login, the ID token.
func (q *IDP) Tokens(t testing.TB, client string, form url.Values) Tokens {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, q.Metadata.Token, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(client, q.Read(t, "client-"+client))

	resp, err := q.client(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("token endpoint: %d %v", resp.StatusCode, err)
	}

	return Tokens{Access: tok.AccessToken, ID: tok.IDToken}
}
