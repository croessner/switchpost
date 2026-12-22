package nauthilus

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/authv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// fakeTokens is a synthetic token endpoint that issues t1, t2, ...
type fakeTokens struct {
	mu     sync.Mutex
	status int
	body   string // with %d for the token number
	delay  time.Duration
	forms  []url.Values
	basic  []string
}

func (f *fakeTokens) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.status, f.body = status, body
}

func (f *fakeTokens) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.forms)
}

func (f *fakeTokens) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	f.mu.Lock()
	f.forms = append(f.forms, r.PostForm)
	f.basic = append(f.basic, r.Header.Get("Authorization"))
	code, body, delay, n := f.status, f.body, f.delay, len(f.forms)
	f.mu.Unlock()

	time.Sleep(delay)

	if code == http.StatusFound {
		http.Redirect(w, r, "/elsewhere", code)

		return
	}

	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, body, n)
}

const tokenBody = `{"access_token":"t%d","token_type":"Bearer","expires_in":300}`

// startTokens serves f and returns the client credentials for it.
func startTokens(t *testing.T, f *fakeTokens) ClientCredentials {
	t.Helper()

	ca := testpki.NewCA(t, "token CA")
	leaf := ca.Server(t, "id.example.test")

	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return ClientCredentials{
		TokenURL: srv.URL + "/token", ClientID: "switch post", ClientSecret: "s:ecret", Scopes: []string{"nauthilus:authenticate", "nauthilus:lookup_identity"},
		TLS: &tls.Config{RootCAs: ca.Pool(), ServerName: "id.example.test", MinVersion: tls.VersionTLS12},
	}
}

// TestClientCredentials: the token is requested once, sent with every
// call, renewed before it expires and after Nauthilus refused it.
func TestClientCredentials(t *testing.T) {
	for _, post := range []bool{false, true} {
		tokens := &fakeTokens{status: http.StatusOK, body: tokenBody}
		cc := startTokens(t, tokens)
		cc.Post = post

		var (
			mu  sync.Mutex
			now = testNow
		)

		cc.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()

			return now
		}

		auth := &fakeAuth{resp: &authv1.AuthResponse{Ok: true, Decision: authv1.AuthDecision_AUTH_DECISION_OK, AccountField: "uid", Attributes: attrs("uid", "a1")}}
		addr, ca := startAuth(t, auth)
		p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.BasicUser, c.BasicPassword, c.Client = "", "", &cc })

		for range 2 {
			if v := check(p, 5*time.Second); v.Result != OK || v.Account != "a1" {
				t.Fatalf("post=%v: %+v", post, v)
			}
		}

		f := tokens.forms[0]
		if tokens.count() != 1 || f.Get("grant_type") != "client_credentials" || f.Get("scope") != "nauthilus:authenticate nauthilus:lookup_identity" ||
			(f.Get("client_secret") == "s:ecret") != post || (tokens.basic[0] == "Basic c3dpdGNoK3Bvc3Q6cyUzQWVjcmV0") == post {
			t.Fatalf("post=%v: %d requests, form %v", post, tokens.count(), f)
		}

		mu.Lock()
		now = now.Add(300*time.Second - tokenSkew)
		mu.Unlock()

		if v := check(p, 5*time.Second); v.Result != OK || tokens.count() != 2 {
			t.Fatalf("post=%v: %+v after %d requests", post, v, tokens.count())
		}

		auth.mu.Lock()
		auth.err = status.Error(codes.Unauthenticated, "key changed")
		auth.mu.Unlock()

		if v := check(p, 5*time.Second); v != (Verdict{Unavailable, "", CauseServiceAuth}) {
			t.Fatalf("refused: %+v", v)
		}

		auth.mu.Lock()
		auth.err = nil
		sent := slices.Clone(auth.auth)
		auth.mu.Unlock()

		if v := check(p, 5*time.Second); v.Result != OK || tokens.count() != 3 {
			t.Fatalf("after the refusal: %+v, %d requests", v, tokens.count())
		}

		if !slices.Equal(sent, []string{"Bearer t1", "Bearer t1", "Bearer t2", "Bearer t2"}) {
			t.Fatalf("sent %v", sent)
		}
	}
}

// TestClientCredentialsFailures: no password reaches Nauthilus without a
// token, and every failure is Unavailable, never a refused user.
func TestClientCredentialsFailures(t *testing.T) {
	for name, test := range map[string]struct {
		status int
		body   string
		cause  string
	}{
		"refused client":  {http.StatusUnauthorized, `{"error":"invalid_client%d"}`, CauseServiceAuth},
		"refused scope":   {http.StatusBadRequest, `{"error":"invalid_scope%d"}`, CauseServiceAuth},
		"server error":    {http.StatusInternalServerError, "%d", CauseUnavailable},
		"redirect":        {http.StatusFound, "", CauseUnavailable},
		"no JSON":         {http.StatusOK, "token %d", CauseUnavailable},
		"no token":        {http.StatusOK, `{"token_type":"Bearer","x":%d}`, CauseUnavailable},
		"another type":    {http.StatusOK, `{"access_token":"t%d","token_type":"DPoP"}`, CauseUnavailable},
		"header break":    {http.StatusOK, `{"access_token":"t%d\r\nx: y","token_type":"Bearer"}`, CauseUnavailable},
		"already expired": {http.StatusOK, `{"access_token":"t%d","token_type":"Bearer","expires_in":0}`, CauseUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			tokens := &fakeTokens{status: test.status, body: test.body}
			cc := startTokens(t, tokens)
			auth := &fakeAuth{resp: &authv1.AuthResponse{Ok: true, Decision: authv1.AuthDecision_AUTH_DECISION_OK, AccountField: "uid", Attributes: attrs("uid", "a1")}}
			addr, ca := startAuth(t, auth)
			p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.BasicUser, c.BasicPassword, c.Client = "", "", &cc })

			if v := check(p, 5*time.Second); v != (Verdict{Unavailable, "", test.cause}) || auth.calls() != 0 || tokens.count() != 1 {
				t.Fatalf("%+v, %d checks, %d token requests", v, auth.calls(), tokens.count())
			}

			// The failure is not cached.
			tokens.set(http.StatusOK, tokenBody)

			if v := check(p, 5*time.Second); v.Result != OK {
				t.Fatalf("after recovery: %+v", v)
			}
		})
	}
}

// TestClientCredentialsSlow: a slow token endpoint holds a call no longer
// than its own time, and concurrent calls share one request.
func TestClientCredentialsSlow(t *testing.T) {
	tokens := &fakeTokens{status: http.StatusOK, body: tokenBody, delay: 300 * time.Millisecond}

	s, err := newTokenSource(startTokens(t, tokens))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	for range 4 {
		wg.Go(func() {
			if tok, err := s.get(t.Context()); err != nil || tok != "t1" {
				t.Errorf("%q %v", tok, err)
			}
		})
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	if _, err := s.get(ctx); status.Code(err) != codes.DeadlineExceeded {
		t.Errorf("deadline: %v", err)
	}

	wg.Wait()

	// The call that gave up may have been the first one.
	if n := tokens.count(); n > 2 {
		t.Fatalf("%d token requests", n)
	}
}

// TestClientCredentialsShortLife: a token that lives less than twice the
// skew is used for half its life.
func TestClientCredentialsShortLife(t *testing.T) {
	tokens := &fakeTokens{status: http.StatusOK, body: `{"access_token":"t%d","token_type":"bearer","expires_in":20}`}
	cc := startTokens(t, tokens)
	now := testNow
	cc.Now = func() time.Time { return now }

	s, err := newTokenSource(cc)
	if err != nil {
		t.Fatal(err)
	}

	for i, step := range []time.Duration{0, 9 * time.Second, time.Second} {
		now = now.Add(step)

		if tok, err := s.get(t.Context()); err != nil || (tok == "t1") != (i < 2) {
			t.Fatalf("step %d: %q %v", i, tok, err)
		}
	}
}

// TestServiceCredentialExclusive: exactly one service credential, and the
// token endpoint only over https.
func TestServiceCredentialExclusive(t *testing.T) {
	cc := &ClientCredentials{TokenURL: "https://id.example.test/token", ClientID: "c", ClientSecret: "s"}

	for i, c := range []PasswordConfig{
		{},
		{Bearer: "t", Client: cc},
		{BasicUser: "u", BasicPassword: "p", Client: cc},
		{Client: &ClientCredentials{TokenURL: "http://id.example.test/token", ClientID: "c", ClientSecret: "s"}},
		{Client: &ClientCredentials{TokenURL: "https://id.example.test/token", ClientID: "c"}},
	} {
		c.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		if p, err := NewPassword(c); err == nil {
			_ = p.Close()

			t.Errorf("case %d accepted", i)
		}
	}
}
