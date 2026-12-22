package nauthilus

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clientcreds"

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

	onRequest func()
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

	if f.onRequest != nil {
		f.onRequest()
	}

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

// clock is a settable time source.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

// fail makes every further call end with err; nil answers again.
func (f *fakeAuth) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

// TestClientCredentials: the token is requested once, sent with every
// call, renewed before it expires and after Nauthilus refused it.
func TestClientCredentials(t *testing.T) {
	tokens := &fakeTokens{status: http.StatusOK, body: tokenBody}
	cc := startTokens(t, tokens)
	now := &clock{now: testNow}
	cc.Now = now.Now

	auth := &fakeAuth{resp: &authv1.AuthResponse{Ok: true, Decision: authv1.AuthDecision_AUTH_DECISION_OK, AccountField: "uid", Attributes: attrs("uid", "a1")}}
	addr, ca := startAuth(t, auth)
	p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.BasicUser, c.BasicPassword, c.Client = "", "", &cc })

	for i, step := range []struct {
		before   func()
		result   Result
		requests int
	}{
		{func() {}, OK, 1},
		{func() {}, OK, 1},
		{func() { now.add(300*time.Second - clientcreds.Skew) }, OK, 2},
		{func() { auth.fail(status.Error(codes.Unauthenticated, "key changed")) }, Unavailable, 2},
		{func() { auth.fail(nil) }, OK, 3},
	} {
		step.before()

		if v := check(p, 5*time.Second); v.Result != step.result || tokens.count() != step.requests {
			t.Fatalf("step %d: %+v after %d token requests", i, v, tokens.count())
		}
	}

	if want := []string{"Bearer t1", "Bearer t1", "Bearer t2", "Bearer t2", "Bearer t3"}; !slices.Equal(auth.auth, want) {
		t.Fatalf("sent %v", auth.auth)
	}
}

// TestClientCredentialForms: the client credential goes in the header or
// the body, never both (RFC 6749 §2.3.1).
func TestClientCredentialForms(t *testing.T) {
	for _, post := range []bool{false, true} {
		tokens := &fakeTokens{status: http.StatusOK, body: tokenBody}
		cc := startTokens(t, tokens)
		cc.Post = post

		s, err := clientcreds.New(cc)
		if err != nil {
			t.Fatal(err)
		}

		if tok, err := s.Get(t.Context()); err != nil || tok != "t1" {
			t.Fatalf("%q %v", tok, err)
		}

		want := url.Values{"grant_type": {"client_credentials"}, "scope": {"nauthilus:authenticate nauthilus:lookup_identity"}}
		header := "Basic c3dpdGNoK3Bvc3Q6cyUzQWVjcmV0"

		if post {
			want.Set("client_id", "switch post")
			want.Set("client_secret", "s:ecret")

			header = ""
		}

		if tokens.forms[0].Encode() != want.Encode() || tokens.basic[0] != header {
			t.Errorf("post=%v: form %v, header %q", post, tokens.forms[0], tokens.basic[0])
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
		"comma":           {http.StatusOK, `{"access_token":"t%d,x","token_type":"Bearer"}`, CauseUnavailable},
		"padding inside":  {http.StatusOK, `{"access_token":"t=%d","token_type":"Bearer"}`, CauseUnavailable},
		"second document": {http.StatusOK, tokenBody + `{}`, CauseUnavailable},
		"oversized":       {http.StatusOK, tokenBody + strings.Repeat(" ", 64<<10), CauseUnavailable},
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

	s, err := clientcreds.New(startTokens(t, tokens))
	if err != nil {
		t.Fatal(err)
	}

	var (
		wg  sync.WaitGroup
		got = make([]string, 4)
	)

	for i := range got {
		wg.Go(func() {
			tok, err := s.Get(t.Context())
			if err != nil {
				t.Error(err)
			}

			got[i] = tok
		})
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	if _, err := s.Get(ctx); status.Code(err) != codes.DeadlineExceeded {
		t.Errorf("deadline: %v", err)
	}

	wg.Wait()

	// The call that gave up may have been the first one.
	if n := tokens.count(); n > 2 || len(slices.Compact(got)) != 1 {
		t.Fatalf("%d token requests, tokens %v", n, got)
	}
}

// TestClientCredentialsShortLife: a token that lives less than twice the
// skew is used for half its life.
func TestClientCredentialsShortLife(t *testing.T) {
	tokens := &fakeTokens{status: http.StatusOK, body: `{"access_token":"t%d","token_type":"bearer","expires_in":20}`}
	cc := startTokens(t, tokens)
	now := testNow
	cc.Now = func() time.Time { return now }

	s, err := clientcreds.New(cc)
	if err != nil {
		t.Fatal(err)
	}

	for i, step := range []time.Duration{0, 9 * time.Second, time.Second} {
		now = now.Add(step)

		if tok, err := s.Get(t.Context()); err != nil || (tok == "t1") != (i < 2) {
			t.Fatalf("step %d: %q %v", i, tok, err)
		}
	}
}

// TestClientCredentialsLateRefusal: a refusal of an old token that
// arrives after a renewal leaves the newer token in use.
func TestClientCredentialsLateRefusal(t *testing.T) {
	tokens := &fakeTokens{status: http.StatusOK, body: tokenBody}
	cc := startTokens(t, tokens)
	now := &clock{now: testNow}
	cc.Now = now.Now

	auth := &fakeAuth{err: status.Error(codes.Unauthenticated, "key changed"), delay: 300 * time.Millisecond}
	addr, ca := startAuth(t, auth)
	p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.BasicUser, c.BasicPassword, c.Client = "", "", &cc })

	late := make(chan Verdict)

	go func() { late <- check(p, 5*time.Second) }()

	for auth.calls() == 0 {
		time.Sleep(time.Millisecond)
	}

	now.add(300 * time.Second)

	if tok, err := p.tokens.Get(t.Context()); err != nil || tok != "t2" {
		t.Fatalf("renewal: %q %v", tok, err)
	}

	if v := <-late; v.Cause != CauseServiceAuth {
		t.Fatalf("refused call: %+v", v)
	}

	if tok, err := p.tokens.Get(t.Context()); err != nil || tok != "t2" || tokens.count() != 2 {
		t.Fatalf("after the late refusal: %q %v, %d requests", tok, err, tokens.count())
	}
}

// TestClientCredentialsSlowResponse: the life counts from the request, so
// a slow response shortens the use of its token, and one that outlived
// its token gives none.
func TestClientCredentialsSlowResponse(t *testing.T) {
	for _, test := range []struct {
		took time.Duration
		use  time.Duration // from the response
		err  bool
	}{{10 * time.Second, 260 * time.Second, false}, {300 * time.Second, 0, true}} {
		tokens := &fakeTokens{status: http.StatusOK, body: tokenBody}
		cc := startTokens(t, tokens)
		now := &clock{now: testNow}
		cc.Now = now.Now
		tokens.onRequest = func() { now.add(test.took) }

		s, err := clientcreds.New(cc)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := s.Get(t.Context()); (err != nil) != test.err {
			t.Fatalf("took %v: %v", test.took, err)
		}

		if left := s.Until().Sub(now.Now()); !test.err && left != test.use {
			t.Errorf("took %v: used for %v, want %v", test.took, left, test.use)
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
