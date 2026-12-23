package relay

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// login runs one handoff and returns its status.
func login(t *testing.T, c *Client) codes.Code {
	t.Helper()

	res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked)

	return status.Code(res.Err)
}

// TestSecretRotation (ARCHITECTURE "Service authentication on the internal
// gRPC relay host", acceptance tests): old and new key on one channel
// before, during and after the overlap, whose end is absolute.
func TestSecretRotation(t *testing.T) {
	f := newFixture(t, nil)
	end := f.clock().Add(time.Hour)

	f.reg.Services["west"].Secret, f.reg.Services["west"].Previous, f.reg.Services["west"].PreviousUntil = []byte(secretB), []byte(secretA), end

	old, current := f.client(nil), f.client(func(c *ClientConfig) { c.Secret = secretB })

	for _, step := range []struct {
		at       time.Time
		old, new codes.Code
	}{
		{end.Add(-time.Second), codes.OK, codes.OK},
		{end, codes.Unauthenticated, codes.OK},
		{end.Add(time.Hour), codes.Unauthenticated, codes.OK},
	} {
		f.set(func() { f.now = step.at })

		if o, n := login(t, old), login(t, current); o != step.old || n != step.new {
			t.Errorf("at %v: old key %v, new key %v", step.at.Sub(end), o, n)
		}
	}

	if n := f.conns(); n != 2 {
		t.Fatalf("%d connections: the channels were not reused", n)
	}
}

// TestLogins: a missing, wrong, foreign, ambiguous or unpermitted login
// names no service, each permission stands alone, and no credential reaches
// the log.
func TestLogins(t *testing.T) {
	f := newFixture(t, nil)

	for name, tc := range map[string]struct {
		edit func(*ClientConfig)
		code codes.Code
	}{
		"wrong secret":        {func(c *ClientConfig) { c.Secret = secretB }, codes.Unauthenticated},
		"short secret":        {func(c *ClientConfig) { c.Secret = "x" }, codes.Unauthenticated},
		"unknown service":     {func(c *ClientConfig) { c.Service = "east" }, codes.Unauthenticated},
		"health only":         {func(c *ClientConfig) { c.Service, c.Secret = "probe", secretB }, codes.PermissionDenied},
		"no credential":       {func(c *ClientConfig) { c.Method = MethodMTLS }, codes.Unauthenticated},
		"method of a service": {func(c *ClientConfig) { c.Service = "cert" }, codes.Unauthenticated},
	} {
		if code := login(t, f.client(tc.edit)); code != tc.code {
			t.Errorf("%s: %v, want %v", name, code, tc.code)
		}
	}

	ctx := metadata.AppendToOutgoingContext(t.Context(), metaService, "west", metaSecret, secretA, metaBearer, "Bearer x")
	if _, err := f.client(nil).api.Health(ctx, &relayv1.HealthRequest{DestinationInstance: "egress"}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("two credentials: %v", err)
	}

	ctx = metadata.AppendToOutgoingContext(t.Context(), metaService, "west", metaSecret, secretA, metaSecret, secretA)
	if _, err := f.client(nil).api.Health(ctx, &relayv1.HealthRequest{DestinationInstance: "egress"}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("a repeated credential: %v", err)
	}

	if ok, err := f.client(func(c *ClientConfig) { c.Service, c.Secret = "probe", secretB }).Health(t.Context(), "egress"); !ok || err != nil {
		t.Errorf("health: %v %v", ok, err)
	}

	if len(f.contents()) != 0 {
		t.Error("a refused login handed a message over")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if l := f.log.String(); strings.Contains(l, secretA) || strings.Contains(l, secretB) || !strings.Contains(l, "wrong secret") {
		t.Errorf("log: %s", l)
	}
}

// TestCertificate: a verified leaf names exactly one service; another
// issuer, no certificate, two services or a different stated ID name none,
// and a service reaches its domains only.
func TestCertificate(t *testing.T) {
	f := newFixture(t, nil)

	with := func(name string, edit func(*ClientConfig)) *Client {
		return f.client(func(c *ClientConfig) {
			c.Method, c.Service = MethodMTLS, "cert"
			c.TLS.Certificates = []tls.Certificate{f.ca.Client(t, name).Cert}

			if edit != nil {
				edit(c)
			}
		})
	}

	if code := login(t, with("cert.test", nil)); code != codes.OK {
		t.Fatalf("valid certificate: %v", code)
	}

	if code := login(t, with("cert.test", func(c *ClientConfig) { c.Service = "west" })); code != codes.Unauthenticated {
		t.Errorf("stated another service: %v", code)
	}

	if code := login(t, with("unknown.test", nil)); code != codes.Unauthenticated {
		t.Errorf("unknown name: %v", code)
	}

	if code := login(t, with("cert.test", func(c *ClientConfig) { c.TLS.Certificates = nil })); code != codes.Unauthenticated {
		t.Errorf("no certificate: %v", code)
	}

	res, _ := with("cert.test", nil).Handoff(t.Context(), begin("one@dest.test", "one@other.test"), strings.NewReader(mail), risked)
	if outcomes(res) != "accepted/final permanent/rcpt" {
		t.Errorf("domains: %s", outcomes(res))
	}

	// A client CA withdrawn by a reload ends the trust in open channels too.
	open, trusted := with("cert.test", nil), f.reg.ClientCAs
	if code := login(t, open); code != codes.OK {
		t.Fatalf("before the withdrawal: %v", code)
	}

	f.set(func() { f.reg.ClientCAs = testpki.NewCA(t, "new CA").Pool() })

	if code := login(t, open); code != codes.Unauthenticated {
		t.Errorf("after the client CA's withdrawal: %v", code)
	}

	f.set(func() { f.reg.ClientCAs = trusted })

	f.reg.Services["twin"] = &Service{ID: "twin", Methods: []string{MethodMTLS}, Permissions: []string{PermSubmit}, DNSSANs: []string{"CERT.test"}, IPSANs: []net.IP{net.ParseIP("192.0.2.1")}, Queues: []string{"submission"}}

	if code := login(t, with("cert.test", nil)); code != codes.Unauthenticated {
		t.Errorf("a name of two services: %v", code)
	}
}

// issuer is an OpenID provider with one signing key.
type issuer struct {
	srv  *httptest.Server
	key  *ecdsa.PrivateKey
	rsa  *rsa.PrivateKey
	down atomic.Bool
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newIssuer(t *testing.T) *issuer {
	t.Helper()

	i := &issuer{}

	var err error
	if i.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}

	if i.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}

	i.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if i.down.Load() {
			w.WriteHeader(http.StatusBadGateway)

			return
		}

		if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": i.srv.URL, "jwks_uri": i.srv.URL + "/keys"})

			return
		}

		pt, _ := i.key.PublicKey.Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "EC", "kid": "e", "crv": "P-256", "x": b64(pt[1:33]), "y": b64(pt[33:])},
			{"kty": "RSA", "kid": "r", "n": b64(i.rsa.N.Bytes()), "e": b64(big.NewInt(int64(i.rsa.E)).Bytes())},
		}})
	}))
	t.Cleanup(i.srv.Close)

	return i
}

// token signs claims with alg, "none" leaving the signature out.
func (i *issuer) token(t *testing.T, alg, kid string, claims map[string]any) string {
	t.Helper()

	typ := "at+jwt"
	if v, ok := claims["test-typ"].(string); ok {
		typ = v
	}

	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": typ})
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))

	switch alg {
	case "ES256":
		r, s, err := ecdsa.Sign(rand.Reader, i.key, sum[:])
		if err != nil {
			t.Fatal(err)
		}

		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])

		return input + "." + b64(sig)
	case "RS256":
		sig, err := rsa.SignPKCS1v15(rand.Reader, i.rsa, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}

		return input + "." + b64(sig)
	}

	return input + "."
}

// TestAccessTokens: a token counts with a current signature of the issuer,
// its audience, subject, scope and times only; known keys outlast the
// issuer's outage, the token's own end does not move.
func TestAccessTokens(t *testing.T) {
	i, now := newIssuer(t), time.Now()
	clock := func() time.Time { return now }
	v := NewJWTVerifier(JWTConfig{Issuer: i.srv.URL, Audience: "egress", Subject: "west", Scope: "relay.submit", HTTP: i.srv.Client(), Now: clock})

	claims := func(edit func(map[string]any)) map[string]any {
		c := map[string]any{"iss": i.srv.URL, "aud": []string{"other", "egress"}, "sub": "west", "scope": "a relay.submit", "exp": now.Add(5 * time.Minute).Unix(), "nbf": now.Unix(), "iat": now.Unix(), "jti": "1", "client_id": "west"}
		if edit != nil {
			edit(c)
		}

		return c
	}

	good := i.token(t, "ES256", "e", claims(nil))

	for name, tok := range map[string]string{"ES256": good, "RS256": i.token(t, "RS256", "r", claims(func(c map[string]any) { c["aud"] = "egress" }))} {
		if err := v.Verify(t.Context(), tok); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	parts := strings.Split(good, ".")

	for name, tok := range map[string]string{
		"none":           i.token(t, "none", "e", claims(nil)),
		"key confusion":  i.token(t, "RS256", "e", claims(nil)),
		"unknown key":    i.token(t, "ES256", "x", claims(nil)),
		"altered":        parts[0] + "." + b64([]byte(`{"iss":"x"}`)) + "." + parts[2],
		"expired":        i.token(t, "ES256", "e", claims(func(c map[string]any) { c["exp"] = now.Unix() })),
		"no end":         i.token(t, "ES256", "e", claims(func(c map[string]any) { delete(c, "exp") })),
		"not yet":        i.token(t, "ES256", "e", claims(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() })),
		"other audience": i.token(t, "ES256", "e", claims(func(c map[string]any) { c["aud"] = "other" })),
		"other subject":  i.token(t, "ES256", "e", claims(func(c map[string]any) { c["sub"] = "east" })),
		"other issuer":   i.token(t, "ES256", "e", claims(func(c map[string]any) { c["iss"] = "https://x.test" })),
		"scope":          i.token(t, "ES256", "e", claims(func(c map[string]any) { c["scope"] = "relay.submitter" })),
		"ID token":       i.token(t, "ES256", "e", claims(func(c map[string]any) { c["test-typ"] = "JWT" })),
		"no type":        i.token(t, "ES256", "e", claims(func(c map[string]any) { c["test-typ"] = "" })),
		"no client":      i.token(t, "ES256", "e", claims(func(c map[string]any) { delete(c, "client_id") })),
		"future issue":   i.token(t, "ES256", "e", claims(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() })),
		"no token":       "x",
	} {
		if v.Verify(t.Context(), tok) == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	i.down.Store(true)

	now = now.Add(4 * time.Minute)

	if err := v.Verify(t.Context(), good); err != nil {
		t.Errorf("during the issuer's outage: %v", err)
	}

	now = now.Add(time.Minute)

	if v.Verify(t.Context(), good) == nil {
		t.Error("the token outlived its end")
	}

	now = now.Add(keysFor)

	if v.Verify(t.Context(), i.token(t, "ES256", "e", claims(nil))) == nil {
		t.Error("keys used past their bound")
	}
}

// TestRotationAcrossRestart: a server started during the overlap ends the previous key
// at the same absolute time.
func TestRotationAcrossRestart(t *testing.T) {
	var end time.Time

	for _, restarted := range []bool{false, true} {
		f := newFixture(t, nil)
		if !restarted {
			end = f.clock().Add(time.Hour)
		} else {
			f.set(func() { f.now = end.Add(-time.Minute) })
		}

		w := f.reg.Services["west"]
		w.Secret, w.Previous, w.PreviousUntil = []byte(secretB), []byte(secretA), end
		old := f.client(nil)

		if c := login(t, old); c != codes.OK {
			t.Fatalf("restarted %v: old key %v before its end", restarted, c)
		}

		f.set(func() { f.now = end })

		if c := login(t, old); c != codes.Unauthenticated {
			t.Fatalf("restarted %v: old key %v at its end", restarted, c)
		}
	}
}
