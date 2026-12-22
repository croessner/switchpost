package nauthilus

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clientcreds"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/authv1"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// TestSyntheticServerGrant: the rehearsal service admits a token from its
// own token endpoint, for either form of the client credential, and no
// other.
func TestSyntheticServerGrant(t *testing.T) {
	const secret = "s+e:c%72 ret"

	s := nauthilustest.Start(t, "switchpost", secret, map[string]nauthilustest.Identity{"anna@example.test": {Password: "user-secret", Account: "a1"}})

	id := httptest.NewTLSServer(http.HandlerFunc(s.Token))
	t.Cleanup(id.Close)

	trust := func(c *PasswordConfig) *tls.Config {
		c.TLS = &tls.Config{RootCAs: s.CA.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}

		pool := id.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

		return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	for name, test := range map[string]struct {
		secret string
		post   bool
		want   Result
	}{
		"basic": {secret, false, OK},
		"post":  {secret, true, OK},
		"wrong": {"other", true, Unavailable},
	} {
		p := newPassword(t, s.Addr, s.CA, func(c *PasswordConfig) {
			c.BasicUser, c.BasicPassword = "", ""
			c.Client = &ClientCredentials{TokenURL: id.URL, ClientID: "switchpost", ClientSecret: test.secret, Post: test.post, TLS: trust(c)}
		})
		if v := check(p, 5*time.Second); v.Result != test.want {
			t.Errorf("%s: %+v", name, v)
		}
	}

	forged := newPassword(t, s.Addr, s.CA, func(c *PasswordConfig) {
		trust(c)

		c.BasicUser, c.BasicPassword, c.Bearer = "", "", "forged"
	})
	if v := check(forged, 5*time.Second); v.Cause != CauseServiceAuth {
		t.Errorf("forged token: %+v", v)
	}

	// An issued token counts only with its scheme.
	token := grantToken(t, id, "switchpost", secret)
	for header, want := range map[string]codes.Code{"Bearer " + token: codes.OK, token: codes.Unauthenticated} {
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", header))
		if _, err := s.Authenticate(ctx, &authv1.AuthRequest{Username: "anna@example.test", Password: "user-secret"}); status.Code(err) != want {
			t.Errorf("scheme %v: %v", header != token, err)
		}
	}
}

// grantToken asks the synthetic endpoint for a token.
func grantToken(t *testing.T, id *httptest.Server, client, secret string) string {
	t.Helper()

	src, err := clientcreds.New(ClientCredentials{TokenURL: id.URL, ClientID: client, ClientSecret: secret, Post: true, TLS: id.Client().Transport.(*http.Transport).TLSClientConfig})
	if err != nil {
		t.Fatal(err)
	}

	token, err := src.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return token
}
