package nauthilus

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
}
