// Package profile builds the Nauthilus clients of a nauthilus.profiles entry.
// Secrets are read here. Errors name the field, never a path or file content.
package profile

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/nauthilus"
)

// Password is the client of the password path, nil if the profile has none.
func Password(p config.NauthilusPassword, profiles map[string]config.TLSProfile) (*nauthilus.Password, error) {
	if p.Endpoint == "" {
		return nil, nil //nolint:nilnil // no such path
	}

	pw, err := password(p, profiles)
	if err != nil {
		return nil, fmt.Errorf("nauthilus password path: %w", err)
	}

	return pw, nil
}

func password(p config.NauthilusPassword, profiles map[string]config.TLSProfile) (*nauthilus.Password, error) {
	host := p.ServerName
	if host == "" {
		host, _, _ = net.SplitHostPort(p.Endpoint)
	}

	tc, err := credfile.ClientTLS(profiles[string(p.TLSProfile)], host)
	if err != nil {
		return nil, err
	}

	c := nauthilus.PasswordConfig{Endpoint: p.Endpoint, TLS: tc, UniqueUserID: p.AccountIDSource == "unique_user_id_field", Tenant: p.Tenant}

	switch p.ServiceAuth.Method {
	case "basic":
		if c.BasicUser, err = credfile.ReadSecret(p.ServiceAuth.Username, "nauthilus.username"); err != nil {
			return nil, err
		}

		c.BasicPassword, err = credfile.ReadSecret(p.ServiceAuth.Password, "nauthilus.password")
	case "bearer":
		c.Bearer, err = credfile.ReadSecret(p.ServiceAuth.Token, "nauthilus.token")
	case "client_credentials":
		c.Client, err = clientCredentials(p.ServiceAuth, profiles[string(p.TLSProfile)])
	}

	if err != nil {
		return nil, err
	}

	return nauthilus.NewPassword(c)
}

// clientCredentials reads the grant's credential; the token endpoint is
// verified under its own name with the path's TLS profile.
func clientCredentials(sa config.NauthilusServiceAuth, p config.TLSProfile) (*nauthilus.ClientCredentials, error) {
	u, err := url.Parse(sa.TokenURL)
	if err != nil {
		return nil, errors.New("invalid token URL")
	}

	c := &nauthilus.ClientCredentials{TokenURL: sa.TokenURL, Post: sa.ClientAuth == "client_secret_post", Scopes: sa.Scopes}

	if c.TLS, err = credfile.ClientTLS(p, u.Hostname()); err != nil {
		return nil, err
	}

	if c.ClientID, err = credfile.ReadSecret(sa.ClientID, "nauthilus.client_id"); err != nil {
		return nil, err
	}

	if c.ClientSecret, err = credfile.ReadSecret(sa.ClientSecret, "nauthilus.client_secret"); err != nil {
		return nil, err
	}

	return c, nil
}

// OAuth is the client of the token introspection, nil if the profile has none.
func OAuth(o config.NauthilusOAuth, profiles map[string]config.TLSProfile) (*nauthilus.OAuth, error) {
	if o.IntrospectionURL == "" {
		return nil, nil //nolint:nilnil // no such path
	}

	tok, err := oauth(o, profiles)
	if err != nil {
		return nil, fmt.Errorf("nauthilus OAuth path: %w", err)
	}

	return tok, nil
}

func oauth(o config.NauthilusOAuth, profiles map[string]config.TLSProfile) (*nauthilus.OAuth, error) {
	u, err := url.Parse(o.IntrospectionURL)
	if err != nil {
		return nil, errors.New("invalid introspection URL")
	}

	var tc *tls.Config

	if o.TLSProfile != "" {
		if tc, err = credfile.ClientTLS(profiles[string(o.TLSProfile)], u.Hostname()); err != nil {
			return nil, err
		}
	}

	c := nauthilus.OAuthConfig{URL: o.IntrospectionURL, TLS: tc, AccountClaim: o.AccountClaim, Issuer: o.Issuer, Audience: o.Audience, Scope: o.Scope}

	if c.ClientID, err = credfile.ReadSecret(o.ServiceAuth.ClientID, "nauthilus.client_id"); err != nil {
		return nil, err
	}

	if c.ClientSecret, err = credfile.ReadSecret(o.ServiceAuth.ClientSecret, "nauthilus.client_secret"); err != nil {
		return nil, err
	}

	return nauthilus.NewOAuth(c)
}
