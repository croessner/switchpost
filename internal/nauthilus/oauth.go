package nauthilus

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// OAuthConfig configures the introspection path.
type OAuthConfig struct {
	// URL is the https introspection endpoint.
	URL string
	// TLS verifies the server; nil uses the system roots.
	TLS *tls.Config
	// ClientID and ClientSecret authenticate SwitchPost with
	// client_secret_basic (RFC 6749 §2.3.1).
	ClientID, ClientSecret string
	// AccountClaim names the claim that holds the account ID.
	AccountClaim string
	// Issuer, Audience and Scope, when set, must match the token.
	Issuer, Audience, Scope string
	// Now is the clock; default time.Now.
	Now func() time.Time
}

// OAuth checks XOAUTH2 and OAUTHBEARER bearer tokens.
type OAuth struct {
	c      OAuthConfig
	client *http.Client
	auth   string
}

// maxIntrospectionBytes bounds an introspection response.
const maxIntrospectionBytes = 64 << 10

// NewOAuth prepares the introspection client.
func NewOAuth(c OAuthConfig) (*OAuth, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("nauthilus: the introspection URL must use https")
	}

	if c.ClientID == "" || c.ClientSecret == "" || c.AccountClaim == "" {
		return nil, errors.New("nauthilus: introspection needs a client ID, a client secret and an account claim")
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	tr := &http.Transport{
		TLSClientConfig: c.TLS, Proxy: nil, ForceAttemptHTTP2: true,
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
	}
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}

	// RFC 6749 §2.3.1: both parts are form-encoded before Basic encoding.
	req := &http.Request{Header: http.Header{}}
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))

	return &OAuth{
		c:    c,
		auth: req.Header.Get("Authorization"),
		client: &http.Client{
			Transport: tr,
			// A redirect could carry the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Close releases idle connections.
func (o *OAuth) Close() { o.client.CloseIdleConnections() }

// Check introspects token. authzid, when not empty, must name the account
// or the token's username claim; ctx bounds the call.
func (o *OAuth) Check(ctx context.Context, token, authzid string) Verdict {
	body := url.Values{"token": {token}, "token_type_hint": {"access_token"}}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.c.URL, strings.NewReader(body))
	if err != nil {
		return unavailable(CauseUnavailable)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", o.auth)

	resp, err := o.client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return unavailable(CauseTimeout)
		}

		return unavailable(CauseUnavailable)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return unavailable(CauseServiceAuth)
	case resp.StatusCode != http.StatusOK:
		return unavailable(CauseUnavailable)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospectionBytes+1))
	if err != nil {
		return unavailable(CauseUnavailable)
	}

	if len(raw) > maxIntrospectionBytes {
		return unavailable(CauseContract)
	}

	return o.decide(raw, authzid)
}

// claims are the RFC 7662 §2.2 members SwitchPost reads.
type claims struct {
	Active    *bool           `json:"active"`
	TokenType string          `json:"token_type"`
	Exp       *json.Number    `json:"exp"`
	Nbf       *json.Number    `json:"nbf"`
	Iss       string          `json:"iss"`
	Aud       json.RawMessage `json:"aud"`
	Scope     string          `json:"scope"`
	Username  string          `json:"username"`
}

func (o *OAuth) decide(raw []byte, authzid string) Verdict {
	var c claims

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	if err := dec.Decode(&c); err != nil || c.Active == nil {
		return unavailable(CauseContract)
	}

	if !*c.Active {
		return invalid(CauseInactive)
	}

	if v := o.checkClaims(c); v != nil {
		return *v
	}

	account, ok := claimString(raw, o.c.AccountClaim)
	if !ok || !validAccount(account) {
		return unavailable(CauseContract)
	}

	if authzid != "" && authzid != account && authzid != c.Username {
		return invalid(CauseAuthzIDMismatch)
	}

	return Verdict{Result: OK, Account: account, Cause: CauseOK}
}

// checkClaims checks type, validity period, issuer, audience and scope.
func (o *OAuth) checkClaims(c claims) *Verdict {
	now := o.c.Now().Unix()

	fail := func(r Result, cause string) *Verdict { return &Verdict{Result: r, Cause: cause} }

	switch {
	case c.TokenType != "" && !strings.EqualFold(c.TokenType, "Bearer"):
		return fail(Invalid, CauseWrongTokenType)
	case c.Exp != nil && !before(now, *c.Exp, true):
		return fail(Invalid, CauseExpired)
	case c.Nbf != nil && before(now, *c.Nbf, false):
		return fail(Invalid, CauseNotYetValid)
	case o.c.Issuer != "" && c.Iss != o.c.Issuer:
		return fail(Invalid, CauseWrongIssuer)
	case o.c.Audience != "" && !audience(c.Aud, o.c.Audience):
		return fail(Invalid, CauseWrongAudience)
	case o.c.Scope != "" && !slices.Contains(strings.Fields(c.Scope), o.c.Scope):
		return fail(Invalid, CauseMissingScope)
	}

	return nil
}

// before reports now < t; a malformed time counts as expired (exp) or
// not yet valid (nbf).
func before(now int64, t json.Number, exp bool) bool {
	v, err := t.Float64()
	if err != nil {
		return !exp
	}

	return float64(now) < v
}

// audience accepts a string or an array of strings containing want.
func audience(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}

	var many []string

	return json.Unmarshal(raw, &many) == nil && slices.Contains(many, want)
}

// claimString returns a string claim by name.
func claimString(raw []byte, name string) (string, bool) {
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil {
		return "", false
	}

	var s string
	if v, ok := all[name]; !ok || json.Unmarshal(v, &s) != nil {
		return "", false
	}

	return s, true
}
