//go:build unix

package mcpserver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxIntrospection bounds an answer of the issuer.
const maxIntrospection = 64 << 10

var (
	// errInactive refuses a token the issuer does not accept (any more).
	errInactive = errors.New("token inactive")
	// errIssuer says that the issuer gave no usable answer.
	errIssuer = errors.New("token introspection unavailable")
)

// introspector asks the issuer about one token (RFC 7662) and returns the
// claims of an active one.
type introspector interface {
	introspect(ctx context.Context, token string) (map[string]any, error)
}

// issuer is the introspection endpoint of the authorization server.
type issuer struct {
	url, auth string
	timeout   time.Duration
	client    *http.Client
}

func newIssuer(endpoint, id, secret string, timeout time.Duration, cfg *tls.Config) *issuer {
	// RFC 6749 §2.3.1: both parts are form-encoded before Basic encoding.
	r := &http.Request{Header: http.Header{}}
	r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))

	return &issuer{
		url: endpoint, auth: r.Header.Get("Authorization"), timeout: timeout,
		client: &http.Client{
			Transport: &http.Transport{Proxy: nil, TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second},
			// A redirect could carry the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (i *issuer) close() { i.client.CloseIdleConnections() }

func (i *issuer) introspect(ctx context.Context, token string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()

	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}

	r, err := http.NewRequestWithContext(ctx, http.MethodPost, i.url, strings.NewReader(form.Encode())) //nolint:gosec // the URL is configuration
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIssuer, err)
	}

	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Authorization", i.auth)

	resp, err := i.client.Do(r) //nolint:gosec // the URL is configuration
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIssuer, err)
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospection+1))

	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errIssuer, err)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: status %d", errIssuer, resp.StatusCode)
	case len(b) > maxIntrospection:
		return nil, fmt.Errorf("%w: the answer is too large", errIssuer)
	}

	var claims map[string]any

	// The decoder's error could quote the answer.
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()

	if dec.Decode(&claims) != nil {
		return nil, fmt.Errorf("%w: the answer is no JSON object", errIssuer)
	}

	active, ok := claims["active"].(bool)
	if !ok {
		return nil, fmt.Errorf("%w: the answer does not say whether the token is active", errIssuer)
	}

	if !active {
		return nil, errInactive
	}

	return claims, nil
}
