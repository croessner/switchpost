// Package clientcreds obtains a service's own access token with the OAuth
// 2.0 client credentials grant (RFC 6749 §4.4) and caches it: for the login at
// Nauthilus and at an internal relay host.
package clientcreds

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Config describes the grant that obtains SwitchPost's own access token with the OAuth
// 2.0 client credentials grant (RFC 6749 §4.4).
type Config struct {
	// TokenURL is the https token endpoint.
	TokenURL string
	// TLS verifies the endpoint; nil uses the system roots.
	TLS                    *tls.Config
	ClientID, ClientSecret string
	// Post sends the client credential in the request body
	// (client_secret_post) instead of the Authorization header.
	Post   bool
	Scopes []string
	// Now is the clock; default time.Now.
	Now func() time.Time
}

const (
	// maxTokenResponseBytes bounds a token response.
	maxTokenResponseBytes = 64 << 10
	// Skew ends the use of a token before it expires; a token that
	// lives less than twice as long is used for half its life.
	Skew = 30 * time.Second
	// defaultTokenLife applies to a response without expires_in, which
	// RFC 6749 §5.1 only recommends.
	defaultTokenLife = time.Minute
)

// Source caches one token. The slot is a lock a waiting call leaves
// when its context ends, so one slow request never holds the others
// beyond their own time.
type Source struct {
	c      Config
	client *http.Client
	slot   chan struct{}

	token string
	until time.Time
}

// New returns the source of c; it asks for the first token with the first
// Get.
func New(c Config) (*Source, error) {
	u, err := url.Parse(c.TokenURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("clientcreds: the token URL must use https")
	}

	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, errors.New("clientcreds: the grant needs a client ID and a client secret")
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	tr := &http.Transport{TLSClientConfig: c.TLS, Proxy: nil, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}

	return &Source{
		c: c, slot: make(chan struct{}, 1),
		client: &http.Client{
			Transport: tr,
			// A redirect could carry the client credential elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// GetRequestMetadata sends the current token, only over TLS.
func (s *Source) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	token, err := s.Get(ctx)
	if err != nil {
		return nil, err
	}

	if used, ok := ctx.Value(UsedToken{}).(*atomic.Pointer[string]); ok {
		used.Store(&token)
	}

	return map[string]string{"authorization": "Bearer " + token}, nil
}

// UsedToken is the context key (holding an *atomic.Pointer[string]) under which a call learns the token it
// sent.
type UsedToken struct{}

// RequireTransportSecurity keeps the token off plaintext connections.
func (s *Source) RequireTransportSecurity() bool { return true }

func (s *Source) lock(ctx context.Context) error {
	select {
	case s.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	}
}

func (s *Source) unlock() { <-s.slot }

// Get returns a token that is still valid, requesting one when needed.
func (s *Source) Get(ctx context.Context) (string, error) {
	if err := s.lock(ctx); err != nil {
		return "", err
	}
	defer s.unlock()

	if s.token != "" && s.c.Now().Before(s.until) {
		return s.token, nil
	}

	// The life counts from the response (RFC 6749 §5.1), which came no
	// earlier than the request.
	start := s.c.Now()
	s.token = ""

	token, life, err := s.request(ctx)
	if err != nil {
		return "", err
	}

	if !s.c.Now().Before(start.Add(life)) {
		return "", status.Error(codes.Unavailable, "token expired on arrival")
	}

	s.token, s.until = token, start.Add(max(life-Skew, life/2))

	return token, nil
}

// Refused drops token after the peer refused it, such as after a key
// change; the next call requests a new one. A newer token stays.
func (s *Source) Refused(ctx context.Context, token string) {
	if s.lock(ctx) != nil {
		return
	}
	defer s.unlock()

	if s.token == token {
		s.token = ""
	}
}

// request performs the grant. Its errors carry no remote text: a refused
// client credential is Unauthenticated, anything else Unavailable.
func (s *Source) request(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(s.c.Scopes) > 0 {
		form.Set("scope", strings.Join(s.c.Scopes, " "))
	}

	if s.c.Post {
		form.Set("client_id", s.c.ClientID)
		form.Set("client_secret", s.c.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, status.Error(codes.Unavailable, "token request")
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	if !s.c.Post {
		// RFC 6749 §2.3.1: both parts are form-encoded before Basic encoding.
		req.SetBasicAuth(url.QueryEscape(s.c.ClientID), url.QueryEscape(s.c.ClientSecret))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, status.FromContextError(ctx.Err()).Err()
		}

		return "", 0, status.Error(codes.Unavailable, "token endpoint")
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return "", 0, status.Error(codes.Unauthenticated, "token refused")
	default:
		return "", 0, status.Error(codes.Unavailable, "token endpoint")
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil || len(raw) > maxTokenResponseBytes {
		return "", 0, status.Error(codes.Unavailable, "token response")
	}

	return tokenResponse(raw)
}

// tokenResponse reads a successful token response (RFC 6749 §5.1).
func tokenResponse(raw []byte) (string, time.Duration, error) {
	var t struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   *int64 `json:"expires_in"`
	}

	if json.Unmarshal(raw, &t) != nil || !b64token.MatchString(t.AccessToken) || !strings.EqualFold(t.TokenType, "Bearer") {
		return "", 0, status.Error(codes.Unavailable, "token response")
	}

	life := defaultTokenLife

	if t.ExpiresIn != nil {
		if *t.ExpiresIn <= 0 {
			return "", 0, status.Error(codes.Unavailable, "token response")
		}

		life = time.Duration(min(*t.ExpiresIn, int64(24*time.Hour/time.Second))) * time.Second
	}

	return t.AccessToken, life, nil
}

// b64token is the Bearer credential syntax (RFC 6750 §2.1).
var b64token = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// Until is when the cached token is given up; zero without one.
func (s *Source) Until() time.Time { return s.until }

// Close ends idle connections to the token endpoint.
func (s *Source) Close() { s.client.CloseIdleConnections() }
