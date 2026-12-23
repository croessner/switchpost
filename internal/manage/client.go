//go:build unix

package manage

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
)

// Client calls the management API of one queue manager. It connects only
// to a socket the expected user serves, so a socket another user bound in
// a shared runtime directory never sees a request.
type Client struct {
	Socket string
	Server uint32
	// Timeout bounds one call; default 30s.
	Timeout time.Duration
	// Hint is added to a refusal of the socket's owner, to say where the
	// expected server user ID comes from.
	Hint string
	// Remote, host:port, calls an admin.remote listener over HTTPS with
	// TLS, which must verify the server and present a client certificate
	// (M4.5 WP-2d); Socket and Server are then unused.
	Remote string
	TLS    *tls.Config
	// Instance, when set, is sent as InstanceHeader: a queue manager of
	// another instance refuses the request.
	Instance string
}

// APIError is a refusal the server answered with its stable code.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

func (c *Client) http() *http.Client {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	if c.Remote != "" {
		return &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{Proxy: nil, TLSClientConfig: c.TLS, DisableKeepAlives: true, ForceAttemptHTTP2: false},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				ic, err := ipc.Dial(ctx, c.Socket, timeout, c.Server)
				if err != nil {
					if c.Hint != "" && errors.Is(err, ipc.ErrServerRefused) {
						return nil, fmt.Errorf("%w (%s)", err, c.Hint)
					}

					return nil, err
				}

				return ic.NetConn(), nil
			},
			DisableKeepAlives: true,
		},
	}
}

// Status is GET /v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status

	return s, c.Call(ctx, http.MethodGet, "/v1/status", nil, &s)
}

// Call sends one request and decodes the answer into out, or returns an APIError.
func (c *Client) Call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader

	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}

		rd = bytes.NewReader(b)
	}

	base, target := "http://switchpost-admin", "admin socket "+c.Socket
	if c.Remote != "" {
		if c.TLS == nil {
			return errors.New("remote administration needs a TLS client configuration")
		}

		base, target = "https://"+c.Remote, "admin listener "+c.Remote
	}

	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if c.Instance != "" {
		req.Header.Set(InstanceHeader, c.Instance)
	}

	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusOK {
		var p Problem
		if json.Unmarshal(b, &p) != nil || p.Error.Code == "" {
			return &APIError{Status: resp.StatusCode, Code: "http_" + resp.Status, Message: "unexpected answer"}
		}

		return &APIError{Status: resp.StatusCode, Code: p.Error.Code, Message: p.Error.Message}
	}

	return json.Unmarshal(b, out)
}

// CheckConfig plans the configuration candidate on disk without
// activating it.
func (c *Client) CheckConfig(ctx context.Context) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.Call(ctx, http.MethodPost, "/v1/config/check", struct{}{}, &p)
}

// Activate activates the configuration candidate on disk with an audited
// reason, if expected is still the active generation.
func (c *Client) Activate(ctx context.Context, reason, expected string) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.Call(ctx, http.MethodPost, "/v1/config/activate", Activation{Reason: reason, ExpectedGeneration: expected}, &p)
}

// Prepare builds the configuration candidate on disk without serving it.
func (c *Client) Prepare(ctx context.Context) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.Call(ctx, http.MethodPost, "/v1/config/prepare", struct{}{}, &p)
}

// Publish serves the prepared candidate of revision, if expected is still the active
// generation.
func (c *Client) Publish(ctx context.Context, reason, expected, revision string) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.Call(ctx, http.MethodPost, "/v1/config/activate", Activation{Reason: reason, ExpectedGeneration: expected, Revision: revision}, &p)
}

// Rollback returns to the configuration before the active one.
func (c *Client) Rollback(ctx context.Context, reason, expected string) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.Call(ctx, http.MethodPost, "/v1/config/rollback", Activation{Reason: reason, ExpectedGeneration: expected}, &p)
}

// Discard drops a prepared candidate.
func (c *Client) Discard(ctx context.Context) (ConfigHistory, error) {
	var h ConfigHistory

	return h, c.Call(ctx, http.MethodPost, "/v1/config/discard", struct{}{}, &h)
}

// ConfigHistory lists what happened to the configuration since the start.
func (c *Client) ConfigHistory(ctx context.Context) (ConfigHistory, error) {
	var h ConfigHistory

	return h, c.Call(ctx, http.MethodGet, "/v1/config/history", nil, &h)
}

// Map asks the active generation's map for one key.
func (c *Client) Map(ctx context.Context, name, key string) (MapAnswer, error) {
	var a MapAnswer

	return a, c.Call(ctx, http.MethodGet, "/v1/maps/"+url.PathEscape(name)+"?"+url.Values{"key": {key}}.Encode(), nil, &a)
}
