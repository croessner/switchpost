//go:build unix

package admin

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
	"strconv"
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

	return s, c.call(ctx, http.MethodGet, "/v1/status", nil, &s)
}

// Job is GET /v1/jobs/{qid}.
func (c *Client) Job(ctx context.Context, qid string) (Job, error) {
	var j Job

	return j, c.call(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(qid), nil, &j)
}

// Hold is POST /v1/jobs/{qid}/hold, Release its counterpart.
func (c *Client) Hold(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	return r, c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/hold", m, &r)
}

// Release is POST /v1/jobs/{qid}/release.
func (c *Client) Release(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	return r, c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/release", m, &r)
}

// Retry is POST /v1/jobs/{qid}/retry, Cancel its /cancel (M16.2).
func (c *Client) Retry(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	return r, c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/retry", m, &r)
}

// Cancel is POST /v1/jobs/{qid}/cancel.
func (c *Client) Cancel(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	return r, c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/cancel", m, &r)
}

func span(d time.Duration) string {
	if d == 0 {
		return ""
	}

	return d.String()
}

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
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

// ListOptions filter a job listing; zero values list every job from the
// start, DefaultPage at a time.
type ListOptions struct {
	After string
	Limit int
	State string
	// Held is "true", "false" or empty for both.
	Held string
	// Route and Domain keep jobs with a recipient on that route or at that
	// domain; with State, one recipient has to match all of them. OlderThan and
	// NewerThan compare the age since acceptance (M16.2).
	Route, Domain        string
	OlderThan, NewerThan time.Duration
}

// List reads one page of the job listing.
func (c *Client) List(ctx context.Context, o ListOptions) (JobList, error) {
	q := url.Values{}

	for k, v := range map[string]string{"after": o.After, "state": o.State, "held": o.Held, "route": o.Route, "domain": o.Domain, "older_than": span(o.OlderThan), "newer_than": span(o.NewerThan)} {
		if v != "" {
			q.Set(k, v)
		}
	}

	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}

	path := "/v1/jobs"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}

	var l JobList

	return l, c.call(ctx, http.MethodGet, path, nil, &l)
}

// CopyFailures reads one page of the failure records of automatic copies
// after a sequence number (limit 0: the server's default); pending keeps
// those not yet escalated.
func (c *Client) CopyFailures(ctx context.Context, after int64, limit int, pending bool) (CopyFailureList, error) {
	q := url.Values{}

	if after > 0 {
		q.Set("after", strconv.FormatInt(after, 10))
	}

	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}

	if pending {
		q.Set("pending", "true")
	}

	path := "/v1/copy-failures"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}

	var l CopyFailureList

	return l, c.call(ctx, http.MethodGet, path, nil, &l)
}

// CheckConfig plans the configuration candidate on disk without
// activating it.
func (c *Client) CheckConfig(ctx context.Context) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.call(ctx, http.MethodPost, "/v1/config/check", struct{}{}, &p)
}

// History reads one page of a job's attempt history: the events of up to
// limit recipients from the from-th (limit 0: the server's default).
func (c *Client) History(ctx context.Context, qid string, from, limit int) (History, error) {
	var h History

	v := url.Values{}
	if from > 0 {
		v.Set("from", strconv.Itoa(from))
	}

	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}

	path := "/v1/jobs/" + url.PathEscape(qid) + "/events"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}

	return h, c.call(ctx, http.MethodGet, path, nil, &h)
}

// Explain asks the ops.explain bindings about one page of a job's
// history; question is optional.
func (c *Client) Explain(ctx context.Context, qid, question string, from, limit int) (Explained, error) {
	var e Explained

	v := url.Values{}
	if question != "" {
		v.Set("question", question)
	}

	if from > 0 {
		v.Set("from", strconv.Itoa(from))
	}

	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}

	path := "/v1/jobs/" + url.PathEscape(qid) + "/explain"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}

	return e, c.call(ctx, http.MethodGet, path, nil, &e)
}

// Activate activates the configuration candidate on disk with an audited
// reason, if expected is still the active generation.
func (c *Client) Activate(ctx context.Context, reason, expected string) (ConfigPlan, error) {
	var p ConfigPlan

	return p, c.call(ctx, http.MethodPost, "/v1/config/activate", Activation{Reason: reason, ExpectedGeneration: expected}, &p)
}
