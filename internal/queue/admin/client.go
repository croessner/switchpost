//go:build unix

package admin

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/croessner/switchpost/internal/manage"
)

// Client is manage.Client with the queue manager's own operations.
type Client manage.Client

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	return (*manage.Client)(c).Call(ctx, method, path, body, out)
}

// Status is GET /v1/status.
func (c *Client) Status(ctx context.Context) (Status, error) { return (*manage.Client)(c).Status(ctx) }

// CheckConfig plans the configuration candidate on disk without activating it.
func (c *Client) CheckConfig(ctx context.Context) (ConfigPlan, error) {
	return (*manage.Client)(c).CheckConfig(ctx)
}

// Activate activates the configuration candidate on disk with an audited reason, if
// expected is still the active generation.
func (c *Client) Activate(ctx context.Context, reason, expected string) (ConfigPlan, error) {
	return (*manage.Client)(c).Activate(ctx, reason, expected)
}

// Job is GET /v1/jobs/{qid}.
func (c *Client) Job(ctx context.Context, qid string) (Job, error) {
	var j Job

	err := c.call(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(qid), nil, &j)

	return j, err
}

// Hold is POST /v1/jobs/{qid}/hold, Release its counterpart.
func (c *Client) Hold(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	err := c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/hold", m, &r)

	return r, err
}

// Release is POST /v1/jobs/{qid}/release.
func (c *Client) Release(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	err := c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/release", m, &r)

	return r, err
}

// Retry is POST /v1/jobs/{qid}/retry, Cancel its /cancel (M16.2).
func (c *Client) Retry(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	err := c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/retry", m, &r)

	return r, err
}

// Cancel is POST /v1/jobs/{qid}/cancel.
func (c *Client) Cancel(ctx context.Context, qid string, m Mutation) (Result, error) {
	var r Result

	err := c.call(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(qid)+"/cancel", m, &r)

	return r, err
}

func span(d time.Duration) string {
	if d == 0 {
		return ""
	}

	return d.String()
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

	err := c.call(ctx, http.MethodGet, path, nil, &l)

	return l, err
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

	err := c.call(ctx, http.MethodGet, path, nil, &l)

	return l, err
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

	err := c.call(ctx, http.MethodGet, path, nil, &h)

	return h, err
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

	err := c.call(ctx, http.MethodGet, path, nil, &e)

	return e, err
}
