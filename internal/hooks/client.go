package hooks

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/croessner/switchpost/internal/timing"
)

// Config is one registration of this MTA with one scanner.
type Config struct {
	// Label identifies the registration in hook requests (§2.4).
	Label string
	// Name is the MTA instance name; SoftwareVersion may be empty.
	Name, SoftwareVersion string
	// Discovery is the URL of the scanner's discovery document; when
	// empty, Registration is the registration endpoint (§3).
	Discovery, Registration string
	// Origins are other origins the scanner may name (§4.2).
	Origins []string
	// TLS verifies the scanner and may carry a client certificate.
	TLS *tls.Config
	// Loopback permits plain HTTP to a loopback address (§7.1).
	Loopback bool
	// Bearer authenticates every request but discovery (§4.3).
	Bearer string
	// Timeout is the registration's timeoutMs.
	Timeout time.Duration
	// TTL is the requested lifetime; renewal starts RenewBefore earlier.
	TTL, RenewBefore time.Duration
	// MaxReply bounds every response body.
	MaxReply int64
	// Retries and RetryBase bound retries after a network error or 5xx.
	Retries   int
	RetryBase time.Duration
	// Serialization is JSON, CBOR or Auto (§2.2).
	Serialization string
	// HTTP3 speaks HTTP/3 only (§7.1).
	HTTP3 bool
	// MaxFailures consecutive failures pause the scanner for FailurePause
	// (§7.3); 0 never pauses it.
	MaxFailures  int
	FailurePause time.Duration
	// Subscriptions are the requested subscriptions, in order.
	Subscriptions []Subscription
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Serializations (§2.2). Auto takes CBOR where the discovery document offers
// it, JSON otherwise.
const (
	JSON = "application/json"
	CBOR = "application/cbor"
	Auto = "auto"
)

// Failure causes, fixed words for logs and metrics (never remote text).
const (
	CauseUnavailable  = "unavailable"
	CauseTimeout      = "timeout"
	CauseContract     = "contract"
	CauseRateLimited  = "rate_limited"
	CauseCredentials  = "credentials"
	CauseRefused      = "refused"
	CauseInvalidPatch = "invalid_patch"
	CauseTooLarge     = "too_large"
	CausePaused       = "paused"
)

// Error is a failure of the scanner (§7.3) with a fixed cause.
type Error struct {
	Cause  string
	Status int // HTTP status, 0 if none
	err    error
}

func (e *Error) Error() string {
	if e.err != nil {
		return "hooks: " + e.Cause + ": " + e.err.Error()
	}

	return "hooks: " + e.Cause
}

func (e *Error) Unwrap() error { return e.err }

// TooLarge is the failure for a message the scanner is not sent.
func TooLarge() error { return fail(CauseTooLarge, 0, errors.New("message above the scanner's limit")) }

func fail(cause string, status int, err error) *Error {
	return &Error{Cause: cause, Status: status, err: err}
}

// Client holds one registration and sends its hook requests.
type Client struct {
	c       Config
	http    *http.Client
	release func() // closes the transport

	regSem    chan struct{} // holds one token: serializes registrations
	mu        sync.Mutex
	reg       *registration
	renewing  bool          // a background renewal runs
	renewAt   time.Time     // no renewal before this, after a failure
	failUntil time.Time     // no foreground registration before this
	failDelay time.Duration // the next back-off after a failed registration
	paused    time.Time     // no requests before this (429)
	failures  int           // consecutive failed invocations
	broken    time.Time     // no requests before this (too many failures)
	maxSize   int64         // maxMessageSize of the discovery document, 0 none
	closed    bool
	regTarget *url.URL
}

type registration struct {
	id, url   string
	endpoint  *url.URL
	cbor      bool
	expiresAt time.Time // zero: none
	renewAt   time.Time // when renewal starts; zero: never
	subs      []Subscription
}

// New builds a client; it registers on first use.
func New(c Config) (*Client, error) {
	if c.Now == nil {
		c.Now = time.Now
	}

	if !labelRE.MatchString(c.Label) || len(c.Label) > 64 || c.Label == "mta" {
		return nil, errors.New("hooks: invalid label")
	}

	if len(c.Subscriptions) == 0 {
		return nil, errors.New("hooks: no subscriptions")
	}

	target := c.Registration
	if c.Discovery != "" {
		target = c.Discovery
	}

	u, err := url.Parse(target)
	if err != nil || !c.allowedScheme(u) {
		return nil, errors.New("hooks: the scanner URL must use https, or http to a permitted loopback address")
	}

	if c.HTTP3 && u.Scheme != "https" {
		return nil, errors.New("hooks: HTTP/3 needs an https URL")
	}

	if c.Serialization == Auto && c.Discovery == "" {
		return nil, errors.New("hooks: only a discovery document names the serializations to choose from")
	}

	tr, release := transport(c)

	return &Client{
		c: c, regTarget: u, regSem: make(chan struct{}, 1), release: release,
		http: &http.Client{
			Transport: tr,
			// §4.2: a 3xx status is a failure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// transport is the HTTP client's transport and what closes it.
func transport(c Config) (http.RoundTripper, func()) {
	if c.HTTP3 {
		tr := &http3.Transport{TLSClientConfig: tlsConfig(c.TLS), QUICConfig: &quic.Config{MaxIdleTimeout: 90 * time.Second, HandshakeIdleTimeout: c.Timeout}}

		return tr, func() { _ = tr.Close() }
	}

	tr := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second,
		TLSClientConfig: tlsConfig(c.TLS),
	}

	return tr, tr.CloseIdleConnections
}

func tlsConfig(t *tls.Config) *tls.Config {
	if t == nil {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}

	t = t.Clone()
	if t.MinVersion < tls.VersionTLS12 {
		t.MinVersion = tls.VersionTLS12
	}

	return t
}

func (c *Config) allowedScheme(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		ip := net.ParseIP(u.Hostname())

		return c.Loopback && ip != nil && ip.IsLoopback()
	}

	return false
}

// sameOrigin checks a URL the scanner named against the URL it was
// resolved from, or the configured other origins (§4.2).
func (c *Client) sameOrigin(base, u *url.URL) bool {
	if !c.c.allowedScheme(u) {
		return false
	}

	if originOf(u) == originOf(base) {
		return true
	}

	return slices.ContainsFunc(c.c.Origins, func(o string) bool {
		ou, err := url.Parse(strings.TrimSuffix(o, "/"))

		return err == nil && originOf(ou) == originOf(u)
	})
}

// originOf is the URL's origin with the scheme and host in lower case
// and the default port left out (RFC 6454 §4).
func originOf(u *url.URL) string {
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}

	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}

	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	return scheme + "://" + host
}

// Close deregisters (§4.4) and releases connections.
func (c *Client) Close(ctx context.Context) {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()

	// Wait for a running registration: once it ends, install deletes
	// what it registered after Close.
	if c.lockReg(ctx) == nil {
		c.unlockReg()
	}

	c.mu.Lock()
	reg := c.reg
	c.reg = nil
	c.mu.Unlock()

	if reg != nil {
		c.deregister(ctx, reg)
	}

	c.release()
}

// Subscriptions returns the confirmed subscriptions, registering first
// when needed.
func (c *Client) Subscriptions(ctx context.Context) ([]Subscription, error) {
	reg, err := c.current(ctx)
	if err != nil {
		return nil, err
	}

	return reg.subs, nil
}

// current returns an active registration. Without one, the caller
// registers (one at a time); a registration due for renewal stays in use
// while a single background renewal replaces it (§4.4).
func (c *Client) current(ctx context.Context) (*registration, error) {
	if reg, ok, err := c.active(ctx); ok || err != nil {
		return reg, err
	}

	if err := c.lockReg(ctx); err != nil {
		return nil, err
	}
	defer c.unlockReg()

	// Another caller may have registered while this one waited.
	if reg, ok, err := c.active(ctx); ok || err != nil {
		return reg, err
	}

	c.mu.Lock()
	backoff := c.c.Now().Before(c.failUntil)
	c.mu.Unlock()

	if backoff {
		return nil, fail(CauseUnavailable, 0, errors.New("registration backing off"))
	}

	reg, err := c.register(ctx)

	c.mu.Lock()
	if err != nil && ctx.Err() == nil {
		// Each session would otherwise wait for a dead scanner in turn;
		// a caller that ran out of its own time says nothing about it.
		c.failDelay = min(max(2*c.failDelay, time.Second), time.Minute)
		c.failUntil = c.c.Now().Add(c.failDelay)
	} else if err == nil {
		c.failDelay, c.failUntil = 0, time.Time{}
	}
	c.mu.Unlock()

	if err != nil {
		return nil, err
	}

	c.install(reg)

	return reg, nil
}

// lockReg takes the registration token unless ctx ends first.
func (c *Client) lockReg(ctx context.Context) error {
	select {
	case c.regSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fail(CauseTimeout, 0, ctx.Err())
	}
}

func (c *Client) unlockReg() { <-c.regSem }

// active returns the registration while it is valid and starts its
// renewal when it is due.
func (c *Client) active(ctx context.Context) (*registration, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, false, fail(CauseUnavailable, 0, errors.New("closed"))
	}

	reg, now := c.reg, c.c.Now()
	if reg == nil || (!reg.expiresAt.IsZero() && !now.Before(reg.expiresAt)) {
		return nil, false, nil
	}

	due := !reg.renewAt.IsZero() && !now.Before(reg.renewAt)
	if due && !c.renewing && !now.Before(c.renewAt) {
		c.renewing = true

		go c.renew(context.WithoutCancel(ctx))
	}

	return reg, true, nil
}

// renew registers again in the background; after a failure the old
// registration stays in use and the next try waits the request timeout.
func (c *Client) renew(ctx context.Context) {
	_ = c.lockReg(ctx) // ctx has no deadline
	defer c.unlockReg()

	reg, err := c.register(ctx)

	c.mu.Lock()
	c.renewing = false

	if err != nil {
		c.renewAt = c.c.Now().Add(c.c.Timeout)
	}
	c.mu.Unlock()

	if err == nil {
		c.install(reg)
	}
}

// install makes reg the active registration and deletes the one it
// replaces; after Close it deletes reg itself.
func (c *Client) install(reg *registration) {
	c.mu.Lock()

	if c.closed {
		c.mu.Unlock()
		c.deregister(context.Background(), reg)

		return
	}

	old := c.reg
	c.reg = reg
	c.mu.Unlock()

	if old != nil && old != reg {
		// §4.4: the scanner keeps a grace period for requests in flight.
		go c.deregister(context.Background(), old)
	}
}

// forget drops reg after a 404 so the next call registers again.
func (c *Client) forget(reg *registration) {
	c.mu.Lock()
	if c.reg == reg {
		c.reg = nil
	}
	c.mu.Unlock()
}

// minLifetime is the shortest registration lifetime accepted (§4.4).
const minLifetime = 30 * time.Second

var (
	labelRE = regexp.MustCompile(`^[A-Za-z0-9_:-]{1,255}$`)
	idRE    = labelRE
)

type wireGrant struct {
	Path   string   `json:"path"`
	Values []string `json:"values"`
	Max    *uint64  `json:"max"`
	Relax  bool     `json:"relax"`
}

// confirmedSub is a subscription as the scanner confirmed it; the filter
// stays generic for comparison.
type confirmedSub struct {
	Stages     []string    `json:"stages"`
	Filter     any         `json:"filter"`
	Properties []string    `json:"properties"`
	Grants     []wireGrant `json:"grants"`
	OnFailure  string      `json:"onFailure"`
}

type wireSubscription struct {
	Stages     []string    `json:"stages"`
	Filter     Filter      `json:"filter"`
	Properties []string    `json:"properties"`
	Grants     []wireGrant `json:"grants"`
	OnFailure  string      `json:"onFailure"`
}

func toWire(s Subscription) wireSubscription {
	w := wireSubscription{Stages: s.Stages, Filter: s.Filter, Properties: []string{}, Grants: []wireGrant{}, OnFailure: s.OnFailure}
	for _, p := range s.Properties {
		w.Properties = append(w.Properties, p.String())
	}

	for _, g := range s.Grants {
		w.Grants = append(w.Grants, wireGrant{Path: g.Path.String(), Values: g.Values, Max: g.Max, Relax: g.Relax})
	}

	return w
}

// register discovers the endpoint if configured and registers (§§3–4).
func (c *Client) register(ctx context.Context) (*registration, error) {
	regURL, media := c.regTarget, cmp.Or(c.c.Serialization, JSON)

	if c.c.Discovery != "" {
		u, m, err := c.discover(ctx)
		if err != nil {
			return nil, err
		}

		regURL, media = u, m
	}

	subs := make([]wireSubscription, len(c.c.Subscriptions))
	for i, s := range c.c.Subscriptions {
		subs[i] = toWire(s)
	}

	body := map[string]any{
		"name": c.c.Name, "label": c.c.Label, "timeoutMs": c.c.Timeout.Milliseconds(),
		"serialization": media, "subscriptions": subs,
	}

	if c.c.SoftwareVersion != "" {
		body["softwareVersion"] = c.c.SoftwareVersion
	}

	if c.c.TTL > 0 {
		body["expiresAt"] = c.c.Now().Add(c.c.TTL).UTC().Format(time.RFC3339)
	}

	b, _ := json.Marshal(body)

	ctx, cancel := context.WithTimeout(ctx, c.c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL.String(), bytes.NewReader(b))
	if err != nil {
		return nil, fail(CauseContract, 0, err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.auth(req)

	resp, raw, err := c.do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusCreated {
		return nil, statusError(resp.StatusCode)
	}

	loc, err := regURL.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" || !c.sameOrigin(regURL, loc) {
		return nil, fail(CauseContract, resp.StatusCode, errors.New("registration URL missing or of another origin"))
	}

	return c.confirm(raw, loc, media)
}

// confirm checks the scanner's Registration object (§4.2).
func (c *Client) confirm(raw []byte, loc *url.URL, media string) (*registration, error) {
	var r struct {
		ID            string         `json:"id"`
		ExpiresAt     *string        `json:"expiresAt"`
		HookEndpoint  string         `json:"hookEndpoint"`
		Serialization string         `json:"serialization"`
		Subscriptions []confirmedSub `json:"subscriptions"`
	}

	bad := func(why string) (*registration, error) {
		return nil, fail(CauseContract, http.StatusCreated, errors.New(why))
	}

	if err := json.Unmarshal(raw, &r); err != nil {
		return bad("registration is not JSON")
	}

	if !idRE.MatchString(r.ID) {
		return bad("registration identifier invalid")
	}

	if r.Serialization != media {
		return bad("serialization not confirmed")
	}

	ep, err := loc.Parse(r.HookEndpoint)
	if err != nil || r.HookEndpoint == "" || !c.sameOrigin(loc, ep) {
		return bad("hook endpoint missing or of another origin")
	}

	reg := &registration{id: r.ID, url: loc.String(), endpoint: ep, cbor: media == CBOR}

	if r.ExpiresAt != nil {
		t, err := time.Parse(time.RFC3339, *r.ExpiresAt)
		if err != nil {
			return bad("expiresAt invalid")
		}

		// A registration that is due at once would be registered again
		// on every call; renewal starts RenewBefore ahead, at the latest
		// halfway through the lifetime.
		life := t.Sub(c.c.Now())
		if life < minLifetime {
			return bad("expiresAt too close")
		}

		reg.expiresAt = t
		reg.renewAt = t.Add(-min(c.c.RenewBefore, life/2))
	}

	if len(r.Subscriptions) != len(c.c.Subscriptions) {
		return bad("subscriptions changed")
	}

	for i, w := range r.Subscriptions {
		s, ok := narrowed(c.c.Subscriptions[i], w)
		if !ok {
			return bad("subscription " + strconv.Itoa(i) + " widened or changed")
		}

		s.cbor = reg.cbor
		reg.subs = append(reg.subs, s)
	}

	return reg, nil
}

// narrowed accepts a confirmed subscription that removed properties or
// grants and changed nothing else, and returns it (§4.2).
func narrowed(req Subscription, w confirmedSub) (Subscription, bool) {
	rw := toWire(req)
	if !slices.Equal(rw.Stages, w.Stages) || rw.OnFailure != w.OnFailure {
		return Subscription{}, false
	}

	var rf any

	b, _ := json.Marshal(rw.Filter)
	if json.Unmarshal(b, &rf) != nil || !Equal(rf, w.Filter) {
		return Subscription{}, false
	}

	out := Subscription{Stages: req.Stages, Filter: req.Filter, OnFailure: req.OnFailure}

	for _, p := range w.Properties {
		i := slices.Index(rw.Properties, p)
		if i < 0 {
			return Subscription{}, false
		}

		out.Properties = append(out.Properties, req.Properties[i])
	}

	kept := make([]bool, len(req.Grants))

	for _, g := range w.Grants {
		i := slices.IndexFunc(rw.Grants, func(h wireGrant) bool { return sameGrant(h, g) })
		if i < 0 {
			return Subscription{}, false
		}

		out.Grants = append(out.Grants, req.Grants[i])
		kept[i] = true
	}

	// Dropping a grant below a kept one would leave its subtree to the
	// broader kept grant without the dropped restriction (§4.2).
	for i, g := range req.Grants {
		if !kept[i] && slices.ContainsFunc(out.Grants, func(k Grant) bool { return overlaps(k.Path, g.Path) }) {
			return Subscription{}, false
		}
	}

	return out, true
}

// overlaps reports whether grant path k covers some location below or at
// grant path g: k is not longer and their tokens agree, "*" agreeing
// with any token.
func overlaps(k, g Pointer) bool {
	if len(k) > len(g) {
		return false
	}

	for i, t := range k {
		if t != "*" && g[i] != "*" && t != g[i] {
			return false
		}
	}

	return true
}

func sameGrant(h, g wireGrant) bool {
	sameMax := (h.Max == nil && g.Max == nil) || (h.Max != nil && g.Max != nil && *h.Max == *g.Max)

	return h.Path == g.Path && slices.Equal(h.Values, g.Values) && h.Relax == g.Relax && sameMax
}

// discover reads the discovery document (§3): the registration endpoint, the
// serialization to ask for and the largest message the scanner takes.
func (c *Client) discover(ctx context.Context) (*url.URL, string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.regTarget.String(), nil)
	if err != nil {
		return nil, "", fail(CauseContract, 0, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, raw, err := c.do(req)
	if err != nil {
		return nil, "", err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", statusError(resp.StatusCode)
	}

	var d struct {
		Version       string   `json:"version"`
		Registration  string   `json:"registration"`
		Serialization []string `json:"serialization"`
		// 0 and null: no limit named.
		MaxMessageSize int64 `json:"maxMessageSize"`
	}

	if err := json.Unmarshal(raw, &d); err != nil || d.Version != "1.0" || d.MaxMessageSize < 0 {
		return nil, "", fail(CauseContract, resp.StatusCode, errors.New("discovery document invalid or of another version"))
	}

	media, ok := c.serialization(d.Serialization)
	if !ok {
		return nil, "", fail(CauseContract, resp.StatusCode, errors.New("scanner does not offer the serialization"))
	}

	u, err := c.regTarget.Parse(d.Registration)
	if err != nil || d.Registration == "" || !c.sameOrigin(c.regTarget, u) {
		return nil, "", fail(CauseContract, resp.StatusCode, errors.New("registration endpoint missing or of another origin"))
	}

	c.mu.Lock()
	c.maxSize = d.MaxMessageSize
	c.mu.Unlock()

	return u, media, nil
}

// serialization picks the media type of hook requests from what a discovery
// document offers; without a list, only JSON is certain (§2.2).
func (c *Client) serialization(offered []string) (string, bool) {
	if offered == nil {
		offered = []string{JSON}
	}

	if c.c.Serialization == Auto {
		if slices.Contains(offered, CBOR) {
			return CBOR, true
		}

		return JSON, slices.Contains(offered, JSON)
	}

	want := cmp.Or(c.c.Serialization, JSON)

	return want, slices.Contains(offered, want)
}

func (c *Client) deregister(ctx context.Context, reg *registration) {
	ctx, cancel := context.WithTimeout(ctx, c.c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, reg.url, nil)
	if err != nil {
		return
	}

	c.auth(req)

	_, _, _ = c.do(req)
}

func (c *Client) auth(req *http.Request) {
	if c.c.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.c.Bearer)
	}
}

// reply is a scanner's answer with its bounded body.
type reply struct {
	StatusCode int
	Header     http.Header
}

// do sends a request and reads a bounded body.
func (c *Client) do(req *http.Request) (reply, []byte, error) {
	ctx, op := timing.Start(req.Context(), timing.HookRequest, c.c.Label)

	r, raw, err := c.exchange(req.WithContext(ctx))
	if err != nil {
		op.End(causeOf(err))
	} else {
		op.End(timing.ReplyClass(r.StatusCode))
	}

	return r, raw, err
}

func (c *Client) exchange(req *http.Request) (reply, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(req.Context().Err(), context.DeadlineExceeded) {
			return reply{}, nil, fail(CauseTimeout, 0, nil)
		}

		return reply{}, nil, fail(CauseUnavailable, 0, nil)
	}

	defer func() { _ = resp.Body.Close() }()

	r := reply{StatusCode: resp.StatusCode, Header: resp.Header}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.c.MaxReply+1))
	if err != nil {
		if errors.Is(req.Context().Err(), context.DeadlineExceeded) {
			return r, nil, fail(CauseTimeout, resp.StatusCode, nil)
		}

		return r, nil, fail(CauseUnavailable, resp.StatusCode, nil)
	}

	if int64(len(raw)) > c.c.MaxReply {
		return r, nil, fail(CauseTooLarge, resp.StatusCode, nil)
	}

	return r, raw, nil
}

// statusError maps a scanner status that ends an invocation (§6.9).
func statusError(code int) *Error {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return fail(CauseCredentials, code, nil)
	case code == http.StatusTooManyRequests:
		return fail(CauseRateLimited, code, nil)
	case code >= 500 && code <= 599:
		return fail(CauseUnavailable, code, nil)
	default:
		return fail(CauseRefused, code, nil)
	}
}

// Invocation is one logical hook invocation.
type Invocation struct {
	// Sub is the index of the confirmed subscription that matched.
	Sub int
	// Size is the message's size where the state describes one: a scanner is
	// never sent a larger message than its discovery document takes (§3).
	Size int64
	// State is the hook state as held by the MTA; Invoke sends only what
	// the subscription's properties cover, plus what is always sent.
	State map[string]any
	// Context is the MTA-Hooks-Context value; empty to omit it.
	Context string
	// RequestID is the MTA-Hooks-Request-Id, the same for every retry;
	// empty for a random one. Callers log it with an invalid patch
	// (§6.2).
	RequestID string
}

// Invoke sends one hook request and returns the scanner's patch with
// the confirmed subscription to validate it against (§§5–7).
// Retries after a network error or 5xx use the same request identifier
// and stay within ctx's deadline, which the caller sets to the
// registration timeout reduced by its stage budget.
func (c *Client) Invoke(ctx context.Context, inv Invocation) (Patch, Subscription, error) {
	// The registered timeoutMs bounds the whole invocation, retries and
	// a re-registration included (§5.2, §7.2); a shorter caller deadline
	// wins.
	if c.c.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, c.c.Timeout)
		defer cancel()
	}

	if inv.RequestID == "" {
		inv.RequestID = rand.Text()
	}

	stage, _ := inv.State["stage"].(string)
	ctx, op := timing.Start(ctx, timing.Hook, c.c.Label, stage)
	p, sub, err := c.invoke(ctx, inv)
	op.End(causeOf(err))

	if err != nil {
		c.count(err)
	}

	return p, sub, err
}

// callable refuses an invocation the scanner is not asked for: after a 429,
// after repeated failures (§7.3), or for a message above its limit.
func (c *Client) callable(size int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch now := c.c.Now(); {
	case now.Before(c.paused):
		return fail(CauseRateLimited, 0, errors.New("paused after 429"))
	case now.Before(c.broken):
		return fail(CausePaused, 0, errors.New("paused after repeated failures"))
	case c.maxSize > 0 && size > c.maxSize:
		return fail(CauseTooLarge, 0, errors.New("message above the scanner's maxMessageSize"))
	}

	return nil
}

// Checked reports what the caller made of an answer: an invalid patch is a
// failure of the scanner like any other (§6.2), a valid one ends a row of them.
func (c *Client) Checked(err error) {
	if err != nil {
		err = fail(CauseInvalidPatch, 0, err)
	}

	c.count(err)
}

// count follows the invocations: MaxFailures failures in a row pause the
// scanner. A message above its limit and a pause say nothing about it, and
// neither does a call that already waited for the pause to end.
func (c *Client) count(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch cause := causeOf(err); {
	case cause == "ok":
		c.failures = 0
	case cause == CauseTooLarge || cause == CausePaused || cause == CauseRateLimited || c.c.MaxFailures == 0:
	default:
		if c.failures++; c.failures >= c.c.MaxFailures {
			// One more failure after the pause is enough for the next.
			c.failures, c.broken = c.c.MaxFailures-1, c.c.Now().Add(c.c.FailurePause)
		}
	}
}

// causeOf is a failure's fixed word, "ok" without one.
func causeOf(err error) string {
	var he *Error

	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &he):
		return he.Cause
	}

	return "failed"
}

func (c *Client) invoke(ctx context.Context, inv Invocation) (Patch, Subscription, error) {
	reg, err := c.current(ctx)
	if err != nil {
		return nil, Subscription{}, err
	}

	if err := c.callable(inv.Size); err != nil {
		return nil, Subscription{}, err
	}

	if inv.Sub < 0 || inv.Sub >= len(reg.subs) {
		return nil, Subscription{}, fail(CauseContract, 0, errors.New("no such subscription"))
	}

	id := inv.RequestID
	reregistered := false

	for attempt := 0; ; attempt++ {
		patch, err := c.send(ctx, reg, inv, id)
		if err == nil {
			return patch, reg.subs[inv.Sub], nil
		}

		var he *Error
		if !errors.As(err, &he) {
			return nil, Subscription{}, err
		}

		switch {
		case he.Status == http.StatusNotFound && !reregistered:
			// §4.4: a forgotten registration means register again.
			c.forget(reg)

			if reg, err = c.current(ctx); err != nil {
				return nil, Subscription{}, err
			}

			reregistered = true

			continue
		case he.Cause == CauseRateLimited:
			return nil, Subscription{}, he
		case (he.Cause == CauseUnavailable) && attempt < c.c.Retries:
			if !c.backoff(ctx, attempt) {
				return nil, Subscription{}, fail(CauseTimeout, 0, nil)
			}

			continue
		}

		return nil, Subscription{}, he
	}
}

// backoff waits an exponential, jittered interval within ctx (§7.2).
func (c *Client) backoff(ctx context.Context, attempt int) bool {
	d := c.c.RetryBase << attempt
	if d <= 0 {
		d = 100 * time.Millisecond
	}

	n, _ := rand.Int(rand.Reader, big.NewInt(int64(d)))
	d = d/2 + time.Duration(n.Int64())/2

	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
		return false
	}

	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Client) send(ctx context.Context, reg *registration, inv Invocation, id string) (Patch, error) {
	sub := reg.subs[inv.Sub]
	body := Project(inv.State, sub.Properties)

	if dl, ok := ctx.Deadline(); ok {
		ms := time.Until(dl).Milliseconds()
		if ms <= 0 {
			return nil, fail(CauseTimeout, 0, nil)
		}

		body["timeoutMs"] = json.Number(strconv.FormatInt(ms, 10))
	}

	media, accept, marshal := JSON, "application/json-patch+json, application/json", json.Marshal
	if reg.cbor {
		media, accept, marshal = CBOR, CBOR, marshalCBOR
	}

	b, err := marshal(body)
	if err != nil {
		return nil, fail(CauseContract, 0, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.endpoint.String(), bytes.NewReader(b))
	if err != nil {
		return nil, fail(CauseContract, 0, err)
	}

	req.Header.Set("Content-Type", media)
	req.Header.Set("Accept", accept)
	req.Header.Set("MTA-Hooks-Registration", reg.id)
	req.Header.Set("MTA-Hooks-Request-Id", id)

	if inv.Context != "" {
		req.Header.Set("MTA-Hooks-Context", inv.Context)
	}

	c.auth(req)

	resp, raw, err := c.do(req)
	if err != nil {
		return nil, err
	}

	return c.patch(resp, raw, reg.cbor)
}

// patch reads a hook response (§6.1).
func (c *Client) patch(resp reply, raw []byte, cbor bool) (Patch, error) {
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
	case http.StatusTooManyRequests:
		c.pause(resp.Header.Get("Retry-After"))

		return nil, fail(CauseRateLimited, resp.StatusCode, nil)
	default:
		return nil, statusError(resp.StatusCode)
	}

	media, parse := []string{"application/json-patch+json", JSON}, ParsePatch
	if cbor {
		media, parse = []string{CBOR}, parseCBORPatch
	} else {
		raw = bytes.TrimSpace(raw)
	}

	if len(raw) == 0 {
		return nil, nil
	}

	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || !slices.Contains(media, mt) {
		return nil, fail(CauseContract, resp.StatusCode, errors.New("patch media type"))
	}

	p, err := parse(raw)
	if err != nil {
		return nil, fail(CauseInvalidPatch, resp.StatusCode, err)
	}

	return p, nil
}

// pause stops requests under the registration until Retry-After (§6.9);
// without one, for 60 seconds (ARCHITECTURE "Throttling of hook requests").
func (c *Client) pause(retryAfter string) {
	d := 60 * time.Second

	if s, err := strconv.Atoi(retryAfter); err == nil && s >= 0 {
		d = time.Duration(min(s, 3600)) * time.Second
	} else if t, err := http.ParseTime(retryAfter); err == nil {
		d = min(max(t.Sub(c.c.Now()), 0), time.Hour)
	}

	c.mu.Lock()
	c.paused = c.c.Now().Add(d)
	c.mu.Unlock()
}

// Project copies what a request carries: the members always sent at
// inbound stages, and what the properties cover (§5.2).
func Project(state map[string]any, props []Pointer) map[string]any {
	out := map[string]any{}

	for _, k := range []string{"stage", "timestamp", "timeoutMs"} {
		if v, ok := state[k]; ok {
			out[k] = v
		}
	}

	if Inbound(fmt.Sprint(state["stage"])) {
		for _, k := range []string{"action", "decidedBy", "response"} {
			if v, ok := state[k]; ok {
				out[k] = Clone(v)
			}
		}
	}

	for _, p := range props {
		if len(p) == 0 {
			continue
		}

		v, ok := Get(state, p)
		if !ok {
			continue
		}

		place(out, state, p, Clone(v))
	}

	return out
}

// place puts v at p in out, creating the containers on the way as
// copies of their structure in state (objects as objects, arrays with
// placeholders), so that a deep property keeps its position.
func place(out map[string]any, state any, p Pointer, v any) {
	var cur any = out

	src := state

	for i, t := range p {
		last := i == len(p)-1

		switch c := cur.(type) {
		case map[string]any:
			if last {
				c[t] = v

				return
			}

			next, _ := Get(src, Pointer{t})
			if _, ok := c[t]; !ok {
				c[t] = shell(next)
			}

			cur, src = c[t], next
		case []any:
			idx, _ := strconv.Atoi(t)
			if last {
				c[idx] = v

				return
			}

			next, _ := Get(src, Pointer{t})
			if c[idx] == nil {
				c[idx] = shell(next)
			}

			cur, src = c[idx], next
		}
	}
}

func shell(v any) any {
	if a, ok := v.([]any); ok {
		return make([]any, len(a))
	}

	return map[string]any{}
}
