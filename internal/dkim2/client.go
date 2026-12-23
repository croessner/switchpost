// Package dkim2 is the client of the DKIM2 daemon dkim2d (pinned v0.5.0,
// draft-ietf-dkim-dkim2-spec-11): inbound processing, originator signing,
// transit revision and the signing of SwitchPost's own failure reports
// (ARCHITECTURE "DKIM2 adapter qualification"; M3.5 WP-7c1).
//
// The daemon owns keys, verification, policy and replay. SwitchPost sends
// the exact message bytes and envelope and applies only an action plan it
// has checked; invalid output never replaces the source. Capabilities
// and message bytes never reach an error or a log.
package dkim2

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Draft is the protocol revision the pinned daemon implements.
const Draft = "draft-ietf-dkim-dkim2-spec-11"

const (
	apiVersion = "v1"
	// capabilityLen is the raw size of every route capability.
	capabilityLen = 32
	// maxReply bounds a daemon answer; an action plan is at most three
	// fields of 64 KiB each.
	maxReply = 1 << 20
	// maxValue bounds one header value (AddHeaderAction).
	maxValue = 65535
	// maxRecipients is the daemon's SMTPInput limit.
	maxRecipients = MaxRecipients
	// maxPath is the daemon's limit for one envelope path.
	maxPath = 256
)

// Route is one daemon operation.
type Route int

// The routes SwitchPost uses. Each has its own capability; the daemon
// refuses a capability of another route.
const (
	RouteProcess Route = iota
	RouteSign
	RouteRevise
	RouteReport
	RouteBatch
	numRoutes
)

var routes = [numRoutes]struct {
	path, header, operation string
}{
	RouteProcess: {"/v1/process", "X-DKIM2-Capability", ""},
	RouteSign:    {"/v1/sign", "X-DKIM2-Capability", "sign"},
	RouteRevise:  {"/v1/revise", "X-DKIM2-Capability", "revise"},
	RouteReport:  {"/v1/dsn/switchpost/sign", "X-DKIM2-SwitchPost-DSN-Sign-Capability", "delivery_status"},
	RouteBatch:   {"/v1/revise/batch", "X-DKIM2-Batch-Revise-Capability", ""},
}

// Errors. ErrTemporary marks an answer the caller retries later (a busy
// or unready daemon, a timeout); every other error is a contract or
// configuration failure. Both defer the operation (ARCHITECTURE "A
// required capability failure defers the operation").
var (
	ErrTemporary = errors.New("dkim2: daemon temporarily unavailable")
	ErrContract  = errors.New("dkim2: invalid daemon answer")
	ErrRefused   = errors.New("dkim2: request refused by the daemon")
	// ErrNotAdmitted is an ErrRefused for the request itself (400), not for
	// the caller's capability: on the sign route a null sender the daemon's
	// policy does not take.
	ErrNotAdmitted = fmt.Errorf("%w: request not admitted", ErrRefused)
	ErrNoRoute     = errors.New("dkim2: route not configured")
	// ErrTooLarge is the daemon's 413: the message exceeds its limit,
	// so a retry gets the same answer and the caller must decide.
	ErrTooLarge = errors.New("dkim2: message too large for the daemon")
)

// Capability is one route's raw 32-byte value. It formats and logs as
// redacted, so a Config never prints a secret.
type Capability []byte

func (Capability) String() string { return "[redacted]" }

// GoString redacts %#v.
func (Capability) GoString() string { return "[redacted]" }

// LogValue redacts a capability in structured logs.
func (Capability) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalText redacts text and JSON encodings, also of an enclosing
// value a JSON handler logs.
func (Capability) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// unsignedReasons are the closed reasons why a report leaves unsigned
// (UnsignedReason).
var unsignedReasons = []string{"unsigned_original", "delivery_status_identity_unavailable", "delivery_status_from_not_authentic"}

// Config configures a client.
type Config struct {
	// Endpoint is http://<loopback IP literal>:<port>, without a path:
	// the daemon's loopback listener mode. With TLS it is
	// https://<private IP literal>:<port>, its private-network mode.
	Endpoint string
	// TLS verifies the private-network listener: ServerName is the one DNS
	// name of its certificate. TLS 1.3 is the least the client speaks.
	TLS *tls.Config `json:"-"`
	// Capabilities are the raw 32-byte values per route; a route
	// without one is not called.
	Capabilities map[Route]Capability
	// Timeout bounds one request; zero means 3 seconds.
	Timeout time.Duration
}

// Client calls one daemon.
type Client struct {
	base string
	caps [numRoutes]string
	http *http.Client
}

// New checks the configuration and builds a client. It does not dial.
func New(cfg Config) (*Client, error) {
	addr, err := endpoint(cfg.Endpoint, cfg.TLS != nil)
	if err != nil {
		return nil, err
	}

	c := &Client{base: "http://" + addr.String()}

	var tlsConf *tls.Config

	if cfg.TLS != nil {
		if cfg.TLS.InsecureSkipVerify || cfg.TLS.ServerName == "" {
			return nil, errors.New("dkim2: the private-network daemon needs a verified server name")
		}

		tlsConf = cfg.TLS.Clone()
		tlsConf.MinVersion = tls.VersionTLS13
		// The daemon's HTTP authority is its certificate's name with the
		// port; the address itself is dialed, never looked up.
		c.base = "https://" + net.JoinHostPort(cfg.TLS.ServerName, strconv.Itoa(int(addr.Port())))
	}

	for r, v := range cfg.Capabilities {
		if r < 0 || r >= numRoutes {
			return nil, fmt.Errorf("dkim2: unknown route %d", r)
		}

		if len(v) != capabilityLen {
			return nil, fmt.Errorf("dkim2: %s capability must be %d bytes", routes[r].path, capabilityLen)
		}

		c.caps[r] = base64.RawURLEncoding.EncodeToString(v)
	}

	// Distinct capabilities per route: one leaked value must not open
	// another route (dkim2d "HTTP Security Boundary").
	for i := range c.caps {
		for j := i + 1; j < len(c.caps); j++ {
			if c.caps[i] != "" && c.caps[i] == c.caps[j] {
				return nil, errors.New("dkim2: route capabilities must be distinct")
			}
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	c.http = &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, // never a proxy in front of the daemon
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr.String())
			},
			TLSClientConfig:   tlsConf,
			DisableKeepAlives: true,
			// The size cap applies to the bytes on the wire.
			DisableCompression: true,
			// HTTP/1.1 only: the daemon refuses anything else.
			TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	return c, nil
}

// endpoint accepts http://<loopback literal>:<port>, or for the
// private-network mode https://<private literal>:<port>.
func endpoint(s string, private bool) (netip.AddrPort, error) {
	scheme, where := "http", "a loopback"
	if private {
		scheme, where = "https", "a private"
	}

	bad := fmt.Errorf("dkim2: endpoint must be %s://<IP>:<port> with %s address", scheme, where)

	got, ap, ok := parseEndpoint(s)
	if !ok || got != scheme || private && !ap.Addr().IsPrivate() || !private && !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, bad
	}

	return ap, nil
}

// parseEndpoint splits <scheme>://<IP literal>:<port>; anything more is no
// endpoint.
func parseEndpoint(s string) (scheme string, ap netip.AddrPort, ok bool) {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", netip.AddrPort{}, false
	}

	ap, err = netip.ParseAddrPort(u.Host)

	return u.Scheme, ap, err == nil && ap.Addr().Zone() == "" && !ap.Addr().Is4In6() && ap.Port() != 0
}

// MaxRecipients is the most RCPT addresses the daemon takes in one
// envelope.
const MaxRecipients = 2000

// Envelope is the SMTP envelope of one message: the reverse-path ("" for
// the null path) and the recipients, as sent, without angle brackets. The
// wire form is the RFC 5321 path, "<addr>" or "<>".
type Envelope struct {
	MailFrom string
	RcptTo   []string
}

func (e Envelope) wire() (wireSMTP, error) {
	limits := errors.New("dkim2: envelope outside the daemon's limits")

	w := wireSMTP{MailFrom: "<" + e.MailFrom + ">", RcptTo: make([]string, 0, len(e.RcptTo))}
	if len(e.RcptTo) == 0 || len(e.RcptTo) > maxRecipients || len(w.MailFrom) > maxPath {
		return wireSMTP{}, limits
	}

	for _, r := range e.RcptTo {
		p := "<" + r + ">"
		if r == "" || len(p) > maxPath {
			return wireSMTP{}, limits
		}

		w.RcptTo = append(w.RcptTo, p)
	}

	return w, nil
}

// Action is one header field to add, in order, above the topmost field.
type Action struct {
	Name  string
	Value string
}

// Result is a signing outcome. Signed is false for an unchanged,
// unsigned message (HTTP 204), with the daemon's reason.
type Result struct {
	Signed      bool
	Actions     []Action
	Unsigned    string // the daemon's reason, or not_applicable for sign
	Result      string // pass, fail, permerror or temperror
	Disposition string // accept, reject, tempfail or continue
}

// Accepted reports a result whose actions may be applied: a pass with
// accept. Reject and tempfail stand even on HTTP 200.
func (r Result) Accepted() bool {
	return r.Signed && r.Result == "pass" && r.Disposition == "accept"
}

// Sign asks for originator signing of an outgoing message. With the null
// reverse-path domain is that of the message's one From mailbox, and the
// daemon must admit it (signing.policy.originator.null_sender).
func (c *Client) Sign(ctx context.Context, msg []byte, out Envelope, tenant, domain string) (Result, error) {
	smtp, err := out.wire()
	if err != nil {
		return Result{}, err
	}

	req := wireRequest{
		APIVersion: apiVersion, Draft: Draft, Message: wireMessage{Raw: msg, Fidelity: rawFidelity}, SMTP: &smtp,
		Context: &wireContext{Tenant: tenant, Domain: domain},
	}
	if out.MailFrom == "" {
		req.NullSender = "header_from"
	}

	return c.operation(ctx, RouteSign, req)
}

// Revise asks for transit revision: in is the envelope the message was
// received and verified with, out the envelope it leaves with.
func (c *Client) Revise(ctx context.Context, msg []byte, in, out Envelope, tenant, domain string) (Result, error) {
	smtp, err := out.wire()
	if err != nil {
		return Result{}, err
	}

	inc, err := in.wire()
	if err != nil {
		return Result{}, err
	}

	return c.operation(ctx, RouteRevise, wireRequest{
		APIVersion: apiVersion, Draft: Draft, Message: wireMessage{Raw: msg, Fidelity: rawFidelity}, SMTP: &smtp, Incoming: &inc,
		Context: &wireContext{Tenant: tenant, Domain: domain},
	})
}

// SignReport asks for the signature of a failure report SwitchPost
// generated: the exact final multipart/report, the null reverse-path and
// the single recipient, which must equal the reported signature's mf=.
func (c *Client) SignReport(ctx context.Context, msg []byte, rcpt, tenant string) (Result, error) {
	smtp, err := Envelope{RcptTo: []string{rcpt}}.wire()
	if err != nil {
		return Result{}, err
	}

	return c.operation(ctx, RouteReport, wireRequest{
		APIVersion: apiVersion, Draft: Draft, Message: wireMessage{Raw: msg}, OuterSMTP: &smtp,
		Context: &wireContext{Tenant: tenant},
	})
}

// Verdict is the outcome of inbound processing: the disposition the
// daemon decided (accept, continue, reject or tempfail) and at most one
// Authentication-Results field to add.
type Verdict struct {
	Disposition string
	Actions     []Action
	// Replay is the daemon's replay class (ReplayResult.class), for logs
	// and qualification only; Disposition already decides.
	Replay string
}

// Process asks for inbound verification, policy and replay of a message
// as received, before any change (ARCHITECTURE "Verify before
// modifying"). authservID names the Authentication-Results authority; ""
// asks for no field.
func (c *Client) Process(ctx context.Context, msg []byte, in Envelope, tenant, authservID string) (Verdict, error) {
	smtp, err := in.wire()
	if err != nil {
		return Verdict{}, err
	}

	req := wireRequest{APIVersion: apiVersion, Draft: Draft, Message: wireMessage{Raw: msg}, SMTP: &smtp}
	if authservID != "" {
		req.Reporting = &wireReporting{AuthservID: authservID}
	}

	if tenant != "" {
		req.Context = &wireContext{Tenant: tenant}
	}

	_, _, body, err := c.post(ctx, RouteProcess, req)
	if err != nil {
		return Verdict{}, err
	}

	var pr wireProcess
	if err := strictDecode(body, &pr); err != nil {
		return Verdict{}, ErrContract
	}

	return pr.verdict(authservID)
}

// verdict checks a decoded ProcessResponse.
func (pr wireProcess) verdict(authservID string) (Verdict, error) {
	if pr.APIVersion != apiVersion || pr.Draft != Draft || !object(pr.Verification) || !object(pr.Authentication) || !object(pr.Policy) || !object(pr.Replay) ||
		!optionalObject(pr.Projection) || !optionalObject(pr.DeliveryStatus) {
		return Verdict{}, ErrContract
	}

	switch pr.Disposition {
	case "accept", "continue", "reject", "tempfail":
	default:
		return Verdict{}, ErrContract
	}

	// Reject and tempfail carry no actions (ProcessResponse).
	acts, err := checkPlan(pr.Actions, pr.Disposition == "accept" || pr.Disposition == "continue", planProcess)
	if err != nil {
		return Verdict{}, err
	}

	if !requested(acts, authservID) {
		return Verdict{}, ErrContract
	}

	// The class is diagnostic only; a class outside the closed set is an
	// invalid answer.
	var replay struct {
		Class string `json:"class"`
	}

	if json.Unmarshal(pr.Replay, &replay) != nil || !slices.Contains(replayClasses, replay.Class) {
		return Verdict{}, ErrContract
	}

	return Verdict{Disposition: pr.Disposition, Actions: acts, Replay: replay.Class}, nil
}

// replayClasses is the closed ReplayResult.class set.
var replayClasses = []string{"not_checked", "not_eligible", "disabled", "first_seen", "exploded", "replayed", "indeterminate"}

// requested: a field only when one was asked for, and only for the
// requested authority (RFC 8601 §2.2).
func requested(acts []Action, authservID string) bool {
	for _, a := range acts {
		if authservID == "" || !strings.EqualFold(authserv(a.Value), authservID) {
			return false
		}
	}

	return true
}

// authserv is the authserv-id at the start of an Authentication-Results
// value: up to the first ';' or white space.
func authserv(v string) string {
	v = strings.TrimLeft(v, " \t")
	if i := strings.IndexAny(v, "; \t"); i >= 0 {
		return v[:i]
	}

	return v
}

// object reports a JSON object, never null, a string or an array.
func object(m json.RawMessage) bool {
	m = bytes.TrimSpace(m)

	return len(m) > 0 && m[0] == '{'
}

// optionalObject is object for a member that may be absent.
func optionalObject(m json.RawMessage) bool { return m == nil || object(m) }

// wireProcess is a ProcessResponse; the nested results stay opaque
// until a consumer needs them.
type wireProcess struct {
	APIVersion     string          `json:"api_version"`
	Draft          string          `json:"draft"`
	Verification   json.RawMessage `json:"verification"`
	Projection     json.RawMessage `json:"verifier_projection"`
	Authentication json.RawMessage `json:"authentication"`
	Policy         json.RawMessage `json:"policy"`
	Replay         json.RawMessage `json:"replay"`
	Disposition    string          `json:"disposition"`
	Actions        []wireAction    `json:"actions"`
	DeliveryStatus json.RawMessage `json:"delivery_status"`
}

type wireMessage struct {
	Raw []byte `json:"raw_rfc5322_base64"` // standard padded Base64
	// Fidelity is required by sign, revise and batch and refused by
	// the report route, whose route fixes the representation; SwitchPost
	// sends the exact stored bytes.
	Fidelity string `json:"fidelity,omitempty"`
}

// rawFidelity marks the exact RFC 5322 bytes (MessageInput.fidelity).
const rawFidelity = "raw_rfc5322"

type wireSMTP struct {
	MailFrom string   `json:"mail_from"`
	RcptTo   []string `json:"rcpt_to"`
}

type wireContext struct {
	Tenant string `json:"tenant"`
	Domain string `json:"domain,omitempty"`
}

type wireReporting struct {
	AuthservID string `json:"authserv_id"`
}

type wireRequest struct {
	APIVersion string         `json:"api_version"`
	Draft      string         `json:"draft"`
	Message    wireMessage    `json:"message"`
	SMTP       *wireSMTP      `json:"smtp,omitempty"`
	Incoming   *wireSMTP      `json:"incoming_smtp,omitempty"`
	OuterSMTP  *wireSMTP      `json:"outer_smtp,omitempty"`
	Reporting  *wireReporting `json:"reporting,omitempty"`
	Context    *wireContext   `json:"context,omitempty"`
	NullSender string         `json:"null_sender,omitempty"`
}

type wireAction struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireOperation struct {
	APIVersion  string       `json:"api_version"`
	Draft       string       `json:"draft"`
	Operation   string       `json:"operation"`
	Result      string       `json:"result"`
	Disposition string       `json:"disposition"`
	Actions     []wireAction `json:"actions"`
}

func (c *Client) operation(ctx context.Context, r Route, req wireRequest) (Result, error) {
	status, hdr, body, err := c.post(ctx, r, req)
	if err != nil {
		return Result{}, err
	}

	if status == http.StatusNoContent {
		return unsigned(r, hdr, body)
	}

	var op wireOperation
	if err := strictDecode(body, &op); err != nil {
		return Result{}, ErrContract
	}

	if op.APIVersion != apiVersion || op.Draft != Draft || op.Operation != routes[r].operation || !coherent(op.Result, op.Disposition) {
		return Result{}, ErrContract
	}

	kind := planSign
	if r == RouteRevise {
		kind = planRevise
	}

	acts, err := checkPlan(op.Actions, op.Disposition == "accept" && op.Result == "pass", kind)
	if err != nil {
		return Result{}, err
	}

	return Result{Signed: true, Actions: acts, Result: op.Result, Disposition: op.Disposition}, nil
}

// unsigned checks a 204 per route: sign answers
// without a reason when no signing policy applies, the report route
// with one closed reason, and revise never answers 204.
func unsigned(r Route, hdr http.Header, body []byte) (Result, error) {
	// Exactly one reason, or none: a second value never hides behind
	// the first.
	reasons := hdr.Values("X-DKIM2-Unsigned-Reason")

	switch {
	case len(body) != 0:
	case r == RouteSign && len(reasons) == 0:
		return Result{Unsigned: "not_applicable"}, nil
	case r == RouteReport && len(reasons) == 1 && slices.Contains(unsignedReasons, reasons[0]):
		return Result{Unsigned: reasons[0]}, nil
	}

	return Result{}, ErrContract
}

// coherent: pass permits accept or continue, fail and permerror require
// reject, temperror requires tempfail (OperationResponse).
func coherent(result, disposition string) bool {
	switch result {
	case "pass":
		return disposition == "accept" || disposition == "continue"
	case "fail", "permerror":
		return disposition == "reject"
	case "temperror":
		return disposition == "tempfail"
	}

	return false
}

// planKind selects the field order checkPlan expects.
type planKind int

const (
	planSign planKind = iota
	planRevise
	planProcess
)

// checkPlan checks an action plan. A signing plan is Message-Instance,
// DKIM2-Signature and at most one X-DKIM2-Info, in that order, and only
// on an accepted pass; a revision of unchanged bytes adds no
// Message-Instance (ActionPlan, draft -11 §9; observed in the WP-7c5a
// qualification). A processing plan is at most one
// Authentication-Results.
func checkPlan(in []wireAction, accepted bool, kind planKind) ([]Action, error) {
	if in == nil || len(in) > 3 || (!accepted && len(in) > 0) {
		return nil, ErrContract
	}

	out := make([]Action, 0, len(in))

	for _, a := range in {
		if a.Type != "add_header" || len(a.Value) == 0 || len(a.Value) > maxValue || !printable(a.Value) {
			return nil, ErrContract
		}

		out = append(out, Action{Name: a.Name, Value: a.Value})
	}

	if !planOrder(out, accepted, kind) {
		return nil, ErrContract
	}

	return out, nil
}

// planOrder checks the field names of a plan against its kind.
func planOrder(acts []Action, accepted bool, kind planKind) bool {
	names := make([]string, len(acts))
	for i, a := range acts {
		names[i] = a.Name
	}

	switch {
	case kind == planProcess:
		return len(names) == 0 || slices.Equal(names, []string{"Authentication-Results"})
	case accepted && kind == planRevise && len(names) > 0 && names[0] == "DKIM2-Signature":
		return slices.Equal(names, []string{"DKIM2-Signature"}) || slices.Equal(names, []string{"DKIM2-Signature", "X-DKIM2-Info"})
	case accepted:
		return slices.Equal(names, []string{"Message-Instance", "DKIM2-Signature"}) ||
			slices.Equal(names, []string{"Message-Instance", "DKIM2-Signature", "X-DKIM2-Info"})
	}

	return true
}

// readBody reads an answer of at most maxReply bytes. A body that stalls
// is a timeout like a missing header; broken framing
// is an invalid answer.
func readBody(body io.Reader, path string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(body, maxReply+1))
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s answer timed out", ErrTemporary, path)
		}

		return nil, fmt.Errorf("%w: %s answer unreadable", ErrContract, path)
	}

	if len(b) > maxReply {
		return nil, fmt.Errorf("%w: %s answer too large", ErrContract, path)
	}

	return b, nil
}

// jsonType reports the media type application/json, any case, with any
// parameters (RFC 9110 §8.3.1).
func jsonType(v string) bool {
	mt, _, err := mime.ParseMediaType(v)

	return err == nil && mt == "application/json"
}

// printable: no CR, LF, NUL or other control character, so a value can
// never inject a field.
func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f })
}

// strictDecode decodes exactly one JSON value without unknown or
// duplicate members.
func strictDecode(b []byte, v any) error {
	if err := noDuplicates(b); err != nil {
		return err
	}

	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()

	if err := d.Decode(v); err != nil {
		return err
	}

	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}

	return nil
}

// snake reports a non-empty member name of a-z, 0-9 and '_' only.
func snake(k string) bool {
	if k == "" {
		return false
	}

	for i := range len(k) {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}

	return true
}

// noDuplicates walks one JSON value and refuses an object that names a
// member twice, at any depth: the last value would silently win.
func noDuplicates(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()

	return walk(d)
}

func walk(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return err
	}

	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}

		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}

			// Go matches member names case-insensitively, so a case
			// variant is a duplicate too.
			// Every member of the daemon's schema is ASCII snake case.
			// Go folds case, also Unicode aliases such as U+017F for
			// "s", so any other spelling is refused.
			key, _ := k.(string)
			if !snake(key) || seen[key] {
				return errors.New("duplicate member")
			}

			seen[key] = true

			if err := walk(d); err != nil {
				return err
			}
		}

		_, err = d.Token()

		return err
	case json.Delim('['):
		for d.More() {
			if err := walk(d); err != nil {
				return err
			}
		}

		_, err = d.Token()

		return err
	}

	return nil
}

// post sends one request. A missing capability, a transport failure or a
// non-success status is an error that names the route and status only.
func (c *Client) post(ctx context.Context, r Route, req any) (int, http.Header, []byte, error) {
	if c.caps[r] == "" {
		return 0, nil, nil, ErrNoRoute
	}

	body, err := json.Marshal(req)
	if err != nil {
		return 0, nil, nil, err
	}

	return c.send(ctx, r, http.MethodPost, routes[r].path, body)
}

// send makes one request of a route with its capability.
func (c *Client) send(ctx context.Context, r Route, method, path string, body []byte) (int, http.Header, []byte, error) {
	if c.caps[r] == "" {
		return 0, nil, nil, ErrNoRoute
	}

	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}

	hr, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}

	if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}

	hr.Header.Set(routes[r].header, c.caps[r])

	resp, err := c.http.Do(hr)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %s unreachable", ErrTemporary, path)
	}
	defer resp.Body.Close()

	// The status decides first; only an answer's body is read, so a
	// refusal's stalled or broken body never changes its class.
	switch {
	case resp.StatusCode == http.StatusOK && jsonType(resp.Header.Get("Content-Type")),
		resp.StatusCode == http.StatusNoContent: // no answer for process: it fails decoding
		b, err := readBody(resp.Body, path)
		if err != nil {
			return 0, nil, nil, err
		}

		return resp.StatusCode, resp.Header, b, nil
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return 0, nil, nil, fmt.Errorf("%w: %s", ErrTooLarge, path)
	case resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusRequestTimeout:
		return 0, nil, nil, fmt.Errorf("%w: %s status %d", ErrTemporary, path, resp.StatusCode)
	case resp.StatusCode == http.StatusBadRequest:
		return 0, nil, nil, fmt.Errorf("%w: %s", ErrNotAdmitted, path)
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return 0, nil, nil, fmt.Errorf("%w: %s status %d", ErrRefused, path, resp.StatusCode)
	}

	return 0, nil, nil, fmt.Errorf("%w: %s status %d", ErrContract, path, resp.StatusCode)
}

// maxLine is the RFC 5322 §2.1.1 limit of one physical line, without CRLF.
const maxLine = 998

// Fields renders an accepted plan as header fields to prepend, in order,
// above the topmost field. The daemon sends unfolded values and marks
// each fold point with a TAB after the first value octet; the fold is
// restored as CRLF TAB, and a physical line over 998 octets refuses the
// plan (dkim2 milter-adapter "headerfold"; M3.5 WP-7c2).
func Fields(acts []Action) ([]byte, error) {
	var b bytes.Buffer

	for _, a := range acts {
		value, err := a.Folded()
		if err != nil {
			return nil, err
		}

		b.WriteString(a.Name + ": " + value + "\r\n")
	}

	return b.Bytes(), nil
}

// Folded is the action's value with each fold point the daemon marks
// restored as CRLF TAB; a physical line of the field over 998 octets is
// refused.
func (a Action) Folded() (string, error) {
	if a.Value == "" {
		return "", fmt.Errorf("%w: %s without a value", ErrContract, a.Name)
	}

	value := a.Value[:1] + strings.ReplaceAll(a.Value[1:], "\t", "\r\n\t")

	for line := range strings.SplitSeq(a.Name+": "+value, "\r\n") {
		if len(line) > maxLine {
			return "", fmt.Errorf("%w: %s line over %d octets", ErrContract, a.Name, maxLine)
		}
	}

	return value, nil
}
