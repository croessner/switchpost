package nauthilus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/policyv1"
)

// PolicyConfig configures a Generic Policy API client: the unary gRPC
// call nauthilus.policy.v1.PolicyDecisionService/Evaluate, or POST to the
// HTTP decisions route. Both use TLS and SwitchPost's own credential.
type PolicyConfig struct {
	// Protocol is "grpc" or "https".
	Protocol string
	// Endpoint is host:port for grpc and the full https URL for https.
	Endpoint string
	// TLS verifies the server; it must not be nil.
	TLS *tls.Config
	// Basic or Bearer authenticates SwitchPost; exactly one is set.
	BasicUser, BasicPassword string
	Bearer                   string
	// Namespace and Action select the Nauthilus target.
	Namespace, Action string
}

// Value is one typed policy attribute: a string, a boolean or an
// integer.
type Value struct {
	kind byte // 's', 'b' or 'i'
	s    string
	b    bool
	i    int64
}

// String is a string Value.
func String(s string) Value { return Value{kind: 's', s: s} }

// Bool is a boolean Value.
func Bool(b bool) Value { return Value{kind: 'b', b: b} }

// Int is an integer Value.
func Int(i int64) Value { return Value{kind: 'i', i: i} }

// Entity is a caller-asserted subject or resource; a zero Entity is not
// sent.
type Entity struct{ Type, ID string }

// PolicyRequest is what SwitchPost asserts for one decision.
type PolicyRequest struct {
	Subject, Resource           Entity
	Service, Instance, Protocol string
	Attributes                  map[string]Value
}

// Effects of a decision.
const (
	EffectPermit        = "permit"
	EffectDeny          = "deny"
	EffectNotApplicable = "not_applicable"
	EffectIndeterminate = "indeterminate"
)

// Decision is a validated decision. Obligations counts the returned
// obligations; SwitchPost has no handler for any, so the caller blocks a
// permit that carries one. Advice is ignored.
type Decision struct {
	Effect      string
	DecisionID  string
	Obligations int
}

// CausePermission is a policy request the client profile does not
// allow: a target, schema or attribute outside its allowlists.
const CausePermission = "permission"

// PolicyError is a failed evaluation. Cause is a fixed word; remote
// status messages are never kept.
type PolicyError struct{ Cause string }

func (e *PolicyError) Error() string { return "nauthilus policy: " + e.Cause }

// Policy evaluates decisions at one target.
type Policy struct {
	c      PolicyConfig
	header string
	conn   *grpc.ClientConn
	grpc   policyv1.PolicyDecisionServiceClient
	http   *http.Client
}

// maxDecisionBytes bounds one decision response.
const maxDecisionBytes = 1 << 20

// NewPolicy prepares the client; it does not dial until the first call.
func NewPolicy(c PolicyConfig) (*Policy, error) {
	if c.TLS == nil {
		return nil, errors.New("nauthilus: the policy client needs TLS")
	}

	if c.Namespace == "" || c.Action == "" {
		return nil, errors.New("nauthilus: the policy client needs a namespace and an action")
	}

	header, err := serviceHeader(c.BasicUser, c.BasicPassword, c.Bearer)
	if err != nil {
		return nil, err
	}

	p := &Policy{c: c, header: header}

	switch c.Protocol {
	case "grpc":
		p.conn, err = grpc.NewClient("passthrough:///"+c.Endpoint,
			grpc.WithTransportCredentials(credentials.NewTLS(c.TLS.Clone())),
			grpc.WithPerRPCCredentials(serviceAuth{header: header}),
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxDecisionBytes)),
			grpc.WithUserAgent("switchpost"),
			grpc.WithNoProxy(),
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
			grpc.WithConnectParams(grpc.ConnectParams{
				Backoff:           backoff.Config{BaseDelay: 250 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: maxReconnectDelay},
				MinConnectTimeout: 5 * time.Second,
			}),
		)
		if err != nil {
			return nil, errors.New("nauthilus: invalid gRPC endpoint")
		}

		p.grpc = policyv1.NewPolicyDecisionServiceClient(p.conn)
	case "https":
		if u, err := url.Parse(c.Endpoint); err != nil || u.Scheme != "https" {
			return nil, errors.New("nauthilus: the policy URL must use https")
		}

		p.http = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: c.TLS.Clone(), Proxy: nil, ForceAttemptHTTP2: true,
				MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
			},
			// A redirect could carry the credential elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	default:
		return nil, errors.New("nauthilus: the policy protocol is grpc or https")
	}

	return p, nil
}

// serviceHeader is the Authorization value of SwitchPost's credential.
func serviceHeader(user, password, bearer string) (string, error) {
	switch {
	case bearer != "" && user == "" && password == "":
		return "Bearer " + bearer, nil
	case bearer == "" && user != "" && password != "" && !strings.Contains(user, ":"):
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password)), nil
	default:
		return "", errors.New("nauthilus: exactly one service credential (basic without ':' in the user name, or bearer) is required")
	}
}

// Close releases connections.
func (p *Policy) Close() {
	if p.conn != nil {
		_ = p.conn.Close()
	}

	if p.http != nil {
		p.http.CloseIdleConnections()
	}
}

// Evaluate asks for one decision; ctx bounds the call. Each call has its
// own request ID, which the response must echo.
func (p *Policy) Evaluate(ctx context.Context, r PolicyRequest) (Decision, error) {
	id := newRequestID()

	var (
		d   Decision
		rid string
		err error
	)

	if p.grpc != nil {
		d, rid, err = p.evaluateGRPC(ctx, id, r)
	} else {
		d, rid, err = p.evaluateHTTP(ctx, id, r)
	}

	if err != nil {
		return Decision{}, err
	}

	return checkDecision(d, rid, id)
}

// checkDecision validates the parts both transports share.
func checkDecision(d Decision, rid, id string) (Decision, error) {
	switch {
	case rid != id:
		return Decision{}, &PolicyError{Cause: "correlation"}
	case d.DecisionID == "" || len(d.DecisionID) > 128:
		return Decision{}, &PolicyError{Cause: CauseContract}
	}

	switch d.Effect {
	case EffectPermit, EffectDeny, EffectNotApplicable, EffectIndeterminate:
		return d, nil
	default:
		return Decision{}, &PolicyError{Cause: CauseContract}
	}
}

func newRequestID() string {
	var b [16]byte

	_, _ = rand.Read(b[:])

	return "sp-" + hex.EncodeToString(b[:])
}

func (p *Policy) evaluateGRPC(ctx context.Context, id string, r PolicyRequest) (Decision, string, error) {
	req := &policyv1.DecisionRequest{
		Version: "1", RequestId: id,
		Target:      &policyv1.Target{Namespace: p.c.Namespace, Action: p.c.Action},
		Environment: &policyv1.Environment{Service: r.Service, Instance: r.Instance, Protocol: r.Protocol},
	}

	if r.Subject != (Entity{}) {
		req.Subject = &policyv1.Entity{Type: r.Subject.Type, Id: r.Subject.ID}
	}

	if r.Resource != (Entity{}) {
		req.Resource = &policyv1.Entity{Type: r.Resource.Type, Id: r.Resource.ID}
	}

	if len(r.Attributes) > 0 {
		req.Attributes = map[string]*policyv1.Value{}

		for k, v := range r.Attributes {
			req.Attributes[k] = v.proto()
		}
	}

	resp, err := p.grpc.Evaluate(ctx, req)
	if err != nil {
		return Decision{}, "", &PolicyError{Cause: grpcCause(ctx, err)}
	}

	effects := map[policyv1.Effect]string{
		policyv1.Effect_EFFECT_PERMIT: EffectPermit, policyv1.Effect_EFFECT_DENY: EffectDeny,
		policyv1.Effect_EFFECT_NOT_APPLICABLE: EffectNotApplicable, policyv1.Effect_EFFECT_INDETERMINATE: EffectIndeterminate,
	}

	return Decision{
		Effect: effects[resp.GetEffect()], DecisionID: resp.GetDecisionId(),
		Obligations: len(resp.GetObligations()),
	}, resp.GetRequestId(), nil
}

func (v Value) proto() *policyv1.Value {
	switch v.kind {
	case 'b':
		return &policyv1.Value{Kind: &policyv1.Value_Boolean{Boolean: v.b}}
	case 'i':
		return &policyv1.Value{Kind: &policyv1.Value_Integer{Integer: v.i}}
	default:
		return &policyv1.Value{Kind: &policyv1.Value_String_{String_: v.s}}
	}
}

func grpcCause(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return CauseTimeout
	}

	switch status.Code(err) {
	case codes.Unauthenticated:
		return CauseServiceAuth
	case codes.PermissionDenied:
		return CausePermission
	case codes.DeadlineExceeded:
		return CauseTimeout
	case codes.InvalidArgument, codes.FailedPrecondition, codes.Unimplemented:
		return CauseContract
	default:
		return CauseUnavailable
	}
}

// httpValue is the JSON form of a policy value (PolicyValue): exactly
// one member; an integer is a decimal string.
type httpValue struct {
	String  *string `json:"string,omitempty"`
	Boolean *bool   `json:"boolean,omitempty"`
	Integer *string `json:"integer,omitempty"`
}

type httpEntity struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

type httpRequest struct {
	Version     string               `json:"version"`
	RequestID   string               `json:"request_id"`
	Target      map[string]string    `json:"target"`
	Subject     *httpEntity          `json:"subject,omitempty"`
	Resource    *httpEntity          `json:"resource,omitempty"`
	Environment map[string]string    `json:"environment,omitempty"`
	Attributes  map[string]httpValue `json:"attributes,omitempty"`
}

type httpResponse struct {
	DecisionID  string            `json:"decision_id"`
	RequestID   string            `json:"request_id"`
	Effect      string            `json:"effect"`
	Obligations []json.RawMessage `json:"obligations"`
}

func (p *Policy) evaluateHTTP(ctx context.Context, id string, r PolicyRequest) (Decision, string, error) {
	body, err := json.Marshal(p.httpBody(id, r))
	if err != nil {
		return Decision{}, "", &PolicyError{Cause: CauseContract}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return Decision{}, "", &PolicyError{Cause: CauseUnavailable}
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", p.header)

	resp, err := p.http.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Decision{}, "", &PolicyError{Cause: CauseTimeout}
		}

		return Decision{}, "", &PolicyError{Cause: CauseUnavailable}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return Decision{}, "", &PolicyError{Cause: CauseServiceAuth}
	case resp.StatusCode == http.StatusForbidden:
		return Decision{}, "", &PolicyError{Cause: CausePermission}
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity ||
		resp.StatusCode == http.StatusRequestEntityTooLarge || resp.StatusCode == http.StatusNotFound:
		// A retry does not help: the request or the endpoint is wrong.
		return Decision{}, "", &PolicyError{Cause: CauseContract}
	case resp.StatusCode != http.StatusOK:
		return Decision{}, "", &PolicyError{Cause: CauseUnavailable}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDecisionBytes+1))
	if err != nil {
		return Decision{}, "", &PolicyError{Cause: CauseUnavailable}
	}

	var out httpResponse
	if len(raw) > maxDecisionBytes || json.Unmarshal(raw, &out) != nil {
		return Decision{}, "", &PolicyError{Cause: CauseContract}
	}

	return Decision{Effect: out.Effect, DecisionID: out.DecisionID, Obligations: len(out.Obligations)}, out.RequestID, nil
}

func (p *Policy) httpBody(id string, r PolicyRequest) httpRequest {
	body := httpRequest{
		Version: "1", RequestID: id,
		Target: map[string]string{"namespace": p.c.Namespace, "action": p.c.Action},
	}

	env := map[string]string{}

	for k, v := range map[string]string{"service": r.Service, "instance": r.Instance, "protocol": r.Protocol} {
		if v != "" {
			env[k] = v
		}
	}

	if len(env) > 0 {
		body.Environment = env
	}

	if r.Subject != (Entity{}) {
		body.Subject = &httpEntity{Type: r.Subject.Type, ID: r.Subject.ID}
	}

	if r.Resource != (Entity{}) {
		body.Resource = &httpEntity{Type: r.Resource.Type, ID: r.Resource.ID}
	}

	if len(r.Attributes) > 0 {
		body.Attributes = map[string]httpValue{}

		for k, v := range r.Attributes {
			switch v.kind {
			case 'b':
				b := v.b
				body.Attributes[k] = httpValue{Boolean: &b}
			case 'i':
				s := strconv.FormatInt(v.i, 10)
				body.Attributes[k] = httpValue{Integer: &s}
			default:
				s := v.s
				body.Attributes[k] = httpValue{String: &s}
			}
		}
	}

	return body
}
