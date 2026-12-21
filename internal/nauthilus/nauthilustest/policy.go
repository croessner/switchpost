package nauthilustest

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/policyv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// PolicySeen is one evaluation as the synthetic policy server saw it.
// Attribute values are rendered as "s:text", "b:true" or "i:42".
type PolicySeen struct {
	Transport                   string // "grpc" or "http"
	Namespace, Action           string
	SubjectType, SubjectID      string
	ResourceType, ResourceID    string
	Service, Instance, Protocol string
	Attributes                  map[string]string
}

// PolicyAnswer is what the server returns. Effect is the wire name
// (permit, deny, not_applicable, indeterminate, or anything else);
// RequestID "" echoes the request's; DecisionID "-" omits it.
type PolicyAnswer struct {
	Effect      string
	DecisionID  string
	RequestID   string
	Obligations int
	Delay       time.Duration
	Fail        codes.Code // a gRPC error, or the matching HTTP status
}

// PolicyServer serves the Generic Policy API over gRPC and HTTPS with
// one certificate for 127.0.0.1.
type PolicyServer struct {
	policyv1.UnimplementedPolicyDecisionServiceServer

	GRPCAddr string
	URL      string // https://127.0.0.1:port/api/v1/policy/decisions
	CA       *testpki.CA

	header string
	answer func(PolicySeen) PolicyAnswer
	g      *grpc.Server
	h      *http.Server

	mu   sync.Mutex
	seen []PolicySeen
}

// StartPolicy serves until the test ends. user and password are the
// Basic credential SwitchPost must present.
func StartPolicy(t testing.TB, user, password string, answer func(PolicySeen) PolicyAnswer) *PolicyServer {
	t.Helper()

	ca := testpki.NewCA(t, "synthetic Nauthilus policy CA")
	leaf := ca.Server(t, "127.0.0.1")
	tc := &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}

	gl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	hl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := &PolicyServer{GRPCAddr: gl.Addr().String(), URL: "https://" + hl.Addr().String() + "/api/v1/policy/decisions", CA: ca,
		header: basicHeader(user, password), answer: answer}
	s.g = grpc.NewServer(grpc.Creds(credentials.NewTLS(tc)))
	policyv1.RegisterPolicyDecisionServiceServer(s.g, s)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/policy/decisions", s.serveHTTP)
	s.h = &http.Server{Handler: mux, TLSConfig: tc.Clone(), ReadHeaderTimeout: 5 * time.Second}

	go func() { _ = s.g.Serve(gl) }()
	go func() { _ = s.h.ServeTLS(hl, "", "") }()

	t.Cleanup(s.Stop)

	return s
}

// Stop ends both listeners: a real outage.
func (s *PolicyServer) Stop() {
	s.g.Stop()
	_ = s.h.Close()
}

// Seen returns the evaluations so far.
func (s *PolicyServer) Seen() []PolicySeen {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]PolicySeen(nil), s.seen...)
}

func (s *PolicyServer) record(p PolicySeen) PolicyAnswer {
	s.mu.Lock()
	s.seen = append(s.seen, p)
	s.mu.Unlock()

	a := s.answer(p)
	time.Sleep(a.Delay)

	return a
}

// Evaluate is the gRPC call.
func (s *PolicyServer) Evaluate(ctx context.Context, r *policyv1.DecisionRequest) (*policyv1.DecisionResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get("authorization"); len(v) != 1 || subtle.ConstantTimeCompare([]byte(v[0]), []byte(s.header)) != 1 {
		return nil, status.Error(codes.Unauthenticated, "service credential refused")
	}

	p := PolicySeen{Transport: "grpc", Namespace: r.GetTarget().GetNamespace(), Action: r.GetTarget().GetAction(),
		SubjectType: r.GetSubject().GetType(), SubjectID: r.GetSubject().GetId(),
		ResourceType: r.GetResource().GetType(), ResourceID: r.GetResource().GetId(),
		Service: r.GetEnvironment().GetService(), Instance: r.GetEnvironment().GetInstance(), Protocol: r.GetEnvironment().GetProtocol(),
		Attributes: map[string]string{}}

	for k, v := range r.GetAttributes() {
		switch x := v.GetKind().(type) {
		case *policyv1.Value_String_:
			p.Attributes[k] = "s:" + x.String_
		case *policyv1.Value_Boolean:
			p.Attributes[k] = "b:" + strconv.FormatBool(x.Boolean)
		case *policyv1.Value_Integer:
			p.Attributes[k] = "i:" + strconv.FormatInt(x.Integer, 10)
		default:
			p.Attributes[k] = fmt.Sprintf("?:%T", x)
		}
	}

	a := s.record(p)
	if a.Fail != codes.OK {
		return nil, status.Error(a.Fail, "synthetic failure")
	}

	effects := map[string]policyv1.Effect{
		"permit": policyv1.Effect_EFFECT_PERMIT, "deny": policyv1.Effect_EFFECT_DENY,
		"not_applicable": policyv1.Effect_EFFECT_NOT_APPLICABLE, "indeterminate": policyv1.Effect_EFFECT_INDETERMINATE,
	}

	out := &policyv1.DecisionResponse{Effect: effects[a.Effect], DecisionId: decisionID(a), RequestId: requestID(a, r.GetRequestId()), Status: &policyv1.Status{Code: "ok"}}
	for i := range a.Obligations {
		out.Obligations = append(out.Obligations, &policyv1.Obligation{Id: "o" + strconv.Itoa(i)})
	}

	return out, nil
}

func decisionID(a PolicyAnswer) string {
	switch a.DecisionID {
	case "-":
		return ""
	case "":
		return "d-1"
	default:
		return a.DecisionID
	}
}

func requestID(a PolicyAnswer, in string) string {
	if a.RequestID != "" {
		return a.RequestID
	}

	return in
}

type httpValue struct {
	String  *string `json:"string"`
	Boolean *bool   `json:"boolean"`
	Integer *string `json:"integer"`
}

type httpEntity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type httpRequest struct {
	Version     string               `json:"version"`
	RequestID   string               `json:"request_id"`
	Target      map[string]string    `json:"target"`
	Subject     *httpEntity          `json:"subject"`
	Resource    *httpEntity          `json:"resource"`
	Environment map[string]string    `json:"environment"`
	Attributes  map[string]httpValue `json:"attributes"`
}

func (s *PolicyServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(s.header)) != 1 {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)

		return
	}

	var in httpRequest

	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()

	if r.Header.Get("Content-Type") != "application/json" || dec.Decode(&in) != nil || in.Version != "1" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)

		return
	}

	p := PolicySeen{Transport: "http", Namespace: in.Target["namespace"], Action: in.Target["action"],
		Service: in.Environment["service"], Instance: in.Environment["instance"], Protocol: in.Environment["protocol"], Attributes: map[string]string{}}
	if in.Subject != nil {
		p.SubjectType, p.SubjectID = in.Subject.Type, in.Subject.ID
	}

	if in.Resource != nil {
		p.ResourceType, p.ResourceID = in.Resource.Type, in.Resource.ID
	}

	for k, v := range in.Attributes {
		p.Attributes[k] = v.render()
	}

	a := s.record(p)
	if a.Fail != codes.OK {
		code := http.StatusServiceUnavailable

		switch a.Fail {
		case codes.InvalidArgument:
			code = http.StatusBadRequest
		case codes.Unimplemented:
			code = http.StatusNotFound // the endpoint is disabled
		}

		http.Error(w, `{"error":"synthetic"}`, code)

		return
	}

	obligations := []map[string]any{}
	for i := range a.Obligations {
		obligations = append(obligations, map[string]any{"id": "o" + strconv.Itoa(i), "parameters": map[string]any{}})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"decision_id": decisionID(a), "request_id": requestID(a, in.RequestID), "effect": a.Effect,
		"obligations": obligations, "status": map[string]any{"code": "ok", "message": "", "retryable": false},
	})
}

// render is the PolicySeen form of a JSON value with exactly one member.
func (v httpValue) render() string {
	switch {
	case v.String != nil && v.Boolean == nil && v.Integer == nil:
		return "s:" + *v.String
	case v.Boolean != nil && v.String == nil && v.Integer == nil:
		return "b:" + strconv.FormatBool(*v.Boolean)
	case v.Integer != nil && v.String == nil && v.Boolean == nil:
		return "i:" + *v.Integer
	default:
		return "?:invalid"
	}
}
