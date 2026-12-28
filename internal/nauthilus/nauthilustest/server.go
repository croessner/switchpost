// Package nauthilustest is a synthetic Nauthilus AuthService for tests:
// it checks the caller's Basic service credential and answers from a
// fixed table of test identities. It never talks to a real Nauthilus.
package nauthilustest

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/authv1"
	"github.com/croessner/switchpost/internal/nauthilus/commonv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// AccountField is the attribute that carries the account ID.
const AccountField = "account"

// Identity is one test login.
type Identity struct {
	Password, Account string
	// Attributes are returned beside the account.
	Attributes map[string][]string
}

// Request is what the server saw of one call, without the password.
type Request struct {
	Username, Protocol, Method, ClientIP, SSL string
}

// Server is a running synthetic AuthService.
type Server struct {
	authv1.UnimplementedAuthServiceServer

	// Addr is host:port on 127.0.0.1; the certificate names 127.0.0.1.
	Addr string
	// CA signed the server certificate.
	CA *testpki.CA

	header string
	users  map[string]Identity
	cert   tls.Certificate
	g      *grpc.Server

	mu     sync.Mutex
	record bool // keep each request for Requests; tests only
	reqs   []Request
	down   bool
	tokens map[string]time.Time // issued access tokens and their end
}

// Start serves on a loopback port until the test ends. serviceUser and
// servicePassword are the Basic credential SwitchPost must present.
func Start(t testing.TB, serviceUser, servicePassword string, users map[string]Identity) *Server {
	t.Helper()

	ca := testpki.NewCA(t, "synthetic Nauthilus CA")
	leaf := ca.Server(t, "127.0.0.1")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := New(serviceUser, servicePassword, users, leaf.Cert)
	s.record = true
	s.Addr, s.CA = l.Addr().String(), ca
	s.Serve(l)
	t.Cleanup(s.Stop)

	return s
}

// New is a server with the certificate cert that is not serving yet, for
// a rehearsal peer outside a test (mailprobe authfake); Serve starts it.
func New(serviceUser, servicePassword string, users map[string]Identity, cert tls.Certificate) *Server {
	return &Server{users: users, cert: cert, header: basicHeader(serviceUser, servicePassword)}
}

// Serve answers on l in the background until Stop.
func (s *Server) Serve(l net.Listener) {
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS12})))
	authv1.RegisterAuthServiceServer(g, s)

	s.mu.Lock()
	s.g = g
	s.mu.Unlock()

	go func() { _ = g.Serve(l) }()
}

// Stop ends the server and closes its connections: a real outage, not
// an error answer.
func (s *Server) Stop() {
	s.mu.Lock()
	g := s.g
	s.g = nil
	s.mu.Unlock()

	if g != nil {
		g.Stop()
	}
}

// Restart serves again on the same address after Stop.
func (s *Server) Restart(t testing.TB) {
	t.Helper()

	l, err := net.Listen("tcp", s.Addr)
	if err != nil {
		t.Fatal(err)
	}

	s.Serve(l)
}

// SetDown makes every call fail as unavailable until it is cleared.
func (s *Server) SetDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.down = down
}

// Requests returns the calls seen so far by a server from Start; a
// server from New, which may run for long, keeps none.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Request(nil), s.reqs...)
}

// Authenticate implements the AuthService.
func (s *Server) Authenticate(ctx context.Context, r *authv1.AuthRequest) (*authv1.AuthResponse, error) {
	if err := s.service(ctx, Request{Username: r.GetUsername(), Protocol: r.GetProtocol(), Method: r.GetMethod(), ClientIP: r.GetClientIp(), SSL: r.GetSsl()}); err != nil {
		return nil, err
	}

	id, ok := s.users[r.GetUsername()]

	return decision(id, ok && subtle.ConstantTimeCompare([]byte(id.Password), []byte(r.GetPassword())) == 1), nil
}

// LookupIdentity finds a user without a password.
func (s *Server) LookupIdentity(ctx context.Context, r *authv1.LookupIdentityRequest) (*authv1.AuthResponse, error) {
	if err := s.service(ctx, Request{Username: r.GetUsername(), Protocol: r.GetProtocol(), Method: r.GetMethod(), ClientIP: r.GetClientIp(), SSL: r.GetSsl()}); err != nil {
		return nil, err
	}

	id, ok := s.users[r.GetUsername()]

	return decision(id, ok), nil
}

// service records a call and checks the caller's own credential.
func (s *Server) service(ctx context.Context, r Request) error {
	md, _ := metadata.FromIncomingContext(ctx)
	got := md.Get("authorization")

	s.mu.Lock()
	if s.record {
		s.reqs = append(s.reqs, r)
	}

	down := s.down
	s.mu.Unlock()

	if down {
		return status.Error(codes.Unavailable, "synthetic outage")
	}

	if len(got) != 1 || !s.admits(got[0]) {
		return status.Error(codes.Unauthenticated, "service credential")
	}

	return nil
}

func decision(id Identity, ok bool) *authv1.AuthResponse {
	if !ok {
		return &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_FAIL}
	}

	attrs := map[string]*commonv1.AttributeValues{AccountField: {Values: []string{id.Account}}}
	for k, v := range id.Attributes {
		attrs[k] = &commonv1.AttributeValues{Values: v}
	}

	return &authv1.AuthResponse{
		// Both account sources name the same attribute, so a client with
		// either nauthilus.account_id_source finds the account.
		Decision: authv1.AuthDecision_AUTH_DECISION_OK, Ok: true, AccountField: AccountField, UniqueUserIdField: AccountField,
		Attributes: attrs,
	}
}

// admits accepts the Basic service credential and an issued token.
func (s *Server) admits(header string) bool {
	if subtle.ConstantTimeCompare([]byte(header), []byte(s.header)) == 1 {
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	token, ok := strings.CutPrefix(header, "Bearer ")

	return ok && time.Now().Before(s.tokens[token])
}

// tokenLife is what an issued token lives.
const tokenLife = 5 * time.Minute

// Token is the token endpoint of the client credentials grant: the
// service credential, as client_secret_basic or client_secret_post, gets
// an access token Authenticate admits.
func (s *Server) Token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)

	id, secret := r.PostFormValue("client_id"), r.PostFormValue("client_secret")

	// RFC 6749 §2.3.1: both Basic parts are form-encoded.
	if user, pass, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(user)
		secret, _ = url.QueryUnescape(pass)
	}

	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost || r.PostFormValue("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))

		return
	}

	if subtle.ConstantTimeCompare([]byte(basicHeader(id, secret)), []byte(s.header)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))

		return
	}

	token, now := rand.Text(), time.Now()

	s.mu.Lock()

	maps.DeleteFunc(s.tokens, func(_ string, end time.Time) bool { return now.After(end) })

	if s.tokens == nil {
		s.tokens = map[string]time.Time{}
	}

	s.tokens[token] = now.Add(tokenLife)
	s.mu.Unlock()

	_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":%d}`, token, int(tokenLife/time.Second))
}

func basicHeader(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}
