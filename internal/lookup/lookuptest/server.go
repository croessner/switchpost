// Package lookuptest is a synthetic switchpost.lookup.v1 provider for
// tests: mTLS with a test CA, programmable answers, and a record of the
// requests it saw. It is test-only (tools/importcheck).
package lookuptest

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/croessner/switchpost/internal/lookup/lookupv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// Server is a running provider.
type Server struct {
	Addr string
	// CA issued the server certificate and the client certificate the
	// provider accepts.
	CA *testpki.CA
	// Client is a certificate the provider accepts.
	Client testpki.Leaf

	g        *grpc.Server
	creds    credentials.TransportCredentials
	maxRecv  int
	mu       sync.Mutex
	requests []proto.Message
	clients  []string

	// Map, Access, Sender and Recipient answer the services. A nil function
	// answers Unimplemented.
	Map       func(*lookupv1.LookupRequest) (*lookupv1.LookupResponse, error)
	Access    func(*lookupv1.AccessRequest) (*lookupv1.AccessResponse, error)
	Sender    func(*lookupv1.CheckSenderRequest) (*lookupv1.CheckSenderResponse, error)
	Recipient func(*lookupv1.ResolveRecipientRequest) (*lookupv1.ResolveRecipientResponse, error)

	lookupv1.UnimplementedMapServiceServer
	lookupv1.UnimplementedAccessServiceServer
	lookupv1.UnimplementedSenderServiceServer
	lookupv1.UnimplementedRecipientServiceServer
}

// Start runs a provider on a loopback port whose certificate names
// 127.0.0.1; it requires a client certificate from its CA.
func Start(t testing.TB, maxRecv int) *Server {
	t.Helper()

	ca := testpki.NewCA(t, "lookup CA")
	s := &Server{CA: ca, Client: ca.Client(t, "switchpost")}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s.Addr = ln.Addr().String()

	creds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").Cert},
		ClientCAs:    ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	})
	s.creds, s.maxRecv = creds, maxRecv
	s.serve(ln)
	t.Cleanup(s.Stop)

	return s
}

func (s *Server) serve(ln net.Listener) {
	g := grpc.NewServer(grpc.Creds(s.creds), grpc.MaxRecvMsgSize(s.maxRecv))
	lookupv1.RegisterMapServiceServer(g, s)
	lookupv1.RegisterAccessServiceServer(g, s)
	lookupv1.RegisterSenderServiceServer(g, s)
	lookupv1.RegisterRecipientServiceServer(g, s)

	s.mu.Lock()
	s.g = g
	s.mu.Unlock()

	go func() { _ = g.Serve(ln) }()
}

// Stop stops the provider; its address stays reserved for Restart only
// by convention.
func (s *Server) Stop() {
	s.mu.Lock()
	g := s.g
	s.mu.Unlock()

	g.Stop()
}

// Restart serves again on the same address.
func (s *Server) Restart(t testing.TB) {
	t.Helper()

	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		t.Fatal(err)
	}

	s.serve(ln)
}

func (s *Server) record(ctx context.Context, m proto.Message) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.requests = append(s.requests, proto.Clone(m))

	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(ti.State.PeerCertificates) > 0 {
			s.clients = append(s.clients, ti.State.PeerCertificates[0].Subject.CommonName)
		}
	}
}

// Requests returns the requests seen so far.
func (s *Server) Requests() []proto.Message {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]proto.Message(nil), s.requests...)
}

// Lookup implements MapService.
func (s *Server) Lookup(ctx context.Context, r *lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
	s.record(ctx, r)

	if s.Map == nil {
		return nil, status.Error(codes.Unimplemented, "no map service")
	}

	return s.Map(r)
}

// CheckAccess implements AccessService.
func (s *Server) CheckAccess(ctx context.Context, r *lookupv1.AccessRequest) (*lookupv1.AccessResponse, error) {
	s.record(ctx, r)

	if s.Access == nil {
		return nil, status.Error(codes.Unimplemented, "no access service")
	}

	return s.Access(r)
}

// CheckSender implements SenderService.
func (s *Server) CheckSender(ctx context.Context, r *lookupv1.CheckSenderRequest) (*lookupv1.CheckSenderResponse, error) {
	s.record(ctx, r)

	if s.Sender == nil {
		return nil, status.Error(codes.Unimplemented, "no sender service")
	}

	return s.Sender(r)
}

// ResolveRecipient implements SenderService.
func (s *Server) ResolveRecipient(ctx context.Context, r *lookupv1.ResolveRecipientRequest) (*lookupv1.ResolveRecipientResponse, error) {
	s.record(ctx, r)

	if s.Recipient == nil {
		return nil, status.Error(codes.Unimplemented, "no sender service")
	}

	return s.Recipient(r)
}

// Unavailable is the provider's answer for an outage.
func Unavailable() error { return status.Error(codes.Unavailable, "down") }
