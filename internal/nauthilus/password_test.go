package nauthilus

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/croessner/switchpost/internal/nauthilus/authv1"
	"github.com/croessner/switchpost/internal/nauthilus/commonv1"
	"github.com/croessner/switchpost/internal/testpki"
)

// fakeAuth is a synthetic Nauthilus AuthService.
type fakeAuth struct {
	authv1.UnimplementedAuthServiceServer

	mu    sync.Mutex
	resp  *authv1.AuthResponse
	err   error
	delay time.Duration
	reqs  []*authv1.AuthRequest
	auth  []string

	lookups []*authv1.LookupIdentityRequest
	tenants [][]string // the tenant metadata of each call
}

func (f *fakeAuth) Authenticate(ctx context.Context, r *authv1.AuthRequest) (*authv1.AuthResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)

	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.auth = append(f.auth, md.Get("authorization")...)
	f.tenants = append(f.tenants, md.Get("x-nauthilus-tenant"))
	resp, err, delay := f.resp, f.err, f.delay
	f.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			// An answer now could still reach a client that waits.
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}

	return resp, err
}

// LookupIdentity records the lookup and answers as Authenticate does.
func (f *fakeAuth) LookupIdentity(ctx context.Context, r *authv1.LookupIdentityRequest) (*authv1.AuthResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)

	f.mu.Lock()
	defer f.mu.Unlock()

	f.lookups = append(f.lookups, r)
	f.auth = append(f.auth, md.Get("authorization")...)
	f.tenants = append(f.tenants, md.Get("x-nauthilus-tenant"))

	return f.resp, f.err
}

func (f *fakeAuth) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.reqs)
}

func attrs(kv ...string) map[string]*commonv1.AttributeValues {
	m := map[string]*commonv1.AttributeValues{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = &commonv1.AttributeValues{Values: append(m[kv[i]].GetValues(), kv[i+1])}
	}

	return m
}

func startAuth(t *testing.T, f *fakeAuth) (string, *testpki.CA) {
	t.Helper()

	ca := testpki.NewCA(t, "auth CA")
	leaf := ca.Server(t, "auth.example.test")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12})))
	authv1.RegisterAuthServiceServer(s, f)

	go func() { _ = s.Serve(l) }()

	t.Cleanup(s.Stop)

	return l.Addr().String(), ca
}

func newPassword(t *testing.T, addr string, ca *testpki.CA, mutate func(*PasswordConfig)) *Password {
	t.Helper()

	c := PasswordConfig{
		Endpoint: addr, BasicUser: "switchpost", BasicPassword: "service-secret",
		TLS: &tls.Config{RootCAs: ca.Pool(), ServerName: "auth.example.test", MinVersion: tls.VersionTLS12},
	}
	if mutate != nil {
		mutate(&c)
	}

	p, err := NewPassword(c)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}

func check(p *Password, d time.Duration) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()

	return p.Check(ctx, "anna@example.test", "user-secret", Facts{
		ClientIP: "192.0.2.7", ClientPort: "50123", LocalIP: "127.0.0.1", LocalPort: "587",
		SessionID: "S1", Method: "plain", TLSProtocol: "TLSv1.3", TLSCipher: "TLS_AES_128_GCM_SHA256", ClientVerify: "NONE", Attempt: 2,
	})
}

func TestPasswordDecisions(t *testing.T) {
	ok := authv1.AuthDecision_AUTH_DECISION_OK

	for name, tc := range map[string]struct {
		resp   *authv1.AuthResponse
		err    error
		unique bool
		want   Verdict
	}{
		"ok": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account", Attributes: attrs("account", "anna", "uid", "u-1")},
			nil, false, Verdict{OK, "anna", CauseOK},
		},
		"ok by unique user ID": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account", UniqueUserIdField: "uid", Attributes: attrs("account", "anna", "uid", "u-1")},
			nil, true, Verdict{OK, "u-1", CauseOK},
		},
		"ok, repeated equal values": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account", Attributes: attrs("account", "anna", "account", "anna")},
			nil, false, Verdict{OK, "anna", CauseOK},
		},
		"ok without account field": {
			&authv1.AuthResponse{Ok: true, Decision: ok, Attributes: attrs("account", "anna")},
			nil, false, Verdict{Unavailable, "", CauseContract},
		},
		"ok without attribute": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account"},
			nil, false, Verdict{Unavailable, "", CauseContract},
		},
		"ok with two accounts": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account", Attributes: attrs("account", "anna", "account", "ben")},
			nil, false, Verdict{Unavailable, "", CauseContract},
		},
		"ok with a control character": {
			&authv1.AuthResponse{Ok: true, Decision: ok, AccountField: "account", Attributes: attrs("account", "an\nna")},
			nil, false, Verdict{Unavailable, "", CauseContract},
		},
		"decision ok but ok=false": {
			&authv1.AuthResponse{Decision: ok, AccountField: "account", Attributes: attrs("account", "anna")},
			nil, false, Verdict{Unavailable, "", CauseContract},
		},
		"fail": {
			&authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_FAIL, StatusMessage: "Invalid login or password"},
			nil, false, Verdict{Invalid, "", CauseRefused},
		},
		"tempfail":    {&authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_TEMPFAIL}, nil, false, Verdict{Unavailable, "", CauseTempFail}},
		"unspecified": {&authv1.AuthResponse{}, nil, false, Verdict{Unavailable, "", CauseContract}},
		"service credential refused": {
			nil, status.Error(codes.Unauthenticated, "invalid backchannel authorization metadata"), false, Verdict{Unavailable, "", CauseServiceAuth},
		},
		"scope missing":  {nil, status.Error(codes.PermissionDenied, "scope"), false, Verdict{Unavailable, "", CauseServiceAuth}},
		"internal error": {nil, status.Error(codes.Internal, "boom"), false, Verdict{Unavailable, "", CauseUnavailable}},
	} {
		f := &fakeAuth{resp: tc.resp, err: tc.err}
		addr, ca := startAuth(t, f)
		p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.UniqueUserID = tc.unique })

		if got := check(p, 5*time.Second); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestPasswordRequest(t *testing.T) {
	f := &fakeAuth{resp: &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_FAIL}}
	addr, ca := startAuth(t, f)
	check(newPassword(t, addr, ca, nil), 5*time.Second)
	check(newPassword(t, addr, ca, func(c *PasswordConfig) { c.BasicUser, c.BasicPassword, c.Bearer = "", "", "svc-token" }), 5*time.Second)

	want := &authv1.AuthRequest{
		Username: "anna@example.test", Password: "user-secret", Protocol: "smtp", Method: "plain",
		ClientIp: "192.0.2.7", ClientPort: "50123", LocalIp: "127.0.0.1", LocalPort: "587", ExternalSessionId: "S1",
		Ssl: "on", SslProtocol: "TLSv1.3", SslCipher: "TLS_AES_128_GCM_SHA256", SslClientVerify: "NONE", AuthLoginAttempt: 2,
	}
	if !proto.Equal(f.reqs[0], want) {
		t.Fatalf("request: %v", f.reqs[0])
	}

	// base64("switchpost:service-secret")
	if len(f.auth) != 2 || f.auth[0] != "Basic c3dpdGNocG9zdDpzZXJ2aWNlLXNlY3JldA==" || f.auth[1] != "Bearer svc-token" {
		t.Fatalf("service credentials: %q", f.auth)
	}
}

// TestPasswordLookup (M4.2 WP-2): a delegated user is resolved with
// LookupIdentity, without a password, with the session facts and the
// service credential; the decision maps as for a login.
func TestPasswordLookup(t *testing.T) {
	f := &fakeAuth{resp: &authv1.AuthResponse{Ok: true, Decision: authv1.AuthDecision_AUTH_DECISION_OK, AccountField: "account", Attributes: attrs("account", "u-anna")}}
	addr, ca := startAuth(t, f)
	p := newPassword(t, addr, ca, nil)

	v := p.Lookup(context.Background(), "anna@example.test", Facts{ClientIP: "192.0.2.7", SessionID: "S1", Method: "plain", TLSProtocol: "TLSv1.3"})
	if v != (Verdict{OK, "u-anna", CauseOK}) {
		t.Fatalf("verdict %+v", v)
	}

	want := &authv1.LookupIdentityRequest{Username: "anna@example.test", ClientIp: "192.0.2.7", ExternalSessionId: "S1", Protocol: "smtp", Method: "plain", Ssl: "on", SslProtocol: "TLSv1.3"}
	if len(f.lookups) != 1 || !proto.Equal(f.lookups[0], want) || f.calls() != 0 || len(f.auth) != 1 {
		t.Fatalf("lookup %v, %d logins, auth %q", f.lookups, f.calls(), f.auth)
	}

	f.resp = &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_FAIL}

	if v := p.Lookup(context.Background(), "nobody@example.test", Facts{}); v.Result != Invalid {
		t.Fatalf("unknown user: %+v", v)
	}
}

func TestPasswordOutages(t *testing.T) {
	f := &fakeAuth{resp: &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_OK}, delay: time.Second}
	addr, ca := startAuth(t, f)

	if got := check(newPassword(t, addr, ca, nil), 100*time.Millisecond); got != (Verdict{Unavailable, "", CauseTimeout}) {
		t.Errorf("slow service: %+v", got)
	}

	// Nothing listens: refused connection.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	_ = l.Close()

	if got := check(newPassword(t, dead, ca, nil), time.Second); got.Result != Unavailable {
		t.Errorf("no service: %+v", got)
	}

	// A server certificate from another CA is never trusted.
	g := &fakeAuth{resp: &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_OK}}
	addr, _ = startAuth(t, g)

	if got := check(newPassword(t, addr, testpki.NewCA(t, "other"), nil), time.Second); got.Result != Unavailable || g.calls() != 0 {
		t.Errorf("foreign server certificate: %+v, %d calls", got, g.calls())
	}
}

func TestPasswordConfig(t *testing.T) {
	for name, c := range map[string]PasswordConfig{
		"no TLS":          {Endpoint: "a:1", BasicUser: "u", BasicPassword: "p"},
		"no credential":   {Endpoint: "a:1", TLS: &tls.Config{MinVersion: tls.VersionTLS12}},
		"two credentials": {Endpoint: "a:1", TLS: &tls.Config{MinVersion: tls.VersionTLS12}, BasicUser: "u", BasicPassword: "p", Bearer: "t"},
		"half basic":      {Endpoint: "a:1", TLS: &tls.Config{MinVersion: tls.VersionTLS12}, BasicUser: "u"},
		"colon in user":   {Endpoint: "a:1", TLS: &tls.Config{MinVersion: tls.VersionTLS12}, BasicUser: "u:x", BasicPassword: "p"},
	} {
		if _, err := NewPassword(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestPasswordTenant (M10.4): every call names the configured tenant exactly
// once, and without one none, so Nauthilus uses its default.
func TestPasswordTenant(t *testing.T) {
	for tenant, want := range map[string]int{"acme": 1, "": 0} {
		f := &fakeAuth{resp: &authv1.AuthResponse{Decision: authv1.AuthDecision_AUTH_DECISION_FAIL}}
		addr, ca := startAuth(t, f)
		p := newPassword(t, addr, ca, func(c *PasswordConfig) { c.Tenant = tenant })

		check(p, 5*time.Second)
		p.Lookup(t.Context(), "anna@example.test", Facts{})

		f.mu.Lock()
		if len(f.tenants) != 2 {
			t.Errorf("tenant %q: %d calls", tenant, len(f.tenants))
		}

		for _, got := range f.tenants {
			if len(got) != want || want == 1 && got[0] != tenant {
				t.Errorf("tenant %q: metadata %q", tenant, got)
			}
		}
		f.mu.Unlock()
	}
}
