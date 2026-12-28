package nauthilus

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/clientcreds"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/nauthilus/authv1"
)

// PasswordConfig configures the gRPC password path.
type PasswordConfig struct {
	// Endpoint is host:port of the Nauthilus gRPC listener.
	Endpoint string
	// TLS verifies the server; it must not be nil.
	TLS *tls.Config
	// Basic, Bearer or Client authenticates SwitchPost itself; exactly
	// one is set.
	BasicUser, BasicPassword string
	Bearer                   string
	Client                   *ClientCredentials
	// UniqueUserID selects unique_user_id_field instead of account_field
	// as the name of the attribute that holds the account ID.
	UniqueUserID bool
	// Tenant is the Nauthilus tenant of every call; empty sends none.
	Tenant string
}

// tenantMetadata names the tenant of a call at Nauthilus' gRPC authority; an
// unknown or repeated one fails the call.
const tenantMetadata = "x-nauthilus-tenant"

// Facts are the session facts Nauthilus receives with a password check.
type Facts struct {
	ClientIP, ClientPort string
	LocalIP, LocalPort   string
	SessionID            string
	Method               string // "plain" or "login"
	TLSProtocol          string // such as "TLSv1.3"
	TLSCipher            string
	ClientVerify         string // "SUCCESS", "FAILED" or "NONE"
	Attempt              uint32
	// Protocol is the service the user logs in to; empty is "smtp".
	Protocol string
}

// protocol is the protocol name of a request.
func (f Facts) protocol() string {
	if f.Protocol == "" {
		return "smtp"
	}

	return f.Protocol
}

// Password checks PLAIN and LOGIN credentials.
type Password struct {
	conn   *grpc.ClientConn
	client authv1.AuthServiceClient
	unique bool
	tenant string
	// tokens is set with client credentials only.
	tokens *clientcreds.Source
}

// NewPassword prepares the connection; it does not dial until the first
// check, so an unreachable service does not stop the role.
func NewPassword(c PasswordConfig) (*Password, error) {
	if c.TLS == nil {
		return nil, errors.New("nauthilus: the password path needs TLS")
	}

	auth, tokens, err := serviceCredential(c)
	if err != nil {
		return nil, err
	}

	conn, err := grpc.NewClient("passthrough:///"+c.Endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(c.TLS.Clone())),
		grpc.WithPerRPCCredentials(auth),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxResponseBytes)),
		grpc.WithUserAgent("switchpost"),
		// No proxy from the environment; a silently vanished peer is
		// noticed by keepalive, not by the kernel minutes later.
		grpc.WithNoProxy(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		// Reconnect within seconds once Nauthilus is back; grpc's default
		// backoff waits up to two minutes.
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 250 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: maxReconnectDelay},
			MinConnectTimeout: 5 * time.Second,
		}),
	)
	if err != nil {
		return nil, errors.New("nauthilus: invalid gRPC endpoint")
	}

	return &Password{conn: conn, client: authv1.NewAuthServiceClient(conn), unique: c.UniqueUserID, tenant: c.Tenant, tokens: tokens}, nil
}

// serviceCredential is SwitchPost's own credential; the token source is
// nil without client credentials.
func serviceCredential(c PasswordConfig) (credentials.PerRPCCredentials, *clientcreds.Source, error) {
	basic := c.BasicUser != "" || c.BasicPassword != ""

	switch {
	case c.Client != nil && !basic && c.Bearer == "":
		s, err := clientcreds.New(*c.Client)

		return s, s, err
	case c.Client == nil && !basic && c.Bearer != "":
		return serviceAuth{header: "Bearer " + c.Bearer}, nil, nil
	case c.Client == nil && c.Bearer == "" && c.BasicUser != "" && c.BasicPassword != "" && !strings.Contains(c.BasicUser, ":"):
		return serviceAuth{header: "Basic " + base64.StdEncoding.EncodeToString([]byte(c.BasicUser+":"+c.BasicPassword))}, nil, nil
	}

	return nil, nil, errors.New("nauthilus: exactly one service credential (basic without ':' in the user name, bearer or client credentials) is required")
}

// maxReconnectDelay bounds the wait between connection attempts.
const maxReconnectDelay = 3 * time.Second

// maxResponseBytes bounds one AuthResponse.
const maxResponseBytes = 1 << 20

// Close releases the connection.
func (p *Password) Close() error {
	if p.tokens != nil {
		p.tokens.Close()
	}

	return p.conn.Close()
}

// Check verifies username and password. ctx bounds the call.
func (p *Password) Check(ctx context.Context, username, password string, f Facts) Verdict {
	req := &authv1.AuthRequest{
		Username: username, Password: password,
		ClientIp: f.ClientIP, ClientPort: f.ClientPort, LocalIp: f.LocalIP, LocalPort: f.LocalPort,
		ExternalSessionId: f.SessionID, Protocol: f.protocol(), Method: f.Method,
		SslProtocol: f.TLSProtocol, SslCipher: f.TLSCipher, SslClientVerify: f.ClientVerify,
		AuthLoginAttempt: f.Attempt,
	}
	if f.TLSProtocol != "" {
		req.Ssl = "on"
	}

	ctx, used := p.outgoing(ctx)

	resp, err := p.client.Authenticate(ctx, req)
	if err != nil {
		return p.failed(ctx, err, used)
	}

	return p.decide(resp)
}

// Lookup resolves username to its account without a password, for a
// service that already logged in and names this user as its
// authorization identity (RFC 4616 §2; M4.2 WP-2). An unknown user is
// Invalid.
func (p *Password) Lookup(ctx context.Context, username string, f Facts) Verdict {
	v, _ := p.Identity(ctx, username, f)

	return v
}

// Identity is Lookup with the attributes Nauthilus returns for the user, nil
// unless the verdict is OK.
func (p *Password) Identity(ctx context.Context, username string, f Facts) (Verdict, map[string][]string) {
	req := &authv1.LookupIdentityRequest{
		Username: username,
		ClientIp: f.ClientIP, ClientPort: f.ClientPort, LocalIp: f.LocalIP, LocalPort: f.LocalPort,
		ExternalSessionId: f.SessionID, Protocol: f.protocol(), Method: f.Method,
		SslProtocol: f.TLSProtocol, SslCipher: f.TLSCipher, SslClientVerify: f.ClientVerify,
	}
	if f.TLSProtocol != "" {
		req.Ssl = "on"
	}

	ctx, used := p.outgoing(ctx)

	resp, err := p.client.LookupIdentity(ctx, req)
	if err != nil {
		return p.failed(ctx, err, used), nil
	}

	v := p.decide(resp)
	if v.Result != OK {
		return v, nil
	}

	attrs := make(map[string][]string, len(resp.GetAttributes()))
	for k, a := range resp.GetAttributes() {
		attrs[k] = a.GetValues()
	}

	return v, attrs
}

// outgoing names the tenant and tracks the token of a call.
func (p *Password) outgoing(ctx context.Context) (context.Context, *atomic.Pointer[string]) {
	if p.tenant != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, tenantMetadata, p.tenant)
	}

	return withUsedToken(ctx)
}

// withUsedToken lets the token source name the token it gives a call.
func withUsedToken(ctx context.Context) (context.Context, *atomic.Pointer[string]) {
	used := &atomic.Pointer[string]{}

	return context.WithValue(ctx, clientcreds.UsedToken{}, used), used
}

// failed maps a failed call and gives up a token Nauthilus refused.
func (p *Password) failed(ctx context.Context, err error, used *atomic.Pointer[string]) Verdict {
	if token := used.Load(); p.tokens != nil && token != nil && status.Code(err) == codes.Unauthenticated {
		p.tokens.Refused(ctx, *token)
	}

	return callError(ctx, err)
}

// callError maps a failed call. Unauthenticated and PermissionDenied
// concern SwitchPost's own credential, never the user's password.
func callError(ctx context.Context, err error) Verdict {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return unavailable(CauseTimeout)
	}

	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied:
		return unavailable(CauseServiceAuth)
	case codes.DeadlineExceeded:
		return unavailable(CauseTimeout)
	default:
		return unavailable(CauseUnavailable)
	}
}

// decide maps the decision. OK must agree with ok=true and name an
// account; anything else contradictory is a contract error (454).
func (p *Password) decide(r *authv1.AuthResponse) Verdict {
	switch r.GetDecision() {
	case authv1.AuthDecision_AUTH_DECISION_OK:
		if !r.GetOk() {
			return unavailable(CauseContract)
		}

		field := r.GetAccountField()
		if p.unique {
			field = r.GetUniqueUserIdField()
		}

		account, ok := single(r, field)
		if !ok {
			return unavailable(CauseContract)
		}

		return Verdict{Result: OK, Account: account, Cause: CauseOK}
	case authv1.AuthDecision_AUTH_DECISION_FAIL:
		if r.GetOk() {
			return unavailable(CauseContract)
		}

		return invalid(CauseRefused)
	case authv1.AuthDecision_AUTH_DECISION_TEMPFAIL:
		return unavailable(CauseTempFail)
	default:
		return unavailable(CauseContract)
	}
}

// single returns the one value of the named attribute; a missing field,
// several distinct values or an invalid value is no account.
func single(r *authv1.AuthResponse, field string) (string, bool) {
	if field == "" {
		return "", false
	}

	vals := r.GetAttributes()[field].GetValues()
	if len(vals) == 0 {
		return "", false
	}

	for _, v := range vals[1:] {
		if v != vals[0] {
			return "", false
		}
	}

	return vals[0], validAccount(vals[0])
}

// serviceAuth sends SwitchPost's credential with every call, only over
// TLS.
type serviceAuth struct{ header string }

func (s serviceAuth) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": s.header}, nil
}

func (serviceAuth) RequireTransportSecurity() bool { return true }
