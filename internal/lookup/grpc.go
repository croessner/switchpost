package lookup

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/croessner/switchpost/internal/lookup/lookupv1"
)

// GRPCConfig is one `lookup.connections` entry of type grpc.
type GRPCConfig struct {
	// Endpoint is host:port.
	Endpoint string
	// TLS verifies the provider and presents SwitchPost's client
	// certificate (mTLS).
	TLS *tls.Config
	// Instance names the calling instance in every request.
	Instance string
	// MaxQuery and MaxReply bound the full uncompressed messages.
	MaxQuery, MaxReply int
	ConnectTimeout     time.Duration
	LookupTimeout      time.Duration
}

// GRPC is a client of switchpost.lookup.v1.
type GRPC struct {
	cfg  GRPCConfig
	conn *grpc.ClientConn
	maps lookupv1.MapServiceClient
	acc  lookupv1.AccessServiceClient
	snd  lookupv1.SenderServiceClient
	rcp  lookupv1.RecipientServiceClient
}

// NewGRPC returns a client; it connects on the first lookup.
func NewGRPC(cfg GRPCConfig) (*GRPC, error) {
	connect := cfg.ConnectTimeout
	if connect <= 0 {
		connect = time.Second
	}

	conn, err := grpc.NewClient("passthrough:///"+cfg.Endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(cfg.TLS.Clone())),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(cfg.MaxReply), grpc.MaxCallSendMsgSize(cfg.MaxQuery)),
		grpc.WithUserAgent("switchpost"),
		grpc.WithNoProxy(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 250 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 3 * time.Second},
			MinConnectTimeout: connect,
		}),
	)
	if err != nil {
		return nil, errors.New("lookup: invalid gRPC endpoint")
	}

	return &GRPC{
		cfg: cfg, conn: conn, maps: lookupv1.NewMapServiceClient(conn),
		acc: lookupv1.NewAccessServiceClient(conn), snd: lookupv1.NewSenderServiceClient(conn), rcp: lookupv1.NewRecipientServiceClient(conn),
	}, nil
}

// Close closes the connection.
func (g *GRPC) Close() { _ = g.conn.Close() }

func (g *GRPC) context(name string) *lookupv1.LookupContext {
	return &lookupv1.LookupContext{Instance: g.cfg.Instance, MapName: name}
}

func (g *GRPC) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if g.cfg.LookupTimeout > 0 {
		return context.WithTimeout(ctx, g.cfg.LookupTimeout)
	}

	return context.WithCancel(ctx)
}

// querySize checks the request against MaxQuery before it is sent.
func (g *GRPC) querySize(m proto.Message) *Result {
	if n := proto.Size(m); n > g.cfg.MaxQuery {
		return &Result{Kind: Contract, Detail: fmt.Sprintf("query of %d bytes exceeds %d", n, g.cfg.MaxQuery)}
	}

	return nil
}

// Map returns the named data set of MapService. The individual fields
// and the context carry identical values, for older providers.
func (g *GRPC) Map(name string) Map { return grpcMap{g: g, name: name} }

type grpcMap struct {
	g    *GRPC
	name string
}

func (m grpcMap) Lookup(ctx context.Context, key string) Result {
	req := &lookupv1.LookupRequest{Instance: m.g.cfg.Instance, MapName: m.name, Key: []byte(key), Context: m.g.context(m.name)}
	if r := m.g.querySize(req); r != nil {
		return *r
	}

	ctx, cancel := m.g.deadline(ctx)
	defer cancel()

	resp, err := m.g.maps.Lookup(ctx, req)
	if err != nil {
		return rpcFailure(ctx, err)
	}

	switch r := resp.GetResult().(type) {
	case *lookupv1.LookupResponse_Value:
		return Result{Kind: Hit, Value: r.Value}
	case *lookupv1.LookupResponse_Miss:
		return Result{Kind: Miss}
	default:
		return Result{Kind: Contract, Detail: "missing result branch"}
	}
}

// Access returns the named access map of AccessService. A hit carries
// the action name, which the access consumer parses like a map value.
func (g *GRPC) Access(name string) Map { return grpcAccess{g: g, name: name} }

type grpcAccess struct {
	g    *GRPC
	name string
}

var accessNames = map[lookupv1.AccessAction]string{
	lookupv1.AccessAction_DUNNO: "DUNNO", lookupv1.AccessAction_PERMIT: "PERMIT",
	lookupv1.AccessAction_REJECT: "REJECT", lookupv1.AccessAction_DEFER: "DEFER",
}

func (a grpcAccess) Lookup(ctx context.Context, key string) Result {
	req := &lookupv1.AccessRequest{Context: a.g.context(a.name), Key: []byte(key)}
	if r := a.g.querySize(req); r != nil {
		return *r
	}

	ctx, cancel := a.g.deadline(ctx)
	defer cancel()

	resp, err := a.g.acc.CheckAccess(ctx, req)
	if err != nil {
		return rpcFailure(ctx, err)
	}

	switch r := resp.GetResult().(type) {
	case *lookupv1.AccessResponse_Action:
		if n, ok := accessNames[r.Action]; ok {
			return Result{Kind: Hit, Value: []byte(n)}
		}

		return Result{Kind: Contract, Detail: "unspecified or unknown access action"}
	case *lookupv1.AccessResponse_Miss:
		return Result{Kind: Miss}
	default:
		return Result{Kind: Contract, Detail: "missing result branch"}
	}
}

// SenderVerdict is the answer of SenderService.CheckSender.
type SenderVerdict int

// Sender verdicts.
const (
	SenderAllowed SenderVerdict = iota + 1
	SenderDenied
	SenderUnlisted
)

// SenderChecker checks one account and envelope sender pair.
type SenderChecker interface {
	// CheckSender returns the verdict, or an error result.
	CheckSender(ctx context.Context, account, sender string) (SenderVerdict, Result)
}

// Sender returns SenderService for the named map context.
func (g *GRPC) Sender(name string) SenderChecker { return grpcSender{g: g, name: name} }

type grpcSender struct {
	g    *GRPC
	name string
}

func (s grpcSender) CheckSender(ctx context.Context, account, sender string) (SenderVerdict, Result) {
	req := &lookupv1.CheckSenderRequest{Instance: s.g.cfg.Instance, AccountId: account, EnvelopeSender: sender, Context: s.g.context(s.name)}
	if r := s.g.querySize(req); r != nil {
		return 0, *r
	}

	ctx, cancel := s.g.deadline(ctx)
	defer cancel()

	resp, err := s.g.snd.CheckSender(ctx, req)
	if err != nil {
		return 0, rpcFailure(ctx, err)
	}

	switch resp.GetResult() {
	case lookupv1.CheckSenderResponse_ALLOWED:
		return SenderAllowed, Result{Kind: Hit}
	case lookupv1.CheckSenderResponse_DENIED:
		return SenderDenied, Result{Kind: Hit}
	case lookupv1.CheckSenderResponse_UNLISTED:
		return SenderUnlisted, Result{Kind: Hit}
	default:
		return 0, Result{Kind: Contract, Detail: "unspecified or unknown sender result"}
	}
}

// rpcFailure maps a gRPC error (ARCHITECTURE "Common lookup interface",
// result table). No error is a miss.
func rpcFailure(ctx context.Context, err error) Result {
	st := status.Convert(err)

	// A failed TLS handshake (a foreign CA, a refused client certificate)
	// is a persistent identity fault, not an outage.
	// The client writes this text; no provider message is logged.
	if st.Code() == codes.Unavailable && strings.Contains(st.Message(), "authentication handshake failed") {
		return Result{Kind: Permission, Detail: "tls handshake failed"}
	}

	switch st.Code() {
	case codes.NotFound, codes.Unimplemented:
		return Result{Kind: Config, Detail: "rpc " + st.Code().String()}
	case codes.PermissionDenied, codes.Unauthenticated:
		return Result{Kind: Permission, Detail: "rpc " + st.Code().String()}
	case codes.DeadlineExceeded:
		return Result{Kind: Timeout, Detail: "rpc deadline"}
	case codes.Canceled:
		if ctx.Err() != nil {
			return Result{Kind: Timeout, Detail: "rpc cancelled"}
		}

		return Result{Kind: Unavailable, Detail: "rpc cancelled"}
	case codes.ResourceExhausted, codes.InvalidArgument, codes.OutOfRange, codes.Internal:
		return Result{Kind: Contract, Detail: "rpc " + st.Code().String()}
	default:
		return Result{Kind: Unavailable, Detail: "rpc " + st.Code().String()}
	}
}
