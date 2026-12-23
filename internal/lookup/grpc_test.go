package lookup

import (
	"context"
	"crypto/tls"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/croessner/switchpost/internal/lookup/lookuptest"
	"github.com/croessner/switchpost/internal/lookup/lookupv1"
	"github.com/croessner/switchpost/internal/testpki"
)

func grpcClient(t *testing.T, srv *lookuptest.Server, ca *testpki.CA, client tls.Certificate) *GRPC {
	t.Helper()

	g, err := NewGRPC(GRPCConfig{
		Endpoint: srv.Addr, Instance: "mx",
		TLS:      &tls.Config{RootCAs: ca.Pool(), ServerName: "127.0.0.1", Certificates: []tls.Certificate{client}, MinVersion: tls.VersionTLS12},
		MaxQuery: 200, MaxReply: 200, ConnectTimeout: time.Second, LookupTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(g.Close)

	return g
}

// mapAnswers answers by key: every MapService result and error.
func mapAnswers(r *lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
	value := func(v []byte) *lookupv1.LookupResponse {
		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: v}}
	}
	answers := map[string]func() (*lookupv1.LookupResponse, error){
		"hit":   func() (*lookupv1.LookupResponse, error) { return value([]byte("u-anna")), nil },
		"empty": func() (*lookupv1.LookupResponse, error) { return value(nil), nil },
		"miss": func() (*lookupv1.LookupResponse, error) {
			return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
		},
		"nobranch": func() (*lookupv1.LookupResponse, error) { return &lookupv1.LookupResponse{}, nil },
		"big":      func() (*lookupv1.LookupResponse, error) { return value([]byte(strings.Repeat("x", 300))), nil },
		"slow": func() (*lookupv1.LookupResponse, error) {
			time.Sleep(time.Second)

			return &lookupv1.LookupResponse{}, nil
		},
		"notfound": func() (*lookupv1.LookupResponse, error) { return nil, status.Error(codes.NotFound, "no such map") },
		"denied": func() (*lookupv1.LookupResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "not for you")
		},
		"unauth": func() (*lookupv1.LookupResponse, error) { return nil, status.Error(codes.Unauthenticated, "who") },
	}

	if a, ok := answers[string(r.GetKey())]; ok {
		return a()
	}

	return nil, status.Error(codes.Unavailable, "down")
}

// TestGRPCMap maps every MapService answer and error; no error is a miss
// (ARCHITECTURE "Common lookup interface", result table).
func TestGRPCMap(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	srv.Map = mapAnswers

	m := grpcClient(t, srv, srv.CA, srv.Client.Cert).Map("sender_logins")
	ctx := context.Background()

	for key, want := range map[string]Kind{
		"hit": Hit, "empty": Hit, "miss": Miss, "nobranch": Contract, "big": Contract, "slow": Timeout,
		"notfound": Config, "denied": Permission, "unauth": Permission, "down": Unavailable,
		strings.Repeat("k", 200): Contract,
	} {
		if got := m.Lookup(ctx, key); got.Kind != want {
			t.Errorf("%.20s: %v (%s), want %v", key, got.Kind, got.Detail, want)
		}
	}

	if got := m.Lookup(ctx, "empty"); !got.Empty() {
		t.Fatalf("empty hit: %+v", got)
	}

	// The fields and the context carry identical values; an oversize
	// query never left the client.
	for _, r := range srv.Requests() {
		req, ok := r.(*lookupv1.LookupRequest)
		if !ok || req.GetInstance() != "mx" || req.GetMapName() != "sender_logins" ||
			req.GetContext().GetInstance() != "mx" || req.GetContext().GetMapName() != "sender_logins" || len(req.GetKey()) >= 200 {
			t.Fatalf("request %v", r)
		}
	}
}

// TestGRPCAccessAndSender: actions and sender verdicts map; an
// unspecified or unknown value or a missing branch is a contract error.
func TestGRPCAccessAndSender(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	srv.Access = func(r *lookupv1.AccessRequest) (*lookupv1.AccessResponse, error) {
		actions := map[string]lookupv1.AccessAction{
			"dunno": lookupv1.AccessAction_DUNNO, "permit": lookupv1.AccessAction_PERMIT, "reject": lookupv1.AccessAction_REJECT,
			"defer": lookupv1.AccessAction_DEFER, "unspecified": lookupv1.AccessAction_UNSPECIFIED, "unknown": lookupv1.AccessAction(99),
		}
		if a, ok := actions[string(r.GetKey())]; ok {
			return &lookupv1.AccessResponse{Result: &lookupv1.AccessResponse_Action{Action: a}}, nil
		}

		if string(r.GetKey()) == "nobranch" {
			return &lookupv1.AccessResponse{}, nil
		}

		return &lookupv1.AccessResponse{Result: &lookupv1.AccessResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
	}
	srv.Sender = func(r *lookupv1.CheckSenderRequest) (*lookupv1.CheckSenderResponse, error) {
		results := map[string]lookupv1.CheckSenderResponse_Result{
			"u-anna": lookupv1.CheckSenderResponse_ALLOWED, "u-ben": lookupv1.CheckSenderResponse_DENIED,
			"u-cara": lookupv1.CheckSenderResponse_UNLISTED,
		}

		return &lookupv1.CheckSenderResponse{Result: results[r.GetAccountId()]}, nil
	}

	g := grpcClient(t, srv, srv.CA, srv.Client.Cert)
	acc, ctx := g.Access("recipient_access"), context.Background()

	for key, want := range map[string]string{"dunno": "DUNNO", "permit": "PERMIT", "reject": "REJECT", "defer": "DEFER"} {
		if got := acc.Lookup(ctx, key); got.Kind != Hit || string(got.Value) != want {
			t.Errorf("%s: %+v", key, got)
		}
	}

	for key, want := range map[string]Kind{"unspecified": Contract, "unknown": Contract, "nobranch": Contract, "other": Miss} {
		if got := acc.Lookup(ctx, key); got.Kind != want {
			t.Errorf("%s: %+v", key, got)
		}
	}

	snd := g.Sender("sender_logins")

	for account, want := range map[string]SenderVerdict{"u-anna": SenderAllowed, "u-ben": SenderDenied, "u-cara": SenderUnlisted} {
		if v, r := snd.CheckSender(ctx, account, "anna@example.test"); v != want || r.Failed() {
			t.Errorf("%s: %v %+v", account, v, r)
		}
	}

	if v, r := snd.CheckSender(ctx, "u-dora", "anna@example.test"); v != 0 || r.Kind != Contract {
		t.Fatalf("unspecified: %v %+v", v, r)
	}
}

// TestGRPCIdentity: a provider certificate from another CA and a client
// certificate the provider does not accept both fail as errors.
func TestGRPCIdentity(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	srv.Map = func(*lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: []byte("x")}}, nil
	}

	other := testpki.NewCA(t, "other CA")

	if got := grpcClient(t, srv, other, srv.Client.Cert).Map("m").Lookup(context.Background(), "k"); got.Kind != Permission {
		t.Fatalf("foreign server CA: %+v", got)
	}

	// TLS 1.3 reports a refused client certificate only after the
	// handshake: the first call may see a broken connection.
	if got := grpcClient(t, srv, srv.CA, other.Client(t, "intruder").Cert).Map("m").Lookup(context.Background(), "k"); got.Kind != Permission && got.Kind != Unavailable {
		t.Fatalf("foreign client certificate: %+v", got)
	}

	if got := grpcClient(t, srv, srv.CA, srv.Client.Cert).Map("m").Lookup(context.Background(), "k"); got.Kind != Hit {
		t.Fatalf("valid identity: %+v", got)
	}
}

// TestGRPCSizeBoundaries: a query or reply at the limit passes, one byte
// more is a contract error; an oversize query never reaches the provider.
func TestGRPCSizeBoundaries(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	g := grpcClient(t, srv, srv.CA, srv.Client.Cert)
	ctx := context.Background()

	// Query: size the key so that the whole request is exactly MaxQuery.
	base := proto.Size(&lookupv1.LookupRequest{Instance: "mx", MapName: "m", Context: &lookupv1.LookupContext{Instance: "mx", MapName: "m"}})
	keyAt := 200 - base - 3 // tag and two length octets for a key of 128 to 16383 octets
	srv.Map = func(*lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
	}

	at := &lookupv1.LookupRequest{Instance: "mx", MapName: "m", Key: []byte(strings.Repeat("k", keyAt)), Context: &lookupv1.LookupContext{Instance: "mx", MapName: "m"}}
	if proto.Size(at) != 200 {
		t.Fatalf("query sizing: %d", proto.Size(at))
	}

	seen := len(srv.Requests())

	if got := g.Map("m").Lookup(ctx, strings.Repeat("k", keyAt)); got.Kind != Miss {
		t.Fatalf("query at the limit: %+v", got)
	}

	if got := g.Map("m").Lookup(ctx, strings.Repeat("k", keyAt+1)); got.Kind != Contract {
		t.Fatalf("query one over: %+v", got)
	}

	if n := len(srv.Requests()); n != seen+1 {
		t.Fatalf("provider saw %d requests, want %d", n, seen+1)
	}

	// Reply: a value whose response is exactly MaxReply, then one more.
	reply := func(n int) *lookupv1.LookupResponse {
		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: []byte(strings.Repeat("v", n))}}
	}

	valueAt := 200 - 3
	if proto.Size(reply(valueAt)) != 200 {
		t.Fatalf("reply sizing: %d", proto.Size(reply(valueAt)))
	}

	srv.Map = func(r *lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		if string(r.GetKey()) == "at" {
			return reply(valueAt), nil
		}

		return reply(valueAt + 1), nil
	}

	if got := g.Map("m").Lookup(ctx, "at"); got.Kind != Hit || len(got.Value) != valueAt {
		t.Fatalf("reply at the limit: %v %d", got.Kind, len(got.Value))
	}

	if got := g.Map("m").Lookup(ctx, "over"); got.Kind != Contract {
		t.Fatalf("reply one over: %+v", got)
	}
}

// TestGRPCProviderRestart: while the provider is down lookups fail fast
// as Unavailable; after it returns, lookups succeed within the backoff.
func TestGRPCProviderRestart(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	srv.Map = func(*lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: []byte("x")}}, nil
	}

	m := grpcClient(t, srv, srv.CA, srv.Client.Cert).Map("m")
	ctx := context.Background()

	if got := m.Lookup(ctx, "k"); got.Kind != Hit {
		t.Fatalf("before: %+v", got)
	}

	srv.Stop()

	if got := m.Lookup(ctx, "k"); got.Kind != Unavailable && got.Kind != Timeout {
		t.Fatalf("down: %+v", got)
	}

	srv.Restart(t)

	deadline := time.Now().Add(5 * time.Second)

	for {
		got := m.Lookup(ctx, "k")
		if got.Kind == Hit {
			break
		}

		if time.Now().After(deadline) {
			t.Fatalf("no recovery: %+v", got)
		}

		time.Sleep(100 * time.Millisecond)
	}
}

// TestGRPCRecipient (M17.2): the parts of an answer have to agree; one that says two
// things is an error, never an unknown recipient.
func TestGRPCRecipient(t *testing.T) {
	type response = lookupv1.ResolveRecipientResponse

	alias := func(targets ...string) *lookupv1.AliasExpansion { return &lookupv1.AliasExpansion{Targets: targets} }
	route, none := "west", ""

	answers := map[string]*response{
		"valid": {Status: lookupv1.ResolveRecipientResponse_VALID}, "routed": {Status: lookupv1.ResolveRecipientResponse_VALID, RouteId: &route},
		"unknown": {Status: lookupv1.ResolveRecipientResponse_UNKNOWN_RECIPIENT}, "elsewhere": {Status: lookupv1.ResolveRecipientResponse_DOMAIN_NOT_SERVED},
		"alias": {Status: lookupv1.ResolveRecipientResponse_ALIAS, Alias: alias("a@x.test", "b@x.test")},

		"unspecified": {}, "future": {Status: 99}, "empty route": {Status: lookupv1.ResolveRecipientResponse_VALID, RouteId: &none},
		"route of an unknown": {Status: lookupv1.ResolveRecipientResponse_UNKNOWN_RECIPIENT, RouteId: &route}, "valid alias": {Status: lookupv1.ResolveRecipientResponse_VALID, Alias: alias("a@x.test")},
		"no targets": {Status: lookupv1.ResolveRecipientResponse_ALIAS, Alias: alias()}, "no alias": {Status: lookupv1.ResolveRecipientResponse_ALIAS},
		"empty target": {Status: lookupv1.ResolveRecipientResponse_ALIAS, Alias: alias("a@x.test", "")}, "routed alias": {Status: lookupv1.ResolveRecipientResponse_ALIAS, RouteId: &route, Alias: alias("a@x.test")},
	}

	srv := lookuptest.Start(t, 1<<20)
	srv.Recipient = func(r *lookupv1.ResolveRecipientRequest) (*response, error) {
		if r.GetContext().GetMapName() != "people" || r.GetInstance() == "" {
			return nil, status.Error(codes.PermissionDenied, "context")
		}

		return answers[r.GetRecipient()], nil
	}

	c := grpcClient(t, srv, srv.CA, srv.Client.Cert).Recipient("people")

	for addr, want := range map[string]Recipient{
		"valid": {Status: ValidRecipient}, "routed": {Status: ValidRecipient, Route: "west"}, "unknown": {Status: UnknownRecipient}, "elsewhere": {Status: NotServed},
		"alias": {Status: AliasRecipient, Targets: []string{"a@x.test", "b@x.test"}},
	} {
		if got, res := c.ResolveRecipient(t.Context(), addr); res.Kind != Hit || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %+v", addr, got, res)
		}

		delete(answers, addr)
	}

	for addr := range answers {
		if got, res := c.ResolveRecipient(t.Context(), addr); res.Kind != Contract || got.Status != 0 {
			t.Errorf("%s: %+v %+v", addr, got, res)
		}
	}

	srv.Stop()

	if _, res := NewLimiter(1, 1, time.Second).LimitRecipient(c, time.Second).ResolveRecipient(t.Context(), "valid"); !res.Failed() {
		t.Errorf("a stopped service: %+v", res)
	}
}
