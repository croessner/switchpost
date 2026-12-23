package lookup

import (
	"context"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/lookup/lookupv1"
)

// RecipientStatus is what RecipientService says of an address (ARCHITECTURE "Optional
// RecipientService").
type RecipientStatus int

// Recipient statuses.
const (
	NotServed RecipientStatus = iota + 1
	UnknownRecipient
	ValidRecipient
	AliasRecipient
)

// Recipient is one consistent answer about an address: whether its domain is served,
// whether it exists, and where it leads.
type Recipient struct {
	Status RecipientStatus
	// Route is the route a valid recipient takes, empty for the domain's.
	Route string
	// Targets are all direct targets of an alias.
	Targets []string
}

// RecipientResolver answers for whole addresses.
type RecipientResolver interface {
	// ResolveRecipient returns the answer, or an error result.
	ResolveRecipient(ctx context.Context, address string) (Recipient, Result)
}

// Recipient returns RecipientService for the named map context.
func (g *GRPC) Recipient(name string) RecipientResolver { return grpcRecipient{g: g, name: name} }

type grpcRecipient struct {
	g    *GRPC
	name string
}

func (r grpcRecipient) ResolveRecipient(ctx context.Context, address string) (Recipient, Result) {
	req := &lookupv1.ResolveRecipientRequest{Instance: r.g.cfg.Instance, Recipient: address, Context: r.g.context(r.name)}
	if res := r.g.querySize(req); res != nil {
		return Recipient{}, *res
	}

	ctx, cancel := r.g.deadline(ctx)
	defer cancel()

	resp, err := r.g.rcp.ResolveRecipient(ctx, req)
	if err != nil {
		return Recipient{}, rpcFailure(ctx, err)
	}

	return recipientOf(resp)
}

// recipientOf checks that the parts of an answer agree: a route comes with VALID only
// and is named, targets come with ALIAS only and always.
func recipientOf(resp *lookupv1.ResolveRecipientResponse) (Recipient, Result) {
	bad := func(what string) (Recipient, Result) {
		return Recipient{}, Result{Kind: Contract, Detail: what}
	}

	status := map[lookupv1.ResolveRecipientResponse_Status]RecipientStatus{
		lookupv1.ResolveRecipientResponse_DOMAIN_NOT_SERVED: NotServed, lookupv1.ResolveRecipientResponse_UNKNOWN_RECIPIENT: UnknownRecipient,
		lookupv1.ResolveRecipientResponse_VALID: ValidRecipient, lookupv1.ResolveRecipientResponse_ALIAS: AliasRecipient,
	}[resp.GetStatus()]
	targets := resp.GetAlias().GetTargets()

	switch {
	case status == 0:
		return bad("unspecified or unknown recipient status")
	case resp.RouteId != nil && (status != ValidRecipient || resp.GetRouteId() == ""):
		return bad("a route that does not belong to the status")
	case (resp.GetAlias() != nil) != (status == AliasRecipient):
		return bad("alias targets that do not belong to the status")
	case status == AliasRecipient && (len(targets) == 0 || slices.Contains(targets, "")):
		return bad("an alias without targets")
	}

	return Recipient{Status: status, Route: resp.GetRouteId(), Targets: targets}, Result{Kind: Hit}
}

// LimitRecipient is LimitSender for RecipientService.
func (l *Limiter) LimitRecipient(r RecipientResolver, d time.Duration) RecipientResolver {
	return limitedRecipient{l: l, r: r, d: d}
}

type limitedRecipient struct {
	l *Limiter
	r RecipientResolver
	d time.Duration
}

func (x limitedRecipient) ResolveRecipient(ctx context.Context, address string) (Recipient, Result) {
	ctx, cancel := context.WithTimeout(ctx, x.d)
	defer cancel()

	if !x.l.acquire(ctx) {
		return Recipient{}, Result{Kind: Unavailable, Detail: "lookup slots saturated"}
	}
	defer func() { <-x.l.slots }()

	return x.r.ResolveRecipient(ctx, address)
}
