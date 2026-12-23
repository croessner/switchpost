package receive

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// aliases expands addresses at served domains (docs/addresses-and-provenance.md,
// "Aliases and forwarding"): recursively, with finite limits, detecting
// loops along each path, never truncating.
type aliases struct {
	name       string
	m          lookup.Map
	limits     config.AliasLimits
	forward    []string // external domains an alias may forward to
	forwardAny bool     // lookup.alias_forward_any: every external domain
	self       bool     // lookup.alias_self_target: mailbox
}

// leaf is one final target of an expansion and the path to it.
type leaf struct {
	address, route string
	path           []string // alias addresses between the RCPT and the leaf
}

// errAlias is an expansion that cannot complete: a failed lookup, a
// broken mapping, a loop or an exceeded limit. It defers the RCPT.
var errAlias = errors.New("alias expansion failed")

// expansion is the state of one RCPT's expansion.
type expansion struct {
	r        *rules
	a        *aliases
	domains  map[string]string // served domain → route
	f        sessionFacts      // the session, whose memo keeps resolved domains
	refs     int64
	calls    int64
	deadline time.Time
	leaves   []leaf
	// sender is a non-null reverse-path: a return address of srsmail
	// among the leaves refuses the RCPT before its lookup.
	sender bool
}

// errReturnSender is a leaf at srsmail's return domain for a transaction
// with a non-null reverse-path: srsmail returns bounces only.
var errReturnSender = errors.New("receive: return address for a non-null sender")

func compileAliases(r *rules, ic config.Instance, lk *lookups) {
	// A recipient service may answer with an alias as well (M17.2).
	services := slices.ContainsFunc(ic.InboundDomains, func(d config.InboundDomain) bool { return d.RecipientService != "" })
	if ic.AliasMap == "" && !services {
		return
	}

	var m lookup.Map
	if ic.AliasMap != "" {
		m = lk.build(ic, ic.AliasMap, directoryMap)
	}

	r.aliases = &aliases{
		name: ic.AliasMap, m: m, limits: ic.AliasLimits, forward: lower(ic.AliasForwardDomains), forwardAny: ic.AliasForwardAny,
		self: ic.AliasSelfTarget == "mailbox",
	}
}

// lookupAlias asks the alias map for an address: its targets, nil for a
// genuine miss, or errAlias.
func (x *expansion) lookupAlias(ctx context.Context, addr string) ([]string, error) {
	sd, failed := x.r.resolve(ctx, x.f, addr)

	switch {
	case failed:
		return nil, errAlias
	case sd.rcpt != nil:
		return x.serviceTargets(sd.rcpt, addr)
	case x.a.m == nil:
		return nil, nil
	}

	res, err := x.query(ctx, addr)
	if err != nil {
		return nil, err
	}

	// The address without its extension, which an alias found that way
	// passes on to its targets (Postfix propagate_unmatched_extensions).
	ext := ""

	if base, e, ok := x.r.extension(addr); ok && res.Kind == lookup.Miss {
		if res, err = x.query(ctx, base); err != nil {
			return nil, err
		}

		ext = e
	}

	switch {
	case res.Kind == lookup.Miss:
		return nil, nil
	case res.Failed():
		x.r.lookupFailed("aliases", x.a.name, res)

		return nil, errAlias
	case res.Empty():
		x.r.lookupFailed("aliases", x.a.name, lookup.Result{Kind: lookup.Contract, Detail: "empty value"})

		return nil, errAlias
	}

	targets := aliasItems(res)
	if int64(len(targets)) > x.a.limits.MaxDirectTargets {
		x.r.aliasAlarm("limit of direct targets", addr)

		return nil, errAlias
	}

	// The map's own targets must be valid; so must each one with the
	// extension it receives.
	if !x.validTargets(targets) {
		return nil, errAlias
	}

	if ext != "" {
		if targets = withExtension(targets, ext); !x.validTargets(targets) {
			return nil, errAlias
		}
	}

	return targets, nil
}

// serviceTargets are the targets a recipient service gave with its answer. The alias map
// is not asked about its addresses: they come from one state of the data.
func (x *expansion) serviceTargets(rcpt *lookup.Recipient, addr string) ([]string, error) {
	x.calls++

	switch {
	case x.calls > x.a.limits.MaxCalls || !time.Now().Before(x.deadline):
		x.r.aliasAlarm("limit of map calls or time", addr)

		return nil, errAlias
	case int64(len(rcpt.Targets)) > x.a.limits.MaxDirectTargets:
		x.r.aliasAlarm("limit of direct targets", addr)

		return nil, errAlias
	}

	return rcpt.Targets, nil
}

// aliasItems returns an alias hit's targets. A dynamic value lists them
// as Postfix reads a virtual alias result, so spaces and tabs around each
// comma-separated target are dropped ("a@x, b@y").
func aliasItems(res lookup.Result) []string {
	items := res.Items()
	if res.List != nil {
		return items
	}

	for i, t := range items {
		items[i] = strings.Trim(t, " \t")
	}

	return items
}

// validTargets checks alias targets as addresses the queue can carry.
func (x *expansion) validTargets(targets []string) bool {
	if !validAliasTargets(targets) {
		x.r.lookupFailed("aliases", x.a.name, lookup.Result{Kind: lookup.Contract, Detail: "invalid target address"})

		return false
	}

	return true
}

// validAliasTargets reports alias targets that are all mailboxes the
// queue can carry.
func validAliasTargets(targets []string) bool {
	return !slices.ContainsFunc(targets, func(t string) bool {
		_, err := smtp.ParseMailbox(t)

		return err != nil || len(t) > queuewire.MaxAddress || strings.ContainsFunc(t, func(c rune) bool { return c <= ' ' || c > '~' })
	})
}

// query asks the alias map for one key within the expansion's limits;
// each member of a list map (M5.3) counts as a call of its own.
func (x *expansion) query(ctx context.Context, addr string) (lookup.Result, error) {
	members, list := x.a.m.(lookup.First)
	if !list {
		members = lookup.First{x.a.m}
	}

	for _, m := range members {
		x.calls++
		if x.calls > x.a.limits.MaxCalls || !time.Now().Before(x.deadline) {
			x.r.aliasAlarm("limit of map calls or time", addr)

			return lookup.Result{}, errAlias
		}

		if r := m.Lookup(ctx, recipientKey(addr)); r.Kind != lookup.Miss {
			return r, nil
		}
	}

	return lookup.Result{Kind: lookup.Miss}, nil
}

// withExtension inserts ext before the domain of each target; a quoted
// local part stays as it is.
func withExtension(targets []string, ext string) []string {
	out := make([]string, 0, len(targets))

	for _, t := range targets {
		at := strings.LastIndexByte(t, '@')
		if at > 0 && !strings.HasPrefix(t, `"`) {
			t = t[:at] + ext + t[at:]
		}

		out = append(out, t)
	}

	return out
}

// walk expands addr reached along path. A served address with a mapping
// expands; one without is a final mailbox its directory must confirm; an
// external address is a leaf only within the forwarding domains.
func (x *expansion) walk(ctx context.Context, addr string, path []string) error {
	x.refs++
	if x.refs > x.a.limits.MaxReferences || int64(len(path)) > x.a.limits.MaxDepth {
		x.r.aliasAlarm("limit of depth or references", addr)

		return errAlias
	}

	key := recipientKey(addr)
	if slices.ContainsFunc(path, func(p string) bool { return recipientKey(p) == key }) {
		x.r.aliasAlarm("loop", addr)

		return errAlias
	}

	domain := domainOf(addr)

	route, served, err := x.domainRoute(ctx, addr)
	if err != nil {
		return err
	}

	if !served {
		return x.forwardLeaf(addr, domain, path)
	}

	returns := x.r.dirs[domain].returns

	targets, err := x.aliasTargets(ctx, addr, returns)
	if err != nil {
		return err
	}

	if targets == nil {
		// A final mailbox: an unknown one is a broken mapping, not an
		// unknown recipient of this RCPT.
		if len(path) > 0 {
			if rp, ok := x.r.directory(ctx, x.f, addr); !ok {
				if rp.Code == replyUnknownRecipient.Code {
					x.r.aliasAlarm("target without mailbox", addr)
				}

				return errAlias
			}
		}

		x.add(leaf{address: addr, route: route, path: path})

		return nil
	}

	next := append(slices.Clone(path), addr)
	for _, t := range targets {
		if err := x.target(ctx, t, addr, next); err != nil {
			return err
		}
	}

	return nil
}

// forwardLeaf records an external target, which leaves through the relay
// host within the forwarding domains; elsewhere it is a broken mapping.
func (x *expansion) forwardLeaf(addr, domain string, path []string) error {
	if !x.a.forwardAny && !slices.Contains(x.a.forward, domain) || x.r.relayHost == "" {
		// A broken operator mapping: defer and alert.
		x.r.aliasAlarm("external target outside lookup.alias_forward_domains", addr)

		return errAlias
	}

	x.add(leaf{address: addr, route: x.r.relayHost, path: path})

	return nil
}

// domainRoute is the route of a served domain, static or resolved by a
// domain map; a failed domain map defers the expansion.
func (x *expansion) domainRoute(ctx context.Context, addr string) (string, bool, error) {
	if x.domains == nil {
		return "", false, nil
	}

	if !x.r.hasDomainMaps() {
		route, served := x.domains[domainOf(addr)]

		return route, served, nil
	}

	sd, failed := x.r.resolve(ctx, x.f, addr)
	if failed {
		return "", false, errAlias
	}

	return sd.route, sd.served, nil
}

// target follows one target of the alias addr reached along path: a
// target naming addr itself is its own mailbox with
// lookup.alias_self_target: mailbox, every other target is walked.
func (x *expansion) target(ctx context.Context, t, addr string, path []string) error {
	if x.a.self && recipientKey(t) == recipientKey(addr) {
		route, _ := x.r.knownRoute(x.f, x.domains, addr)

		return x.selfTarget(ctx, t, route, path)
	}

	return x.walk(ctx, t, path)
}

// selfTarget delivers an alias that names itself to its own mailbox
// (lookup.alias_self_target: mailbox): the mailbox must exist, as for any
// final target, and is not expanded again.
func (x *expansion) selfTarget(ctx context.Context, addr, route string, path []string) error {
	x.refs++
	if x.refs > x.a.limits.MaxReferences || int64(len(path)) > x.a.limits.MaxDepth {
		x.r.aliasAlarm("limit of depth or references", addr)

		return errAlias
	}

	if rp, ok := x.r.directory(ctx, x.f, addr); !ok {
		if rp.Code == replyUnknownRecipient.Code {
			x.r.aliasAlarm("target without mailbox", addr)
		}

		return errAlias
	}

	x.add(leaf{address: addr, route: route, path: path})

	return nil
}

// add records a leaf; a second path from the same RCPT to one target keeps
// the first (one origin appears once per recipient).
//
// Targets at served domains compare by their directory key, so case
// variants of one mailbox are one leaf with the first spelling; external targets compare exactly.
func (x *expansion) add(l leaf) {
	key := func(a string) string {
		if _, served := x.r.knownRoute(x.f, x.domains, a); served {
			return x.r.directoryKey(a)
		}

		return a
	}

	if !slices.ContainsFunc(x.leaves, func(e leaf) bool { return key(e.address) == key(l.address) && e.route == l.route }) {
		x.leaves = append(x.leaves, l)
	}
}

// expand resolves a received recipient at a served domain. It returns nil
// leaves for an address without a mapping (the caller checks it as a
// mailbox), the leaves of an alias, or a deferring reply.
func (r *rules) expand(ctx context.Context, f sessionFacts, rcpt string, domains map[string]string) ([]leaf, smtp.Reply) {
	if r.aliases == nil {
		return nil, smtp.Reply{}
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(r.aliases.limits.Timeout))
	defer cancel()

	x := &expansion{r: r, a: r.aliases, domains: domains, f: f, deadline: time.Now().Add(time.Duration(r.aliases.limits.Timeout)), sender: !f.nullSender}

	x.refs++

	targets, err := x.lookupAlias(ctx, rcpt)
	if err != nil {
		return nil, replyLookup
	}

	if targets == nil {
		return nil, smtp.Reply{}
	}

	for _, t := range targets {
		if err := x.target(ctx, t, rcpt, []string{rcpt}); errors.Is(err, errReturnSender) {
			return nil, replyRcptDenied
		} else if err != nil {
			return nil, replyLookup
		}
	}

	return x.leaves, smtp.Reply{}
}

// aliasAlarm logs a broken or oversized mapping at error level with the
// address where expansion stopped: a key or target of the operator's own
// alias map, so the mapping can be found. Message
// content and session data never appear.
func (r *rules) aliasAlarm(reason, addr string) {
	if r.dirs[domainOf(addr)].returns {
		// An address at srsmail's return domain is a return token:
		// never in a log, on any failure path.
		addr = "(return address)@" + domainOf(addr)
	}

	r.log.Error("alias expansion failed", "map", r.aliasesName(), "reason", reason, "address", addr)
}

func (r *rules) aliasesName() string {
	if r.aliases == nil {
		return ""
	}

	return r.aliases.name
}

// aliasTargets are the targets of a served address: none for one of
// srsmail's return addresses, which are never aliases and refuse a
// non-null sender before their own lookup (rcpt.go returnsRefused).
func (x *expansion) aliasTargets(ctx context.Context, addr string, returns bool) ([]string, error) {
	switch {
	case returns && x.sender:
		return nil, errReturnSender
	case returns:
		return nil, nil
	}

	return x.lookupAlias(ctx, addr)
}
