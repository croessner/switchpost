package receive

import (
	"context"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/lookupconn"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/receive/policysvc"
)

// lookups are the instance's external lookup clients and the maps that
// name their data sets, all behind one limiter (lookup.max_parallel).
// member builds a consumer's view of one map: static keys normalized for
// it, a connection map as it is.
type member func(config.LookupMap, lookup.Map) lookup.Map

// build returns the consumer's view of the named map; a list map (M5.3)
// becomes its members, each built the same way, asked in order.
func (lk *lookups) build(ic config.Instance, name string, b member) lookup.Map {
	m := ic.Maps[name]
	if !m.List() {
		return notedMap{name, b(m, lk.maps[name])}
	}

	out := make(lookup.First, 0, len(m.MapsRef))
	for _, ref := range m.MapsRef {
		out = append(out, notedMap{ref, b(ic.Maps[ref], lk.maps[ref])})
	}

	return out
}

type lookups struct {
	set     *lookupconn.Set                 // every open map, for an operator's question
	maps    map[string]lookup.Map           // maps with a connection
	senders map[string]lookup.SenderChecker // maps with lookup.service: sender
	// recipients are the maps with lookup.service: recipient (M17.2).
	recipients map[string]lookup.RecipientResolver
	// policies are the policy.services clients; they share the
	// generation's lifetime but not the lookup limiter.
	policies map[string]*policysvc.Client
	// nauthilus are the nauthilus.policies clients.
	nauthilus map[string]*nauthilus.Policy
	// milters are the compiled milter.filters; dialogues are per session.
	milters map[string]*milterFilter
	// hooks are the hooks.registrations; their clients close with the
	// generation and delete the registrations.
	hooks map[string]*hookReg
	// lua is the instance's Lua worker pool and bindings, or nil.
	lua *luahost.Runtime
	// dns answers the DNS checks; nil without smtpd.dns_profile_ref.
	dns      dnsChecker
	instance string
	// sim answers for everything outside the process; nil in service (M16.1).
	sim     *simulation
	closers []func()
}

// recipient is the named recipient service; one that is not there fails every
// question.
func (lk *lookups) recipient(name string) lookup.RecipientResolver {
	if r := lk.recipients[name]; r != nil {
		return r
	}

	return noService{}
}

type noService struct{}

func (noService) ResolveRecipient(context.Context, string) (lookup.Recipient, lookup.Result) {
	return lookup.Recipient{}, lookup.Result{Kind: lookup.Config, Detail: "no such recipient service"}
}

func openLookups(instance string, ic config.Instance, tlsProfiles map[string]config.TLSProfile) (*lookups, error) {
	l := &lookups{milters: compileMilters(ic)}

	files := &lookup.Files{}

	set, err := lookupconn.Open(instance, ic, files, nil)
	if err != nil {
		return nil, err
	}

	l.set, l.maps, l.senders, l.recipients = set, set.Maps, set.Senders, set.Recipients
	l.closers = append(l.closers, set.Close)

	var closers []func()

	l.policies, closers = openPolicyServices(ic)
	l.closers = append(l.closers, closers...)

	l.instance = instance

	np, closers, err := openNauthilusPolicies(ic, tlsProfiles)
	if err != nil {
		l.close()

		return nil, err
	}

	l.nauthilus = np
	l.closers = append(l.closers, closers...)

	if err := l.openScripts(instance, ic, files, tlsProfiles); err != nil {
		l.close()

		return nil, err
	}

	return l, nil
}

// openScripts registers the MTA hooks and starts the Lua workers; both
// close with the generation.
func (l *lookups) openScripts(instance string, ic config.Instance, files *lookup.Files, tlsProfiles map[string]config.TLSProfile) error {
	hk, closers, err := openHooks(instance, ic, tlsProfiles)
	if err != nil {
		return err
	}

	l.hooks = hk
	l.closers = append(l.closers, closers...)

	rt, err := luahost.Open(instance, ic, files, luareg.RoleReceive)
	if err != nil {
		return err
	}

	l.lua = rt
	l.closers = append(l.closers, rt.Close)

	return nil
}

func (l *lookups) close() {
	for _, c := range l.closers {
		c()
	}
}

// dialGuard and endpoint are shared with deliver (lookupconn).
var (
	dialGuard = lookupconn.DialGuard
	endpoint  = lookupconn.Endpoint
)
