package receive

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/manage"
)

// Served domains given by a map (smtpd.domain_map_ref, M5.3), like a
// Postfix relay_domains map. With such an entry, the inbound domain
// entries are asked in their configured order: the static domains, which
// configuration keeps before every map, then the maps; the first that
// serves a domain decides its route and directory (ARCHITECTURE "first
// matching rule"). A domain is resolved with a
// context where a recipient or sender first meets it (the relay check,
// an alias target, unlisted_sender, a DNS check, the directory); the
// session keeps the answer, so the rest of the transaction reads the
// same one. Without a domain map the static domains apply as before.

// maxSessionDomains bounds the domains one session keeps; a session that
// meets more defers the next one.
const maxSessionDomains = 4096

// domainEntry is one smtpd.inbound_domains entry: a static domain or a
// domain map.
type domainEntry struct {
	domain string // DomainKey of a static entry
	name   string // the domain map of a mapped entry
	m      lookup.Map
	// service answers for whole addresses, whose routes may be among allowed.
	service lookup.RecipientResolver
	allowed []string
	route   string
	dir     rcptDir // of a domain without a map only its class
	hasDir  bool
}

// servedDomain is the answer for one domain: served, with its route and
// directory, or not.
type servedDomain struct {
	served bool
	// rcpt is a recipient service's answer about the address itself; nil where
	// the domain's directory and the alias map answer.
	rcpt   *lookup.Recipient
	route  string
	dir    rcptDir // of a domain without a map only its class
	hasDir bool
}

// destination is the role of a served domain for the relay rules.
func (d servedDomain) destination() string {
	switch {
	case !d.served:
		return destExternal
	case d.dir.class == "relay":
		return destRelay
	default:
		return destFinal
	}
}

// domainMemo is a session's answers of the inbound domain entries of
// one policy generation.
type domainMemo struct {
	gen *rules // the generation that gave the answers
	m   map[string]servedDomain
	// asked holds what recipient services said in this transaction, by service
	// and key: a base address has one answer for all its extensions.
	asked map[string]lookup.Recipient
}

// compileDomainEntries builds the ordered inbound domain entries of ic
// when one of them is a domain map.
func compileDomainEntries(r *rules, ic config.Instance, lk *lookups) {
	if !mappedDomains(ic) {
		return
	}

	for _, d := range ic.InboundDomains {
		e := domainEntry{route: string(d.Route)}

		if d.RecipientService != "" {
			e.name, e.service, e.allowed, e.dir.class = d.RecipientService, lk.recipient(d.RecipientService), d.Routes, d.Class
		} else if d.DomainMap != "" {
			e.name, e.m, e.dir.class = d.DomainMap, lk.build(ic, d.DomainMap, accessMap), d.Class
			if d.RecipientsMap != "" {
				e.dir, e.hasDir = rcptDir{name: d.RecipientsMap, m: lk.build(ic, d.RecipientsMap, directoryMap), class: d.Class}, true
			}
		} else {
			e.domain = config.DomainKey(d.Domain)
			e.dir, e.hasDir = r.dirs[e.domain]
			e.dir.class = d.Class
		}

		r.domainEntries = append(r.domainEntries, e)
	}
}

// mappedDomains reports an inbound domain entry that a lookup decides.
func mappedDomains(ic config.Instance) bool {
	for _, d := range ic.InboundDomains {
		if d.DomainMap != "" || d.RecipientService != "" {
			return true
		}
	}

	return false
}

// hasDomainMaps reports whether domains resolve through the ordered
// entries rather than the static domains alone.
func (r *rules) hasDomainMaps() bool { return r != nil && len(r.domainEntries) > 0 }

// resolve answers whether an inbound domain entry serves the domain of addr, in the
// configured order; failed reports a failed or empty lookup, which defers. A recipient
// service answers for the address, every other entry for its domain. The answer is kept
// in the session's memo, that of a service until the next transaction.
func (r *rules) resolve(ctx context.Context, f sessionFacts, addr string) (servedDomain, bool) {
	domain := domainOf(addr)
	if !r.hasDomainMaps() {
		return r.staticServed(domain), false
	}

	f.domains.scope(r)

	if sd, ok := f.domains.find(addr); ok {
		return sd, false
	}

	sd, key, failed := r.askEntries(ctx, f, addr)
	if failed {
		return servedDomain{}, true
	}

	if !f.domains.put(key, sd) {
		r.lookupFailed("domains", "", lookup.Result{Kind: lookup.Contract, Detail: "too many domains in one session"})

		return servedDomain{}, true
	}

	return sd, false
}

// askEntries asks the entries in order. key is what the answer holds for: the domain,
// or the address once a recipient service had a word.
func (r *rules) askEntries(ctx context.Context, f sessionFacts, addr string) (sd servedDomain, key string, failed bool) {
	domain := domainOf(addr)
	key = domain

	for _, e := range r.domainEntries {
		served := servedDomain{served: true, route: e.route, dir: e.dir, hasDir: e.hasDir}

		if e.service != nil {
			key = addressKey(addr)

			if served, failed = r.askService(ctx, f.domains, e, addr, served); failed || served.served {
				return served, key, failed
			}

			continue
		}

		if e.m == nil {
			if e.domain == domain {
				return served, key, false
			}

			continue
		}

		res := e.m.Lookup(ctx, domain)

		switch {
		case res.Failed():
			r.lookupFailed("domains", e.name, res)

			return servedDomain{}, key, true
		case res.Kind == lookup.Miss:
			continue
		case res.Empty():
			// An empty value grants nothing (docs/lookup.md).
			r.lookupFailed("domains", e.name, lookup.Result{Kind: lookup.Contract, Detail: "empty value"})

			return servedDomain{}, key, true
		}

		return served, key, false
	}

	return servedDomain{}, key, false
}

// askService asks a recipient service for addr and, where it does not know it, for the
// address without its extension, as a recipients map is asked. Every part of the answer
// comes from that one call.
func (r *rules) askService(ctx context.Context, m *domainMemo, e domainEntry, addr string, served servedDomain) (servedDomain, bool) {
	rcpt, ok := r.serviceAnswer(ctx, m, e, recipientKey(addr))
	if !ok {
		return servedDomain{}, true
	}

	if base, ext, split := r.extension(addr); split && rcpt.Status == lookup.UnknownRecipient {
		if rcpt, ok = r.serviceAnswer(ctx, m, e, recipientKey(base)); !ok {
			return servedDomain{}, true
		}

		if rcpt.Status == lookup.AliasRecipient {
			rcpt.Targets = withExtension(rcpt.Targets, ext)
		}
	}

	switch {
	case rcpt.Status == lookup.NotServed:
		return servedDomain{}, false
	case rcpt.Route != "" && !slices.Contains(e.allowed, rcpt.Route):
		r.lookupFailed("domains", e.name, lookup.Result{Kind: lookup.Contract, Detail: "a route outside smtpd.route_allowlist_ref"})

		return servedDomain{}, true
	case rcpt.Status == lookup.AliasRecipient && !validAliasTargets(rcpt.Targets):
		r.lookupFailed("domains", e.name, lookup.Result{Kind: lookup.Contract, Detail: "invalid target address"})

		return servedDomain{}, true
	case rcpt.Route != "":
		served.route = rcpt.Route
	}

	served.rcpt = &rcpt

	return served, false
}

var recipientNames = map[lookup.RecipientStatus]string{
	lookup.NotServed: "domain_not_served", lookup.UnknownRecipient: "unknown_recipient", lookup.ValidRecipient: "valid", lookup.AliasRecipient: "alias",
}

// serviceAnswer is what the service says about key, once in a transaction.
func (r *rules) serviceAnswer(ctx context.Context, m *domainMemo, e domainEntry, key string) (lookup.Recipient, bool) {
	if rcpt, ok := m.said(e.name, key); ok {
		return rcpt, true
	}

	rcpt, res := e.service.ResolveRecipient(ctx, key)

	d := manage.Decision{Kind: "lookup", Map: e.name, About: key, Result: recipientNames[rcpt.Status]}
	if res.Failed() {
		d.Result, d.Text = res.Kind.String(), res.Detail
		r.lookupFailed("domains", e.name, res)
	}

	journalOf(ctx).add(d)

	if res.Failed() {
		return rcpt, false
	}

	m.say(e.name, key, rcpt)

	return rcpt, true
}

// staticServed is the answer of the static entries alone.
func (r *rules) staticServed(domain string) servedDomain {
	if r == nil || !r.served[domain] {
		return servedDomain{}
	}

	d, ok := r.dirs[domain]
	d.class = r.classOf[domain]

	return servedDomain{served: true, route: r.routes[domain], dir: d, hasDir: ok}
}

// knownRoute is the route of the domain of addr as the session last resolved it,
// without a lookup; with nil domains no domain is served (a prepared
// input does not expand aliases). Without domain maps the static
// domains answer.
func (r *rules) knownRoute(f sessionFacts, domains map[string]string, addr string) (string, bool) {
	if domains == nil {
		return "", false
	}

	if !r.hasDomainMaps() {
		route, ok := domains[domainOf(addr)]

		return route, ok
	}

	f.domains.scope(r)
	sd, _ := f.domains.find(addr)

	return sd.route, sd.served
}

// isServed reports an address at a served domain; failed reports a failed lookup.
func (r *rules) isServed(ctx context.Context, f sessionFacts, addr string) (served, failed bool) {
	sd, failed := r.resolve(ctx, f, addr)

	return sd.served, failed
}

// scope drops the answers of an earlier policy generation: a reload
// between two transactions of a session takes effect at the next one.
func (m *domainMemo) scope(r *rules) {
	if m != nil && m.gen != r {
		m.gen, m.m, m.asked = r, nil, nil
	}
}

// find is the kept answer for addr or for its domain; a nil memo keeps nothing.
func (m *domainMemo) find(addr string) (servedDomain, bool) {
	if m == nil {
		return servedDomain{}, false
	}

	if sd, ok := m.m[addressKey(addr)]; ok {
		return sd, true
	}

	sd, ok := m.m[domainOf(addr)]

	return sd, ok
}

// addressKey is the memo's key of an address, never that of a domain.
func addressKey(addr string) string { return "<" + foldDomain(addr) + ">" }

// transaction forgets what a service said about addresses.
func (m *domainMemo) transaction() {
	if m != nil {
		maps.DeleteFunc(m.m, func(k string, _ servedDomain) bool { return strings.HasPrefix(k, "<") })
		m.asked = nil
	}
}

func (m *domainMemo) said(service, key string) (lookup.Recipient, bool) {
	if m == nil {
		return lookup.Recipient{}, false
	}

	rcpt, ok := m.asked[service+" "+key]
	rcpt.Targets = slices.Clone(rcpt.Targets) // an extension changes the caller's

	return rcpt, ok
}

func (m *domainMemo) say(service, key string, rcpt lookup.Recipient) {
	if m == nil {
		return
	}

	if m.asked == nil {
		m.asked = map[string]lookup.Recipient{}
	}

	rcpt.Targets = slices.Clone(rcpt.Targets)
	m.asked[service+" "+key] = rcpt
}

// put keeps an answer; false when the session holds too many. Without a
// memo (facts built by hand) nothing is kept and every use asks again.
func (m *domainMemo) put(key string, sd servedDomain) bool {
	if m == nil {
		return true
	}

	if m.m == nil {
		m.m = map[string]servedDomain{}
	}

	if len(m.m) >= maxSessionDomains {
		return false
	}

	m.m[key] = sd

	return true
}
