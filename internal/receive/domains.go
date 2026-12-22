package receive

import (
	"context"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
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
	route  string
	dir    rcptDir // of a domain without a map only its class
	hasDir bool
}

// servedDomain is the answer for one domain: served, with its route and
// directory, or not.
type servedDomain struct {
	served bool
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
}

// compileDomainEntries builds the ordered inbound domain entries of ic
// when one of them is a domain map.
func compileDomainEntries(r *rules, ic config.Instance, lk *lookups) {
	if !mappedDomains(ic) {
		return
	}

	for _, d := range ic.InboundDomains {
		e := domainEntry{route: string(d.Route)}

		if d.DomainMap != "" {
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

// mappedDomains reports an inbound domain entry with a domain map.
func mappedDomains(ic config.Instance) bool {
	for _, d := range ic.InboundDomains {
		if d.DomainMap != "" {
			return true
		}
	}

	return false
}

// hasDomainMaps reports whether domains resolve through the ordered
// entries rather than the static domains alone.
func (r *rules) hasDomainMaps() bool { return r != nil && len(r.domainEntries) > 0 }

// resolveDomain answers whether an inbound domain entry serves domain,
// in the configured order; failed reports a failed or empty lookup,
// which defers. The answer is kept in the session's memo.
func (r *rules) resolveDomain(ctx context.Context, f sessionFacts, domain string) (servedDomain, bool) {
	if !r.hasDomainMaps() {
		return r.staticServed(domain), false
	}

	f.domains.scope(r)

	if sd, ok := f.domains.get(domain); ok {
		return sd, false
	}

	sd, failed := r.askEntries(ctx, domain)
	if failed {
		return servedDomain{}, true
	}

	if !f.domains.put(domain, sd) {
		r.lookupFailed("domains", "", lookup.Result{Kind: lookup.Contract, Detail: "too many domains in one session"})

		return servedDomain{}, true
	}

	return sd, false
}

// askEntries asks the entries in order for domain.
func (r *rules) askEntries(ctx context.Context, domain string) (servedDomain, bool) {
	for _, e := range r.domainEntries {
		if e.m == nil {
			if e.domain == domain {
				return servedDomain{served: true, route: e.route, dir: e.dir, hasDir: e.hasDir}, false
			}

			continue
		}

		res := e.m.Lookup(ctx, domain)

		switch {
		case res.Failed():
			r.lookupFailed("domains", e.name, res)

			return servedDomain{}, true
		case res.Kind == lookup.Miss:
			continue
		case res.Empty():
			// An empty value grants nothing (docs/lookup.md).
			r.lookupFailed("domains", e.name, lookup.Result{Kind: lookup.Contract, Detail: "empty value"})

			return servedDomain{}, true
		}

		return servedDomain{served: true, route: e.route, dir: e.dir, hasDir: e.hasDir}, false
	}

	return servedDomain{}, false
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

// knownRoute is the route of domain as the session last resolved it,
// without a lookup; with nil domains no domain is served (a prepared
// input does not expand aliases). Without domain maps the static
// domains answer.
func (r *rules) knownRoute(f sessionFacts, domains map[string]string, domain string) (string, bool) {
	if domains == nil {
		return "", false
	}

	if !r.hasDomainMaps() {
		route, ok := domains[domain]

		return route, ok
	}

	f.domains.scope(r)
	sd, _ := f.domains.get(domain)

	return sd.route, sd.served
}

// isServed reports a served domain; failed reports a failed lookup.
func (r *rules) isServed(ctx context.Context, f sessionFacts, domain string) (served, failed bool) {
	sd, failed := r.resolveDomain(ctx, f, domain)

	return sd.served, failed
}

// dirOf is the recipient directory of a served domain; failed reports a
// failed domain lookup, which must defer rather than skip the directory.
func (r *rules) dirOf(ctx context.Context, f sessionFacts, domain string) (dir rcptDir, ok, failed bool) {
	sd, failed := r.resolveDomain(ctx, f, domain)

	return sd.dir, sd.served && sd.hasDir, failed
}

// scope drops the answers of an earlier policy generation: a reload
// between two transactions of a session takes effect at the next one.
func (m *domainMemo) scope(r *rules) {
	if m != nil && m.gen != r {
		m.gen, m.m = r, nil
	}
}

// get is the kept answer for domain; a nil memo keeps nothing.
func (m *domainMemo) get(domain string) (servedDomain, bool) {
	if m == nil {
		return servedDomain{}, false
	}

	sd, ok := m.m[domain]

	return sd, ok
}

// put keeps an answer; false when the session holds too many. Without a
// memo (facts built by hand) nothing is kept and every use asks again.
func (m *domainMemo) put(domain string, sd servedDomain) bool {
	if m == nil {
		return true
	}

	if m.m == nil {
		m.m = map[string]servedDomain{}
	}

	if len(m.m) >= maxSessionDomains {
		return false
	}

	m.m[domain] = sd

	return true
}
