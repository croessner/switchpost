package receive

import (
	"context"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// Served domains given by a map (smtpd.domain_map_ref, M5.3), like a
// Postfix relay_domains map. A domain is resolved with a context where
// a recipient or sender first meets it (the relay check, an alias
// target, unlisted_sender, a DNS check); the rest of that transaction
// reads the answer without a context. Entries with smtpd.domain win.

// domainTTL bounds how long an answer of a domain map is reused, and
// maxCachedDomains how many answers are kept.
const (
	domainTTL        = time.Minute
	maxCachedDomains = 4096
)

// domainSource is one inbound domain entry given by a map.
type domainSource struct {
	name   string
	m      lookup.Map
	route  string
	dir    rcptDir
	hasDir bool
}

// servedDomain is a domain map's answer: served, with its route and
// directory, or not.
type servedDomain struct {
	served bool
	route  string
	dir    rcptDir
	hasDir bool
	at     time.Time
}

// domainCache keeps the answers of the domain maps for all sessions.
type domainCache struct {
	mu sync.Mutex
	m  map[string]servedDomain
}

// compileDomainSources builds the domain map entries of ic.
func compileDomainSources(r *rules, ic config.Instance, lk *lookups) {
	for _, d := range ic.InboundDomains {
		if d.DomainMap == "" {
			continue
		}

		s := domainSource{name: d.DomainMap, m: lk.build(ic, d.DomainMap, accessMap), route: string(d.Route)}
		if d.RecipientsMap != "" {
			s.dir, s.hasDir = rcptDir{name: d.RecipientsMap, m: lk.build(ic, d.RecipientsMap, directoryMap)}, true
		}

		r.domainSources = append(r.domainSources, s)
	}

	if len(r.domainSources) > 0 {
		r.domainCache = &domainCache{m: map[string]servedDomain{}}
	}
}

// resolveDomain answers whether the domain map entries serve domain;
// failed reports a lookup error, which defers. A static domain is no
// concern of the maps and answers as not served here.
func (r *rules) resolveDomain(ctx context.Context, domain string) (sd servedDomain, failed bool) {
	if r == nil || r.domainCache == nil || domain == "" || r.staticDomain(domain) {
		return servedDomain{}, false
	}

	c := r.domainCache
	now := time.Now()

	c.mu.Lock()
	sd, ok := c.m[domain]
	c.mu.Unlock()

	if ok && now.Sub(sd.at) < domainTTL {
		return sd, false
	}

	sd = servedDomain{at: now}

	for _, s := range r.domainSources {
		res := s.m.Lookup(ctx, domain)
		if res.Failed() {
			r.lookupFailed("domains", s.name, res)

			return servedDomain{}, true
		}

		if res.Kind != lookup.Miss {
			sd.served, sd.route, sd.dir, sd.hasDir = true, s.route, s.dir, s.hasDir

			break
		}
	}

	c.mu.Lock()
	if len(c.m) >= maxCachedDomains {
		for k, v := range c.m {
			if now.Sub(v.at) >= domainTTL {
				delete(c.m, k)
			}
		}
	}

	if len(c.m) < maxCachedDomains || ok {
		c.m[domain] = sd
	}
	c.mu.Unlock()

	return sd, false
}

// knownDomain is the last answer of the domain maps for domain, without
// a lookup: after resolveDomain within the same transaction it is that
// answer. An expired answer still counts, so it never changes between
// the check and the use; the next resolveDomain refreshes it. A domain
// whose answer was not kept for want of room is resolved again here.
func (r *rules) knownDomain(domain string) servedDomain {
	if r == nil || r.domainCache == nil {
		return servedDomain{}
	}

	r.domainCache.mu.Lock()
	sd, ok := r.domainCache.m[domain]
	r.domainCache.mu.Unlock()

	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		sd, _ = r.resolveDomain(ctx, domain)
	}

	return sd
}

// staticDomain reports a domain served by an entry with smtpd.domain.
func (r *rules) staticDomain(domain string) bool {
	return r.served[domain]
}

// servedRoute is the route of a served domain: one in domains (static),
// else one a domain map serves as last resolved. With nil domains no
// domain is served (a prepared input does not expand aliases).
func (r *rules) servedRoute(domains map[string]string, domain string) (string, bool) {
	if domains == nil {
		return "", false
	}

	if route, ok := domains[domain]; ok {
		return route, true
	}

	if sd := r.knownDomain(domain); sd.served {
		return sd.route, true
	}

	return "", false
}

// dirOf is the recipient directory of a served domain, static or given
// by a domain map as last resolved.
func (r *rules) dirOf(domain string) (rcptDir, bool) {
	if d, ok := r.dirs[domain]; ok {
		return d, true
	}

	if sd := r.knownDomain(domain); sd.served && sd.hasDir {
		return sd.dir, true
	}

	return rcptDir{}, false
}

// isServed reports a served domain, resolving a domain map entry; failed
// reports a lookup error.
func (r *rules) isServed(ctx context.Context, domain string) (served, failed bool) {
	if r.staticDomain(domain) {
		return true, false
	}

	sd, failed := r.resolveDomain(ctx, domain)

	return sd.served, failed
}
