package dnsres

import (
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// negativeTTL caps how long a missing name or type is remembered (RFC 2308
// §5 recommends hours at most; a new record should be found sooner).
const negativeTTL = 15 * time.Minute

// cache remembers the answers of one resolver, and so of one trust and
// network view, for as long as their records allow. It keeps the DNSSEC
// finding with them. Bogus answers and failures are never kept.
type cache struct {
	max    int
	maxTTL time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[cacheKey]cached
}

type cacheKey struct {
	name  string
	qtype dnsmessage.Type
}

type cached struct {
	a     Answer
	until time.Time
}

func newCache(entries int, maxTTL time.Duration) *cache {
	if entries <= 0 || maxTTL <= 0 {
		return nil
	}

	return &cache{max: entries, maxTTL: maxTTL, now: time.Now, entries: map[cacheKey]cached{}}
}

func (c *cache) get(name string, qtype dnsmessage.Type) (Answer, bool) {
	if c == nil {
		return Answer{}, false
	}

	k := cacheKey{strings.ToLower(fqdn(name)), qtype}

	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[k]
	if ok && !c.now().Before(e.until) {
		delete(c.entries, k)

		return Answer{}, false
	}

	return e.a, ok
}

func (c *cache) put(name string, qtype dnsmessage.Type, a Answer) {
	if c == nil || a.Status != Secure && a.Status != Insecure {
		return
	}

	ttl := min(answerTTL(a, qtype), c.maxTTL)
	if ttl <= 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= c.max {
		c.evict()
	}

	c.entries[cacheKey{strings.ToLower(fqdn(name)), qtype}] = cached{a: a, until: c.now().Add(ttl)}
}

// evict drops what has expired, or else any entry: every one can be asked
// again.
func (c *cache) evict() {
	now := c.now()

	for k, e := range c.entries {
		if !now.Before(e.until) {
			delete(c.entries, k)
		}
	}

	for k := range c.entries {
		if len(c.entries) < c.max {
			return
		}

		delete(c.entries, k)
	}
}

// answerTTL is the shortest lifetime of the answer's records. An answer
// without a record of the type lives as long as its SOA record says (RFC
// 2308 §5), and not at all without one.
func answerTTL(a Answer, qtype dnsmessage.Type) time.Duration {
	ttl, found := time.Duration(1<<62), false

	for _, r := range a.Answers {
		ttl = min(ttl, seconds(r.Header.TTL))
		found = found || r.Header.Type == qtype
	}

	if found && a.RCode == dnsmessage.RCodeSuccess {
		return ttl
	}

	for _, r := range a.Authority {
		if soa, ok := r.Body.(*dnsmessage.SOAResource); ok {
			return min(ttl, seconds(r.Header.TTL), seconds(soa.MinTTL), negativeTTL)
		}
	}

	return 0
}

// seconds is a TTL; one with the highest bit set is zero (RFC 2181 §8).
func seconds(ttl uint32) time.Duration {
	if ttl > 1<<31-1 {
		return 0
	}

	return time.Duration(ttl) * time.Second
}
