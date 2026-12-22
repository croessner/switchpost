package receive

import (
	"context"
	"strconv"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// countingMap answers every key with its result and counts the lookups.
type countingMap struct {
	n   int
	res lookup.Result
}

func (c *countingMap) Lookup(context.Context, string) lookup.Result {
	c.n++

	return c.res
}

// domainRules are rules with a static entry and a domain map entry in
// the given order; the map's lookups are counted.
func domainRules(t *testing.T, mapFirst bool, res lookup.Result) (*rules, *countingMap) {
	t.Helper()

	r, _ := testRules(t, func(ic *config.Instance) {
		static := config.InboundDomain{Domain: "example.test", Route: "mailbox"}
		mapped := config.InboundDomain{DomainMap: "domains", Route: "lmtp-b"}

		ic.InboundDomains = []config.InboundDomain{static, mapped}
		if mapFirst {
			ic.InboundDomains = []config.InboundDomain{mapped, static}
		}

		ic.Maps = map[string]config.LookupMap{"domains": {Type: "static", Entries: map[string][]string{"x.test": {"OK"}}}}
	})

	m := &countingMap{res: res}

	for i := range r.domainEntries {
		if r.domainEntries[i].m != nil {
			r.domainEntries[i].m = m
		}
	}

	return r, m
}

// TestDomainOrder: the entries apply in their configured order, static
// and mapped alike; an earlier failed map defers a later static domain.
func TestDomainOrder(t *testing.T) {
	hit := lookup.Result{Kind: lookup.Hit, Value: []byte("OK")}
	ctx := context.Background()

	r, m := domainRules(t, false, hit)
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "example.test"); failed || sd.route != "mailbox" || m.n != 0 {
		t.Fatalf("static first: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	r, m = domainRules(t, true, hit)
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "example.test"); failed || sd.route != "lmtp-b" || m.n != 1 {
		t.Fatalf("map first: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	r, _ = domainRules(t, true, lookup.Result{Kind: lookup.Unavailable})
	if _, failed := r.resolveDomain(ctx, sessionFacts{}, "example.test"); !failed {
		t.Fatal("a failed earlier map did not defer")
	}

	// The directory defers on it instead of skipping the check.
	if rp, ok := r.directory(ctx, sessionFacts{}, "a@dyn.test"); ok || rp.Code != replyLookup.Code {
		t.Fatalf("directory: %v %v", rp, ok)
	}

	r, _ = domainRules(t, true, lookup.Result{Kind: lookup.Miss})
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "example.test"); failed || sd.route != "mailbox" {
		t.Fatalf("miss then static: %+v failed=%v", sd, failed)
	}

	// An empty hit grants nothing.
	r, _ = domainRules(t, false, lookup.Result{Kind: lookup.Hit})
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "dyn.test"); !failed || sd.served {
		t.Fatalf("empty hit: %+v failed=%v", sd, failed)
	}
}

// TestDomainMemo: a session asks the map once per domain, reads the same
// answer without a lookup afterwards, and defers past its limit.
func TestDomainMemo(t *testing.T) {
	r, m := domainRules(t, false, lookup.Result{Kind: lookup.Hit, Value: []byte("OK")})
	f := sessionFacts{domains: &domainMemo{}}
	ctx := context.Background()

	for range 3 {
		if served, failed := r.isServed(ctx, f, "dyn.test"); !served || failed {
			t.Fatal("dyn.test not served")
		}
	}

	if route, ok := r.knownRoute(f, map[string]string{}, "dyn.test"); !ok || route != "lmtp-b" || m.n != 1 {
		t.Fatalf("route %q %v, lookups %d", route, ok, m.n)
	}

	if _, ok := r.knownRoute(f, nil, "dyn.test"); ok {
		t.Fatal("a prepared input served an alias domain")
	}

	for i := range maxSessionDomains {
		r.resolveDomain(ctx, f, "d"+strconv.Itoa(i)+".test")
	}

	if _, failed := r.resolveDomain(ctx, f, "one-more.test"); !failed {
		t.Fatal("the session limit did not defer")
	}
}
