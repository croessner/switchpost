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

// domainRules are rules with a static entry before a domain map entry;
// the map's lookups are counted.
func domainRules(t *testing.T, res lookup.Result) (*rules, *countingMap) {
	t.Helper()

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{
			{Domain: "example.test", Route: "mailbox"},
			{DomainMap: "domains", Route: "lmtp-b"},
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

// TestDomainOrder: a static entry answers without asking the map; a map
// hit serves with the map entry's route; a failed lookup or an empty
// value defers, also in the directory.
func TestDomainOrder(t *testing.T) {
	hit := lookup.Result{Kind: lookup.Hit, Value: []byte("OK")}
	ctx := context.Background()

	r, m := domainRules(t, hit)
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "example.test"); failed || sd.route != "mailbox" || m.n != 0 {
		t.Fatalf("static: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "dyn.test"); failed || sd.route != "lmtp-b" || m.n != 1 {
		t.Fatalf("map: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	r, _ = domainRules(t, lookup.Result{Kind: lookup.Miss})
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "dyn.test"); failed || sd.served {
		t.Fatalf("miss: %+v failed=%v", sd, failed)
	}

	r, _ = domainRules(t, lookup.Result{Kind: lookup.Unavailable})
	if _, failed := r.resolveDomain(ctx, sessionFacts{}, "dyn.test"); !failed {
		t.Fatal("a failed map did not defer")
	}

	// The directory defers on it instead of skipping the check.
	if rp, ok := r.directory(ctx, sessionFacts{}, "a@dyn.test"); ok || rp.Code != replyLookup.Code {
		t.Fatalf("directory: %v %v", rp, ok)
	}

	// An empty hit grants nothing.
	r, _ = domainRules(t, lookup.Result{Kind: lookup.Hit})
	if sd, failed := r.resolveDomain(ctx, sessionFacts{}, "dyn.test"); !failed || sd.served {
		t.Fatalf("empty hit: %+v failed=%v", sd, failed)
	}
}

// TestDomainMemo: a session asks the map once per domain, reads the same
// answer without a lookup afterwards, and defers past its limit.
func TestDomainMemo(t *testing.T) {
	r, m := domainRules(t, lookup.Result{Kind: lookup.Hit, Value: []byte("OK")})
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

	// A new policy generation drops the answers of the last one.
	r2, m2 := domainRules(t, lookup.Result{Kind: lookup.Miss})
	if served, _ := r2.isServed(ctx, f, "dyn.test"); served || m2.n != 1 {
		t.Fatalf("a reload kept the old answer: served=%v lookups=%d", served, m2.n)
	}

	r.isServed(ctx, f, "dyn.test") // back to the first generation's answer

	if _, ok := r2.knownRoute(f, map[string]string{}, "dyn.test"); ok {
		t.Fatal("knownRoute read the old generation")
	}

	for i := range maxSessionDomains {
		r.resolveDomain(ctx, f, "d"+strconv.Itoa(i)+".test")
	}

	if _, failed := r.resolveDomain(ctx, f, "one-more.test"); !failed {
		t.Fatal("the session limit did not defer")
	}
}
