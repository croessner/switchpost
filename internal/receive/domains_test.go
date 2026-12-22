package receive

import (
	"context"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// countingMap answers every key and counts the lookups.
type countingMap struct{ n int }

func (c *countingMap) Lookup(context.Context, string) lookup.Result {
	c.n++

	return lookup.Result{Kind: lookup.Hit, Value: []byte("OK")}
}

// TestDomainMapCache: an answer of a domain map is reused for a while,
// a static domain never asks the map, and the cache stays bounded.
func TestDomainMapCache(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}, {DomainMap: "domains", Route: "mailbox"}}
		ic.Maps = map[string]config.LookupMap{"domains": {Type: "static", Entries: map[string][]string{"dyn.test": {"OK"}}}}
	})

	m := &countingMap{}
	r.domainSources[0].m = m
	ctx := context.Background()

	for range 3 {
		if served, failed := r.isServed(ctx, "dyn.test"); !served || failed {
			t.Fatal("dyn.test not served")
		}
	}

	if sd, _ := r.resolveDomain(ctx, "example.test"); sd.served {
		t.Fatal("a static domain answered by the map")
	}

	if served, _ := r.isServed(ctx, "example.test"); !served || m.n != 1 {
		t.Fatalf("lookups %d, want 1", m.n)
	}

	for i := range maxCachedDomains + 10 {
		r.resolveDomain(ctx, string(rune('a'+i%26))+"-"+string(rune('0'+i%10))+".test"+string(rune(i)))
	}

	if n := len(r.domainCache.m); n > maxCachedDomains {
		t.Fatalf("cache holds %d answers", n)
	}
}
