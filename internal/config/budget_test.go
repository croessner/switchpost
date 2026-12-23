package config

import (
	"strings"
	"testing"
)

// TestRouteBudgetsMapInEveryInstance refuses a destination map that one
// instance lacks: every instance's deliver role compiles every route, so
// the gap would stop that role at start instead of at load.
func TestRouteBudgetsMapInEveryInstance(t *testing.T) {
	limits := LookupMap{Type: "static", Entries: map[string][]string{"example.test": {"std"}}}
	c := &Config{
		Routes:     map[string]Route{"r": {DestinationLimitMap: "lim", DefaultDestinationLimit: "std"}},
		RateLimits: map[string]RateProfile{"std": {}},
		Instances: map[string]Instance{
			"a": {Maps: map[string]LookupMap{"lim": limits}},
			"b": {InboundDomains: []InboundDomain{{Route: "r"}}},
			"c": {}, // uses another route
		},
	}

	var got []string

	fail := func(code Code, p Path, want string, _ ...Source) {
		got = append(got, string(code)+" "+p.String()+" "+want)
	}

	if maps := validateRouteBudgets(c, fail); !maps["lim"] {
		t.Fatalf("destination maps %v", maps)
	}

	if len(got) != 1 || !strings.HasPrefix(got[0], string(CodeUnknownReference)+" routing.routes/r/smtp.destination_limit_map_ref ") || !strings.HasSuffix(got[0], "instance b lacks it") {
		t.Fatalf("diagnostics %q", got)
	}

	c.Instances["b"] = Instance{Maps: map[string]LookupMap{"lim": limits}}
	got = nil

	validateRouteBudgets(c, fail)

	if len(got) != 0 {
		t.Fatalf("map in every instance: %q", got)
	}
}
