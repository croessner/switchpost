package config

import "testing"

// TestCovers: an earlier condition shadows a later one only when its
// sender and domain are each absent or equal (M3.6 WP-2).
func TestCovers(t *testing.T) {
	cond := func(sender, domain string) RouteChoice {
		return RouteChoice{When: RouteWhen{EnvelopeSender: sender, RecipientDomain: domain}, RouteRef: "r"}
	}

	for _, tc := range []struct {
		e, c RouteChoice
		want bool
	}{
		{cond("", ""), cond("a@x.test", "y.test"), true},
		{cond("", "Y.test."), cond("a@x.test", "y.test"), true},
		{cond("a@X.TEST", ""), cond("a@x.test", "y.test"), true},
		{cond("A@x.test", ""), cond("a@x.test", "y.test"), false},
		{cond("a@x.test", ""), cond("", "y.test"), false},
		{cond("", "z.test"), cond("", "y.test"), false},
		{cond("", "y.test"), cond("", ""), false},
		{RouteChoice{HookRef: "h"}, cond("", ""), false},
		{RouteChoice{Use: "transport_map", MapRef: "dyn"}, cond("", "y.test"), false},
		{RouteChoice{Use: "transport_map", MapRef: "idn"}, cond("", "xn--bcher-kva.example"), false},
		{RouteChoice{Use: "transport_map", MapRef: "idn"}, cond("", "plain.example"), true},
	} {
		in := Instance{Maps: map[string]LookupMap{
			"dyn": {ConnectionRef: "c", Entries: map[string][]string{"*": {"r"}}},
			// A U-label recipient misses the literal A-label key although the
			// condition matches it.
			"idn": {Entries: map[string][]string{"xn--bcher-kva.example": {"r"}, "plain.example": {"r"}}},
		}}
		if _, got := covers(in, tc.e, tc.c); got != tc.want {
			t.Errorf("%+v covers %+v: %v", tc.e.When, tc.c.When, got)
		}
	}
}
