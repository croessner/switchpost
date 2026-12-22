package lookup

import (
	"context"
	"testing"
)

// failing answers every lookup with one error kind.
type failing Kind

func (f failing) Lookup(context.Context, string) Result { return Result{Kind: Kind(f)} }

// TestFirst: the first hit answers, a miss asks the next map, an error
// answers at once and hides later hits, and all misses are a miss.
func TestFirst(t *testing.T) {
	a := Static{"a": {"1"}}
	b := Static{"a": {"2"}, "b": {"3"}}

	for _, tc := range []struct {
		maps First
		key  string
		want Kind
		item string
	}{
		{First{a, b}, "a", Hit, "1"},
		{First{a, b}, "b", Hit, "3"},
		{First{a, b}, "c", Miss, ""},
		{First{a, failing(Unavailable), b}, "b", Unavailable, ""},
		{First{a, failing(Unavailable), b}, "a", Hit, "1"},
		{First{}, "a", Miss, ""},
	} {
		r := tc.maps.Lookup(context.Background(), tc.key)
		if r.Kind != tc.want || (tc.item != "" && (len(r.Items()) != 1 || r.Items()[0] != tc.item)) {
			t.Errorf("%s: %v %v, want %v %q", tc.key, r.Kind, r.Items(), tc.want, tc.item)
		}
	}
}
