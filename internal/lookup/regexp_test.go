package lookup

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestRegexp: the first matching pattern wins, submatches substitute,
// no match is a miss and an invalid expression is refused.
func TestRegexp(t *testing.T) {
	r, err := NewRegexp([]Pattern{
		{Expr: `^(postmaster|abuse)@`, Values: []string{"system@example.org"}},
		{Expr: `^(?i)(dsn-relay(\+[^@]*)?@[^@]+)$`, Values: []string{"${1}", "copy-$2@example.org"}},
		{Expr: `@example[0-9]+\.`, Values: []string{"discard"}},
		{Expr: `^abuse@`, Values: []string{"never"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	for key, want := range map[string][]string{
		"abuse@example.org":       {"system@example.org"},
		"DSN-Relay+x@example.org": {"DSN-Relay+x@example.org", "copy-+x@example.org"},
		"dsn-relay@example.org":   {"dsn-relay@example.org", "copy-@example.org"},
		"user@example12.test":     {"discard"},
		"postmaster@example.test": {"system@example.org"},
	} {
		if got := r.Lookup(ctx, key); got.Kind != Hit || !slices.Equal(got.List, want) {
			t.Errorf("%s: %+v, want %q", key, got, want)
		}
	}

	if got := r.Lookup(ctx, "user@example.org"); got.Kind != Miss {
		t.Errorf("miss: %+v", got)
	}

	// An optional group that did not take part leaves an empty value; a
	// value that could outgrow the bound is refused before expansion.
	opt, _ := NewRegexp([]Pattern{
		{Expr: `^x(y)?$`, Values: []string{"$1"}},
		{Expr: `^long`, Values: []string{strings.Repeat("$0", 200)}},
		{Expr: `^cash`, Values: []string{strings.Repeat("$$x", 200)}},
	})
	if got := opt.Lookup(ctx, "x"); got.Kind != Contract {
		t.Errorf("empty substitution: %+v", got)
	}

	if got := opt.Lookup(ctx, "xy"); got.Kind != Hit || got.List[0] != "y" {
		t.Errorf("substitution: %+v", got)
	}

	if got := opt.Lookup(ctx, "long"+strings.Repeat("k", 400)); got.Kind != Contract {
		t.Errorf("overlong substitution: %+v", got)
	}

	// Literal dollars are no references and stay within the bound.
	if got := opt.Lookup(ctx, "cash"+strings.Repeat("k", 400)); got.Kind != Hit || got.List[0] != strings.Repeat("$x", 200) {
		t.Errorf("literal dollars: %+v", got)
	}

	if _, err := NewRegexp([]Pattern{{Expr: `(`}}); err == nil {
		t.Error("invalid expression accepted")
	}
}

// TestRegexpBound: an escaped dollar is one octet of the result.
func TestRegexpBound(t *testing.T) {
	for n, want := range map[int]Kind{MaxExpansion: Hit, MaxExpansion + 1: Contract} {
		r, err := NewRegexp([]Pattern{{Expr: "^x$", Values: []string{strings.Repeat("$$", n)}}})
		if err != nil {
			t.Fatal(err)
		}

		if res := r.Lookup(t.Context(), "x"); res.Kind != want {
			t.Errorf("%d dollars: %v", n, res.Kind)
		}
	}
}
