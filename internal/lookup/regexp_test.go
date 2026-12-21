package lookup

import (
	"context"
	"slices"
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

	if _, err := NewRegexp([]Pattern{{Expr: `(`}}); err == nil {
		t.Error("invalid expression accepted")
	}
}
