package queuewire

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestTLSOptionalWire (M4.3 WP-1): an untagged envelope
// or lease encodes without tls_optional, so an older role reads it as
// before; a tagged one carries the key, which an older role's strict
// decoder refuses instead of dropping the tag silently.
func TestTLSOptionalWire(t *testing.T) {
	for name, v := range map[string][2]any{
		"envelope": {Envelope{}, Envelope{TLSOptional: true}},
		"lease":    {Lease{}, Lease{TLSOptional: true}},
	} {
		for i, want := range []bool{false, true} {
			b, err := json.Marshal(v[i])
			if err != nil {
				t.Fatal(err)
			}

			if got := strings.Contains(string(b), `"tls_optional":true`); got != want || (!want && strings.Contains(string(b), "tls_optional")) {
				t.Errorf("%s %v: %s", name, want, b)
			}
		}
	}
}

// TestValidVias bounds the paths of a recipient.
func TestValidVias(t *testing.T) {
	ok := []Via{{Origin: 0, Address: "team@example.test", Path: []string{"crew@example.test"}, Rule: "alias"}, {Origin: 1, Address: "a@example.test"}}
	edit := []Via{{Origin: NoOrigin, Address: "added@example.test", Path: []string{"list@example.test"}, Rule: "edit", Expanded: true}}

	if !ValidVias(ok) || !ValidVias(nil) || !ValidVias(edit) {
		t.Fatal("valid paths refused")
	}

	long := make([]string, MaxPath+1)
	for i := range long {
		long[i] = "x@example.test"
	}

	many := make([]Via, MaxVias+1)
	for i := range many {
		many[i] = Via{Origin: i, Address: "a@example.test"}
	}

	for name, v := range map[string][]Via{
		"duplicate origin":  {{Origin: 0, Address: "a@example.test"}, {Origin: 0, Address: "b@example.test"}},
		"negative origin":   {{Origin: -1, Address: "a@example.test"}},
		"no address":        {{Origin: 0}},
		"control character": {{Origin: 0, Address: "a\n@example.test"}},
		"path without rule": {{Origin: 0, Address: "a@example.test", Path: []string{"b@example.test"}}},
		"unknown rule":      {{Origin: 0, Address: "a@example.test", Rule: "bcc"}},
		"long path":         {{Origin: 0, Address: "a@example.test", Path: long, Rule: "alias"}},
		"long ORCPT":        {{Origin: 0, Address: "a@example.test", ORCPT: strings.Repeat("o", MaxORCPT+1)}},
		"too many":          many,
		"edit with RCPT":    {{Origin: 0, Address: "a@example.test", Rule: "edit"}},
		"edit with NOTIFY":  {{Origin: NoOrigin, Address: "a@example.test", Rule: "edit", Notify: "SOMETIMES"}},
		"edit hidden":       {{Origin: NoOrigin, Address: "a@example.test", Rule: "edit", Hidden: true}},
		"alias expanded":    {{Origin: 0, Address: "a@example.test", Rule: "alias", Expanded: true}},
	} {
		if ValidVias(v) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestConsistentOrigins: copies of an origin agree and numbers have no gaps.
func TestConsistentOrigins(t *testing.T) {
	a := Via{Origin: 0, Address: "team@example.test", Notify: "FAILURE"}
	b := Via{Origin: 1, Address: "b@example.test"}

	if !ConsistentOrigins([][]Via{{a, b}, {a}}) || !ConsistentOrigins(nil) || !ConsistentOrigins([][]Via{nil, nil}) {
		t.Fatal("consistent origins refused")
	}

	other := a
	other.Notify = "NEVER"

	if ConsistentOrigins([][]Via{{a}, {other}}) {
		t.Fatal("differing copies accepted")
	}

	if ConsistentOrigins([][]Via{{a}, {{Origin: 2, Address: "c@example.test"}}}) {
		t.Fatal("gap accepted")
	}

	// A recipient an envelope change added names no RCPT (M3.4 WP-9b).
	if !ConsistentOrigins([][]Via{{a}, {{Origin: NoOrigin, Address: "x@example.test", Rule: "edit"}}}) {
		t.Fatal("added recipient refused")
	}
}

// TestValidReturnBindings: none, or one per return route naming it.
func TestValidReturnBindings(t *testing.T) {
	routes := []string{"a", "b"}

	for name, c := range map[string]struct {
		bs   []string
		want bool
	}{
		"none":          {nil, true},
		"one per route": {[]string{"route=a srsmail=unix:/s", "route=b srsmail=unix:/s"}, true},
		"too few":       {[]string{"route=a srsmail=unix:/s"}, false},
		"other route":   {[]string{"route=b srsmail=unix:/s", "route=a srsmail=unix:/s"}, false},
		"prefix only":   {[]string{"route=ab srsmail=unix:/s", "route=b srsmail=unix:/s"}, false},
		"control":       {[]string{"route=a srsmail=unix:/s\n", "route=b srsmail=unix:/s"}, false},
		"too long":      {[]string{"route=a " + strings.Repeat("x", MaxBinding), "route=b srsmail=unix:/s"}, false},
	} {
		if got := ValidReturnBindings(routes, c.bs); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
