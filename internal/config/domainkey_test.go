package config

import "testing"

// TestDomainKey (M3.6 WP-3b): one key for the spellings
// of a domain, the trailing dot trimmed after mapping.
func TestDomainKey(t *testing.T) {
	for in, want := range map[string]string{
		"Example.ORG.":              "example.org",
		"b\u00fccher.example":       "xn--bcher-kva.example",
		"B\u00dcCHER.example.":      "xn--bcher-kva.example",
		"XN--BCHER-KVA.example":     "xn--bcher-kva.example",
		"b\u00fccher.example\u3002": "xn--bcher-kva.example",
	} {
		if got := DomainKey(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
