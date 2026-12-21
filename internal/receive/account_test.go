package receive

import (
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestAccountAccess (M5, Postfix check_sasl_access): an account_access
// map is searched with the session's account, its domain folded like an
// address or the whole ID lower-cased without one; a session without a
// login continues, and the map's actions apply as at RCPT.
func TestAccountAccess(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["status"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"locked@example.test": {"REJECT"}, "later@example.test": {"DEFER"}, "ops": {"OK"},
		}}
		ic.RcptRules = []config.RcptRule{{ID: "status", Mode: "enforce", Use: "account_access", MapRef: "status"}}
		ic.RcptDefault = "reject"
	})

	for account, want := range map[string]string{
		"locked@Example.TEST": "550 5.7.1", "later@example.test": "450 4.7.1", "OPS": "",
		"anna@example.test": "550 5.7.1", "": "550 5.7.1",
	} {
		f := sessionFacts{listener: "mx", ingress: "smtp", account: account}
		if got := recipientReply(r, f, "x@else.example", false); got != want {
			t.Errorf("%q: %q, want %q", account, got, want)
		}
	}

	for k, want := range map[string]string{"": "", "Ops": "ops", "A@B.Test": "A@b.test"} {
		got := accountKeys(k)
		if (want == "") != (got == nil) || (got != nil && got[0] != want) {
			t.Errorf("keys %q: %q", k, got)
		}
	}
}
