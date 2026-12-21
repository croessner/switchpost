package luareg

import (
	"slices"
	"strings"
	"testing"
)

// TestRegistry pins the v1 registry: 41 unique stages in six families,
// readable fields for every row, error policies per the mode matrix, and
// a reply catalog for exactly the executed SMTP stages.
func TestRegistry(t *testing.T) {
	families := map[string]int{}
	seen := map[string]bool{}

	for _, r := range Registry {
		if seen[r.Stage] {
			t.Errorf("duplicate %s", r.Stage)
		}

		seen[r.Stage] = true
		families[strings.SplitN(r.Stage, ".", 2)[0]]++

		if len(r.Read) == 0 && r.Type != TypeAdvice {
			t.Errorf("%s reads nothing", r.Stage)
		}

		if got := r.ErrorPolicies("observe"); !slices.Equal(got, []string{"continue"}) {
			t.Errorf("%s observe: %v", r.Stage, got)
		}

		// Executed Gate and Edit rows answer through reply keys; Notice and
		// Narrow rows never refuse.
		refuses := r.Type == TypeGate || r.Type == TypeEdit
		if _, ok := ReplyKeys[r.Stage]; ok != (r.Executed && refuses) {
			t.Errorf("%s: executed %v, reply catalog %v", r.Stage, r.Executed, ok)
		}
	}

	if len(Registry) != 41 {
		t.Errorf("%d rows", len(Registry))
	}

	want := map[string]int{"inbound": 15, "submission": 2, "cleanup": 2, "outbound": 14, "dsn": 3}
	for k, n := range want {
		if families[k] != n {
			t.Errorf("%s: %d rows, want %d", k, families[k], n)
		}
	}

	if r, _ := Lookup("inbound.rcpt"); !slices.Equal(r.ErrorPolicies("enforce"), []string{"defer"}) {
		t.Errorf("enforced gate: %v", r.ErrorPolicies("enforce"))
	}
}

func TestReplyAction(t *testing.T) {
	for _, tc := range []struct {
		stage, action, key, want string
		ok                       bool
	}{
		{"inbound.rcpt", "reject", "rcpt.denied", "reject", true},
		{"inbound.rcpt", "defer", "rcpt.lookup_unavailable", "error", true},
		{"inbound.rcpt", "reject", "rcpt.deferred", "defer", false},
		{"inbound.rcpt", "defer", "rcpt.denied", "reject", false},
		{"inbound.helo", "reject", "rcpt.denied", "", false},
		{"inbound.end_of_message", "defer", "message.deferred", "defer", true},
	} {
		got, ok := ReplyAction(tc.stage, tc.action, tc.key)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("%+v: %q %v", tc, got, ok)
		}
	}
}

// TestUnprovided: rcpt_options is filled at outbound.rcpt only; limits
// and findings nowhere.
func TestUnprovided(t *testing.T) {
	for _, c := range []struct {
		stage, field string
		want         bool
	}{
		{"inbound.rcpt", "rcpt_options", true}, {"outbound.rcpt", "rcpt_options", false},
		{"outbound.rcpt", "limits", true}, {"outbound.capabilities", "findings", true}, {"outbound.rcpt", "recipient", false},
	} {
		if Unprovided(c.stage, c.field) != c.want {
			t.Errorf("%s %s", c.stage, c.field)
		}
	}
}
