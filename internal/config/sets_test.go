package config

import (
	"slices"
	"strings"
	"testing"
)

const setsRules = `    smtpd.connect_rules:
      - smtpd.when:
          smtpd.peer_ip_in_ref: "@network.internal_clients"
          smtpd.listener_in_ref: "@string.internal_listeners"
        smtpd.action: permit
      - smtpd.when:
          smtpd.peer_ip_in: ["10.20.4.0/24"]
          smtpd.listener_in_ref: [test]
        smtpd.action: permit
`

// TestConditionSets (M10.2, ARCHITECTURE "Shared condition sets for
// connection rules"): an instance uses its own set of a name and the global
// ones besides it, and a reference gives the same rule as the direct list.
func TestConditionSets(t *testing.T) {
	const top = `core.condition_sets:
  core.networks:
    internal_clients: ["10.20.0.0/16"]
  core.strings:
    internal_listeners: [test]
`

	const local = `    core.condition_sets:
      core.networks:
        internal_clients: ["10.20.4.0/24"]
`

	base := strings.Replace(readFixture(t, "valid.yaml"), "    smtpd.inbound_domains:\n", setsRules+"    smtpd.inbound_domains:\n", 1)
	src := top + strings.Replace(base, setsRules, local+setsRules, 1)

	g, diags := compileString(src)
	if g == nil {
		t.Fatal(diags)
	}

	rules := g.model.Instances["mx.Kunde.example"].ConnectRules
	if a, b := rules[0].When, rules[1].When; !slices.Equal(a.PeerIPs, b.PeerIPs) || !slices.Equal(a.Listeners, b.Listeners) {
		t.Errorf("reference %+v, list %+v", a, b)
	}

	// The origin names the set, its scope and its place.
	found := false

	for _, l := range g.Leaves("receive") {
		if l.Path.String() == "core.instances/mx.Kunde.example/smtpd.connect_rules/0/smtpd.when/smtpd.peer_ip_in" {
			found = l.Value == `["10.20.4.0/24"]` && strings.Contains(l.Origin, "local set core.instances/mx.Kunde.example/core.condition_sets/core.networks/internal_clients at test.yaml:")
			if !found {
				t.Errorf("leaf %s, %s", l.Value, l.Origin)
			}
		}
	}

	if !found {
		t.Error("no leaf of the expanded condition")
	}

	// Without the local set the global one applies.
	if g, diags = compileString(top + base); g == nil || g.model.Instances["mx.Kunde.example"].ConnectRules[0].When.PeerIPs[0] != "10.20.0.0/16" {
		t.Errorf("global set: %v", diags)
	}

	at := "core.instances/mx.Kunde.example/smtpd.connect_rules/0/smtpd.when/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown set":    {`"@network.internal_clients"`, `"@network.other"`, CodeUnknownReference, at + "smtpd.peer_ip_in"},
		"wrong type":     {`"@network.internal_clients"`, `"@string.internal_listeners"`, CodeInvalidValue, at + "smtpd.peer_ip_in"},
		"list under ref": {`"@network.internal_clients"`, `["10.0.0.0/8"]`, CodeInvalidValue, at + "smtpd.peer_ip_in_ref"},
		"bad network":    {`["10.20.4.0/24"]`, `["10.20.4.1/24"]`, CodeInvalidValue, "core.instances/mx.Kunde.example/core.condition_sets/core.networks/internal_clients/0"},
		"empty set":      {`internal_clients: ["10.20.4.0/24"]`, `internal_clients: []`, CodeEmptyList, "core.instances/mx.Kunde.example/core.condition_sets/core.networks/internal_clients"},
		"value of a set": {"    internal_listeners: [test]", "    internal_listeners: [nobody]", CodeUnknownReference, at + "smtpd.listener_in_ref/0"},
		"both spellings": {`          smtpd.peer_ip_in_ref: "@network.internal_clients"`, "          smtpd.peer_ip_in: [\"10.0.0.0/8\"]\n          smtpd.peer_ip_in_ref: \"@network.internal_clients\"", CodeDuplicateField, at + "smtpd.peer_ip_in"},
	} {
		if !strings.Contains(src, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(src, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}
