//go:build e2e && unix

package e2e

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// preview runs the built deliver binary's route preview on the test's
// configuration file (M3.6 WP-2).
func (e *env) preview(t *testing.T, sender, rcpt string) map[string]any {
	t.Helper()

	cmd := exec.Command(filepath.Join(build(t), "switchpost-deliver"), "route", "preview", "--config", e.config, "--sender", sender, "--recipient", rcpt, "--json")

	var stderr strings.Builder

	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("preview %s: %v: %s", rcpt, err, stderr.String())
	}

	var p map[string]any
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatalf("preview %s: %v in %q", rcpt, err, out)
	}

	return p
}

// TestRouteSelection: a static transport map in smtp.route_selection
// moves one recipient of a relay domain to another route before its
// first attempt; the other recipient keeps its base route, and each
// peer gets only its own (M3.4 WP-9a, ARCHITECTURE "Recipient and
// sender routing sequence"). The route preview names the same routes
// before the message is sent (M3.6 WP-2, "Route selection diagnostics").
func TestRouteSelection(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		sel := `    lookup.maps:
      transports:
        lookup.type: static
        lookup.entries:
          "special@example.org": mx
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: transports
    smtpd.limits:`

		return strings.Replace(cfg, "    smtpd.limits:", sel, 1)
	})

	plain, special := e.preview(t, "sender@example.org", "plain@example.org"), e.preview(t, "sender@example.org", "special@example.org")
	if plain["route"] != "relay" || plain["entry"] != nil || special["route"] != "mx" || special["entry"] != float64(1) || special["inbound_route"] != "relay" {
		t.Fatalf("preview plain %v, special %v", plain, special)
	}

	c := e.dial()
	expect(t, send(t, c, "sender@example.org", []string{"plain@example.org", "special@example.org"}, message), "250 2.0.0 Queued as ")

	if r := e.relay.wait(t, 1); len(r[0].to) != 1 || r[0].to[0] != "plain@example.org" {
		t.Fatalf("relay got %+v", r)
	}

	if r := e.mx.wait(t, 1); len(r[0].to) != 1 || r[0].to[0] != "special@example.org" {
		t.Fatalf("mx route got %+v", r)
	}
}
