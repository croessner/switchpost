//go:build unix

package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestPartnerIdentity (M10.4): the key of a verified certificate names the
// partner a relay rule asks for, on its listener only; an unknown key is
// refused where certificates are required and no partner elsewhere; a failed
// or invalid answer defers; a foreign certificate asks nothing.
func TestPartnerIdentity(t *testing.T) {
	ca, profiles := tlsProfiles(t, "require_and_verify")
	optional := profiles["mail"]
	optional.ClientAuth = "verify_if_given"
	profiles["optional"] = optional

	leaves := map[string]testpki.Leaf{
		"north": ca.Client(t, "north"), "south": ca.Client(t, "south"), "unknown": ca.Client(t, "unknown"),
		"broken": ca.Client(t, "broken"), "foreign": testpki.NewCA(t, "foreign").Client(t, "foreign"),
	}
	key := func(name string) string { return certFingerprint(leaves[name].Cert.Leaf.RawSubjectPublicKeyInfo) }

	path := socketmapPeer(t, map[string]string{
		"partners " + key("north"):   netstring("OK north"),
		"partners " + key("south"):   netstring("OK south"),
		"partners " + key("unknown"): netstring("NOTFOUND "),
		"partners " + key("foreign"): netstring("OK north"),
		"partners " + key("broken"):  netstring("OK two words"),
	})

	for _, static := range []bool{false, true} {
		addrs, _ := pipelineWith(t, func(ic *config.Instance) {
			tlsListeners(ic)

			mx, req := ic.Listeners["mx"], ic.Listeners["required"]
			mx.TLSProfile, mx.IdentityMap, req.IdentityMap = "optional", "partners", "partners"
			ic.Listeners["mx"], ic.Listeners["required"] = mx, req

			ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e9)
			ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
			ic.Maps = map[string]config.LookupMap{"partners": {ConnectionRef: "maps", Name: "partners", Service: "map"}}

			if static {
				ic.Maps["partners"] = config.LookupMap{Type: "static", Entries: map[string][]string{strings.ToUpper(key("north")): {"north"}, key("south"): {"south"}}}
			}

			ic.RelayDefault = "reject"
			ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{Partner: "north", Listeners: []string{"mx", "required"}}, Action: "permit"}}
		}, profiles)

		for _, tc := range []struct{ listener, cert, mail, rcpt string }{
			{"required", "north", "250 ", "relays"},
			{"required", "south", "250 ", "denied"},
			{"required", "unknown", "550 5.7.1", ""},
			{"required", "broken", "451 4.7.1", ""},
			{"mx", "north", "250 ", "relays"},
			{"mx", "unknown", "250 ", "denied"},
			{"mx", "foreign", "250 ", "denied"},
			{"mx", "", "250 ", "denied"},
		} {
			if static && tc.cert == "broken" {
				continue
			}

			c := dial(t, addrs[tc.listener])
			c.ehlo()

			if leaf, ok := leaves[tc.cert]; ok {
				c.startTLS(ca, &leaf.Cert)
			} else {
				c.startTLS(ca, nil)
			}

			c.ehlo()

			got := c.cmd("MAIL FROM:<sender@example.org>")
			if !strings.HasPrefix(got, tc.mail) {
				t.Errorf("static %t, %s on %s: MAIL %q, want %s", static, tc.cert, tc.listener, got, tc.mail)
			}

			if tc.rcpt == "" {
				continue
			}

			// Past the relay check this instance has no route; that is enough.
			got = c.cmd("RCPT TO:<x@example.net>")
			if denied := strings.Contains(got, "Relaying denied"); denied != (tc.rcpt == "denied") {
				t.Errorf("static %t, %s on %s: RCPT %q, want %s", static, tc.cert, tc.listener, got, tc.rcpt)
			}

			// The identity is no login.
			if got := c.cmd("AUTH PLAIN"); strings.HasPrefix(got, "2") {
				t.Errorf("%s: %q", tc.cert, got)
			}
		}
	}
}

// TestPartnerXClient: the certificate of an intermediary names no partner
// for the client it reports.
func TestPartnerXClient(t *testing.T) {
	r, _ := testRules(t, nil)
	r.identities = map[string]identityMap{"mx": {name: "partners", m: failingMap{}}}
	s := newSession(&Policy{Rules: r}, "127.0.0.1", false)
	s.listener, s.spki, s.partner = "mx", "", "north"

	if rp := s.identify(t.Context()); rp.Code != 0 || s.partner != "" {
		t.Errorf("without a key of its own: %+v, partner %q", rp, s.partner)
	}

	s.spki = "00"
	if rp := s.identify(t.Context()); rp.Code != 451 {
		t.Errorf("failed lookup: %+v", rp)
	}
}
