package deliver

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

func tlsPeer(leaf testpki.Leaf) *peer {
	p := acceptAll()
	p.tls = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}

	return p
}

func pinOf(t *testing.T, leaf testpki.Leaf) string {
	t.Helper()

	c, err := x509.ParseCertificate(leaf.Cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	return spkiSHA256(c)
}

// TestPolicyMapFixedHop (M12.2): the map names the TLS policy of a fixed next
// hop by host and port. Any of the pins is enough and nothing replaces them;
// a miss, an unknown name or a failed lookup sends nothing and falls back to
// no other policy.
func TestPolicyMapFixedHop(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "partner CA")
	now, next, other := ca.Server(t, "127.0.0.1"), ca.Server(t, "127.0.0.1"), ca.Server(t, "127.0.0.1")
	partner, plain := tlsPeer(now), acceptAll()
	hop, bare := partner.listen(t, "tcp", "127.0.0.1:0"), plain.listen(t, "tcp", "127.0.0.1:0")

	profiles, err := tlsProfiles(config.Instance{OutboundTLS: map[string]config.OutboundTLS{
		"pinned": {TLSPolicy: "fingerprint", SPKI: []string{pinOf(t, next), pinOf(t, now)}},
		"stale":  {TLSPolicy: "fingerprint", SPKI: []string{pinOf(t, other)}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	routes := map[string]Route{}
	maps := map[string]lookup.Map{
		"pinned": lookup.Static{hop: {"pinned"}}, "stale": lookup.Static{hop: {"stale"}}, "miss": lookup.Static{},
		"unknown": lookup.Static{hop: {"nobody"}}, "bare": lookup.Static{bare: {"pinned"}},
	}
	want := map[string]string{"stale": "tls.fingerprint", "miss": reasonPolicyMissing, "unknown": reasonPolicyUnknown, "bare": "tls.unavailable", "lost": reasonPolicyLookup}
	ids := map[string]queue.QueueID{}

	for _, name := range []string{"pinned", "stale", "miss", "unknown", "bare", "lost"} {
		routes[name] = Route{NextHop: hop, PolicyMap: name}
		if name == "bare" {
			routes[name] = Route{NextHop: bare, PolicyMap: name}
		}

		ids[name] = f.publish("a@example.test", message, name, "x@any.test")
	}

	f.delivererCfg(routes, func(c *Config) { c.PolicyMaps, c.TLSProfiles = maps, profiles })
	f.relayed(ids["pinned"])

	for name, reason := range want {
		if j := f.waitFinal(ids[name], func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" }); j.Rcpts[0].Reason != reason || j.Rcpts[0].State.Final() {
			t.Errorf("%s: %+v, want %s", name, j.Rcpts[0], reason)
		}
	}

	_, _, sent := partner.counts()
	if _, _, n := plain.counts(); sent != 1 || n != 0 {
		t.Errorf("%d and %d messages arrived", sent, n)
	}
}

// TestPolicyMapMX: on an mx route the map is asked with the domain and a
// miss keeps the route's own policy. verify wants a certificate for the
// exchanger's name, and pins count beside a published TLSA record.
func TestPolicyMapMX(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "mx CA")
	good, wrong := ca.Server(t, "good.mx"), ca.Server(t, "elsewhere.mx")
	a, b := tlsPeer(good), tlsPeer(wrong)
	d := &mxDial{to: map[string]string{"198.51.100.1:25": a.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.2:25": b.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		secure: true,
		mx: map[string]dnsres.MX{
			"good.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "good.mx")}, "wrong.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "wrong.mx")},
			"other.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "wrong.mx")}, "pins.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "good.mx")},
			"shared.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "alias.mx", 20, "good.mx")},
		},
		addrs: map[string][]string{"alias.mx": {"198.51.100.1"}, "good.mx": {"198.51.100.1"}, "wrong.mx": {"198.51.100.2"}},
		tlsa:  map[string][]dnsres.TLSARecord{"_25._tcp.good.mx": {eeRecord(t, good.Cert)}},
	}

	verify := &smtp.ClientTLS{Config: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
	profiles := map[string]tlsProfile{"verified": {tls: verify}, "pinned": {tls: pinVerifiedTLS("", []string{pinOf(t, wrong)})}}
	policies := map[string]lookup.Map{"m": lookup.Static{"good.test": {"verified"}, "wrong.test": {"verified"}, "pins.test": {"pinned"}, "shared.test": {"verified"}}}

	ids := map[string]queue.QueueID{}
	for _, dom := range []string{"good.test", "wrong.test", "other.test", "pins.test", "shared.test"} {
		ids[dom] = f.publish("a@example.test", message, "internet", "x@"+dom)
	}

	f.delivererCfg(map[string]Route{"internet": {MX: true, PolicyMap: "m", TLS: unverifiedTLS("", false)}}, func(c *Config) {
		c.Dial, c.PolicyMaps, c.TLSProfiles = d.dial, policies, profiles
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})
	f.relayed(ids["good.test"], ids["other.test"], ids["shared.test"]) // the shared address under its second name

	for dom, want := range map[string]string{
		"good.test":  "host=good.mx addr=198.51.100.1 mx=secure addr_dnssec=secure tlsa=1/1 policy=verified tls=1.3 auth=dane",
		"other.test": "host=wrong.mx addr=198.51.100.2 mx=secure addr_dnssec=secure tls=1.3 auth=none",
	} {
		if ev, err := f.st.Contract().Events(t.Context(), ids[dom], 0, 1); err != nil || len(ev) != 1 || !strings.HasPrefix(ev[0].Evidence, want+" cipher=TLS_") {
			t.Errorf("%s: %+v %v", dom, ev, err)
		}
	}

	for dom, reason := range map[string]string{"wrong.test": "mx.tls.name", "pins.test": "mx.tls.fingerprint"} {
		if j := f.waitFinal(ids[dom], func(j filestore.Job) bool { return j.Rcpts[0].Attempts == 1 }); j.Rcpts[0].Reason != reason {
			t.Errorf("%s: %+v", dom, j.Rcpts[0])
		}
	}
}

// TestExchangerTLS: no operator policy weakens what the domain published,
// and no published policy weakens the operator's.
func TestExchangerTLS(t *testing.T) {
	verify := &smtp.ClientTLS{Config: &tls.Config{MinVersion: tls.VersionTLS12}, Required: true}
	pins := pinVerifiedTLS("", []string{"aa"})
	may := unverifiedTLS("", false)

	for name, tc := range map[string]struct {
		dane            danePolicy
		route           *smtp.ClientTLS
		chain, connects bool // the chain is checked, VerifyConnection is set
	}{
		"may":              {danePolicy{}, may, false, false},
		"verify":           {danePolicy{}, verify, true, false},
		"verify, unusable": {danePolicy{encrypt: true}, verify, true, false},
		"pins, unusable":   {danePolicy{encrypt: true}, pins, false, true},
		"pins, MTA-STS":    {danePolicy{pkix: true}, pins, true, true},
		"may, MTA-STS":     {danePolicy{pkix: true}, may, true, false},
	} {
		ct := target{host: "mx.test", dane: tc.dane}.clientTLS(tc.route)
		if ct.Config.InsecureSkipVerify == tc.chain || (ct.Config.VerifyConnection != nil) != tc.connects || ct.Config.ServerName != "mx.test" {
			t.Errorf("%s: %+v", name, ct.Config)
		}

		if name != "may" && !ct.Required {
			t.Errorf("%s: TLS is not required", name)
		}
	}
}

// TestReportOlderQueue: a queue that does not know the evidence still gets
// the outcome.
func TestReportOlderQueue(t *testing.T) {
	rs := []queuewire.Result{{Recipient: 1, Evidence: "host=a"}, {Recipient: 2}}
	if !withoutEvidence(rs) || rs[0].Evidence != "" || withoutEvidence(rs) {
		t.Errorf("%+v", rs)
	}

	if !refusedAs(refusal{code: queuewire.CodeProtocol}, queuewire.CodeProtocol) || refusedAs(errQueueRefused, queuewire.CodeProtocol) {
		t.Error("the refusal is not recognized")
	}
}
