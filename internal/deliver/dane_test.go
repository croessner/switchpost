package deliver

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dane"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
)

// eeRecord is a DANE-EE SPKI SHA-256 record for the leaf of cert.
func eeRecord(t *testing.T, cert tls.Certificate) dnsres.TLSARecord {
	t.Helper()

	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)

	return dnsres.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1, Data: sum[:]}
}

// TestMXDANE (M3.4 WP-3, ARCHITECTURE acceptance 1 and 2): a candidate
// whose certificate does not match its TLSA records receives no message
// and the next one, which matches, does; a failed TLSA lookup skips the
// candidate and, without an alternative, defers; a secure set of only
// unusable records still requires TLS; dane_only defers a domain without
// TLSA records; an insecure domain is delivered under the route policy.
func TestMXDANE(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "dane test CA")
	wrong, right := ca.Server(t, "bad.mx"), ca.Server(t, "good.mx")

	accept := func(string) string { return "250 2.1.5 ok" }
	bad := &peer{tls: &tls.Config{Certificates: []tls.Certificate{wrong.Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	good := &peer{tls: &tls.Config{Certificates: []tls.Certificate{right.Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	plain := &peer{rcpt: accept, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{
		"198.51.100.1:25": bad.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": plain.listen(t, "tcp", "127.0.0.1:0"),
	}}

	unusable := dnsres.TLSARecord{Usage: 1, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}
	dns := fakeDNS{
		secure: true,
		mx: map[string]dnsres.MX{
			"signed.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "bad.mx", 20, "good.mx")},
			"broken.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "lost.mx")},
			"unusable.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
			"unsigned.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
			"mismatch.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "bad.mx")},
		},
		addrs: map[string][]string{"bad.mx": {"198.51.100.1"}, "good.mx": {"198.51.100.2"}, "plain.mx": {"198.51.100.3"}, "lost.mx": {"198.51.100.3"}},
		tlsa: map[string][]dnsres.TLSARecord{
			"_25._tcp.bad.mx":   {eeRecord(t, right.Cert)}, // bad.mx presents another key
			"_25._tcp.good.mx":  {eeRecord(t, right.Cert)},
			"_25._tcp.plain.mx": {unusable},
		},
		tlsaFail: map[string]bool{"_25._tcp.lost.mx": true},
	}

	signed := f.publish("a@example.test", message, "internet", "x@signed.test")
	broken := f.publish("a@example.test", message, "internet", "x@broken.test")
	mismatch := f.publish("a@example.test", message, "internet", "x@mismatch.test")
	unusableQID := f.publish("a@example.test", message, "internet", "x@unusable.test")

	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(signed, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("signed: %+v", j.Rcpts)
	}

	if j := f.waitFinal(broken, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonTLSAUnresolved {
		t.Fatalf("failed TLSA lookup: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(mismatch, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != "mx.tls.dane" {
		t.Fatalf("mismatch without alternative: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(unusableQID, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonDANEStartTLS {
		t.Fatalf("unusable set without STARTTLS: %+v", j.Rcpts[0])
	}

	for name, p := range map[string]*peer{"bad.mx": bad, "plain.mx": plain} {
		p.mu.Lock()
		n := len(p.messages)
		p.mu.Unlock()

		if n != 0 {
			t.Errorf("%s received %d messages", name, n)
		}
	}

	d.mu.Lock()
	dialedBad := slices.Contains(d.dialed, "198.51.100.1:25")
	d.mu.Unlock()

	if !dialedBad {
		t.Error("the mismatching exchanger was never tried")
	}

	good.mu.Lock()
	defer good.mu.Unlock()

	if len(good.messages) != 1 {
		t.Fatalf("good.mx received %d messages", len(good.messages))
	}
}

// TestMXDANEOnly (M3.4 WP-3): dane_only defers a domain whose exchangers
// have no TLSA records.
func TestMXDANEOnly(t *testing.T) {
	f := newFixture(t)
	plain := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{"198.51.100.3:25": plain.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		secure: true,
		mx:     map[string]dnsres.MX{"unsigned.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")}},
		addrs:  map[string][]string{"plain.mx": {"198.51.100.3"}},
	}

	qid := f.publish("a@example.test", message, "strict", "x@unsigned.test")
	f.delivererCfg(map[string]Route{"strict": {MX: true, DANEOnly: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonDANERequired {
		t.Fatalf("dane_only: %+v", j.Rcpts[0])
	}

	plain.mu.Lock()
	defer plain.mu.Unlock()

	if len(plain.messages) != 0 {
		t.Fatal("dane_only delivered without TLSA records")
	}
}

// TestCandidateFloor: the operator's minimum TLS version stands beside what a domain
// publishes, and TLSA records are those of the port the session goes to.
func TestCandidateFloor(t *testing.T) {
	route := unverifiedTLS("", false)
	route.Config.MinVersion = tls.VersionTLS13

	for name, d := range map[string]danePolicy{"dane": {encrypt: true, records: []dane.Record{{}}, names: []string{"mx.test"}}, "sts": {pkix: true}, "unusable": {encrypt: true}, "none": {}} {
		if ct := (target{host: "mx.test", dane: d}).clientTLS(route); ct.Config.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: minimum %x", name, ct.Config.MinVersion)
		}
	}

	dns := fakeDNS{secure: true, tlsa: map[string][]dnsres.TLSARecord{"_26._tcp.mx.test": {{Usage: 3, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}}}}
	for port, want := range map[uint16]bool{26: true, 0: false} {
		if p := (MXConfig{Resolver: dns, hopPort: port}).tlsa(t.Context(), "a.test", "mx.test", danePolicy{}); p.encrypt != want {
			t.Errorf("port %d: %+v", port, p)
		}
	}
}
