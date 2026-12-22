package deliver

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestMXTLSOptional (RFC 8689 §4.2.2, §8.4; M4.3 WP-1): a message tagged
// "TLS-Required: No" is delivered as if this client knew neither DANE nor
// MTA-STS: a failed TLSA lookup, a certificate that does not match its
// TLSA records and an enforced policy that permits no exchanger stop it
// no longer. STARTTLS is still negotiated. REQUIRETLS wins over the tag,
// and an operator's dane_only stays in force.
func TestMXTLSOptional(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "tls optional CA")
	wrong, right := ca.Server(t, "bad.mx"), ca.Server(t, "good.mx")
	accept := func(string) string { return "250 2.1.5 ok" }
	bad := &peer{tls: &tls.Config{Certificates: []tls.Certificate{wrong.Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	outside := &peer{tls: &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "outside.mx").Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	plain := &peer{rcpt: accept, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{
		"198.51.100.1:25": bad.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": plain.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.5:25": outside.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		secure: true,
		mx: map[string]dnsres.MX{
			"broken.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "lost.mx")},
			"mismatch.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "bad.mx")},
			"nomatch.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "outside.mx")},
			"unsigned.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
		},
		addrs:    map[string][]string{"bad.mx": {"198.51.100.1"}, "lost.mx": {"198.51.100.3"}, "plain.mx": {"198.51.100.3"}, "outside.mx": {"198.51.100.5"}},
		tlsa:     map[string][]dnsres.TLSARecord{"_25._tcp.bad.mx": {eeRecord(t, right.Cert)}},
		tlsaFail: map[string]bool{"_25._tcp.lost.mx": true},
	}
	policies := stsFake{"nomatch.test": {Mode: mtasts.ModeEnforce, MX: []string{"good.mx"}, MaxAge: time.Hour}}

	optional := queue.Envelope{From: "a@example.test", TLSOptional: true}
	broken := f.publishEnv(optional, message, "internet", "x@broken.test")
	mismatch := f.publishEnv(optional, message, "internet", "x@mismatch.test")
	noMatch := f.publishEnv(optional, message, "internet", "x@nomatch.test")
	strict := f.publishEnv(optional, message, "strict", "x@unsigned.test")
	encrypt := f.publishEnv(optional, message, "encrypt", "x@unsigned.test")
	required := f.publishEnv(queue.Envelope{From: "a@example.test", TLSOptional: true, RequireTLS: true}, message, "internet", "x@mismatch.test")
	tagless := f.publish("a@example.test", message, "internet", "x@broken.test")

	got := &findings{}

	f.delivererCfg(map[string]Route{"internet": {MX: true, TLS: unverifiedTLS("", false)}, "strict": {MX: true, DANEOnly: true, TLS: unverifiedTLS("", false)},
		"encrypt": {MX: true, TLS: unverifiedTLS("", true)}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5,
			STS: &mtasts.Cache{Source: policies}, STSRoots: ca.Pool(), Report: got.add}
	})

	for name, qid := range map[string]queue.QueueID{"failed TLSA lookup": broken, "TLSA mismatch": mismatch, "enforced policy without match": noMatch} {
		if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
			t.Errorf("%s: %+v", name, j.Rcpts[0])
		}
	}

	for name, c := range map[string]struct {
		qid    queue.QueueID
		reason string
	}{
		"dane_only":       {strict, reasonDANERequired},
		"route encrypts":  {encrypt, "tls.unavailable"},
		"REQUIRETLS":      {required, "mx.tls.dane"},
		"without the tag": {tagless, reasonTLSAUnresolved},
	} {
		if j := f.waitFinal(c.qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != c.reason {
			t.Errorf("%s: %+v", name, j.Rcpts[0])
		}
	}

	// No TLS report counts a session that consulted no policy (RFC 8460 §3):
	// the findings are those of dane_only, the untagged message and REQUIRETLS.
	want := "no-policy-found unsigned.test dane-required plain.mx\ntlsa broken.test dnssec-invalid lost.mx\ntlsa mismatch.test validation-failure bad.mx"
	if k := strings.Join(got.keys(), "\n"); k != want {
		t.Errorf("findings:\n%s", k)
	}

	// STARTTLS was still negotiated with the exchangers that offer it.
	for name, p := range map[string]*peer{"bad.mx": bad, "outside.mx": outside} {
		p.mu.Lock()
		n, secured := len(p.messages), p.tlsSeen
		p.mu.Unlock()

		if n != 1 || !secured {
			t.Errorf("%s: %d messages, TLS %v", name, n, secured)
		}
	}
}
