package deliver

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dane"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
)

// stsFake serves policies per domain without DNS or HTTPS.
type stsFake map[string]mtasts.Policy

func (f stsFake) DiscoveryRecords(_ context.Context, domain string) ([]string, error) {
	if _, ok := f[domain]; !ok {
		return nil, nil
	}

	return []string{"v=STSv1; id=1"}, nil
}

func (f stsFake) FetchPolicy(_ context.Context, domain string) (mtasts.Policy, error) {
	return f[domain], nil
}

// TestMXSTS (M3.4 WP-4, ARCHITECTURE acceptance 3): an enforced policy
// skips an exchanger outside its patterns and requires a PKIX
// certificate for the permitted one's name; a wrong name defers without
// data; no permitted exchanger defers as sts.no_match; a testing policy
// changes nothing.
func TestMXSTS(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "sts test CA")
	accept := func(string) string { return "250 2.1.5 ok" }
	tlsPeer := func(names ...string) *peer {
		return &peer{tls: &tls.Config{Certificates: []tls.Certificate{ca.Server(t, names...).Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	}

	outside, good, misnamed, tester := tlsPeer("outside.mx"), tlsPeer("good.mx"), tlsPeer("someone.else"), &peer{rcpt: accept, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{
		"198.51.100.1:25": outside.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": misnamed.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.4:25": tester.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"enforced.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "outside.mx", 20, "good.mx")},
			"misnamed.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "misnamed.mx")},
			"nomatch.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "outside.mx")},
			"testing.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
		},
		addrs: map[string][]string{"outside.mx": {"198.51.100.1"}, "good.mx": {"198.51.100.2"}, "misnamed.mx": {"198.51.100.3"}, "plain.mx": {"198.51.100.4"}},
	}
	enforce := func(mx ...string) mtasts.Policy {
		return mtasts.Policy{Mode: mtasts.ModeEnforce, MX: mx, MaxAge: time.Hour}
	}
	policies := stsFake{
		"enforced.test": enforce("good.mx", "*.other.test"),
		"misnamed.test": enforce("misnamed.mx"),
		"nomatch.test":  enforce("good.mx"),
		"testing.test":  {Mode: mtasts.ModeTesting, MX: []string{"good.mx"}, MaxAge: time.Hour},
	}

	enforced := f.publish("a@example.test", message, "internet", "x@enforced.test")
	wrongName := f.publish("a@example.test", message, "internet", "x@misnamed.test")
	noMatch := f.publish("a@example.test", message, "internet", "x@nomatch.test")
	testingQID := f.publish("a@example.test", message, "internet", "x@testing.test")

	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5,
			STS: &mtasts.Cache{Source: policies}, STSRoots: ca.Pool()}
	})

	if j := f.waitFinal(enforced, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("enforced: %+v", j.Rcpts)
	}

	if j := f.waitFinal(wrongName, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != "mx.tls.name" {
		t.Fatalf("wrong name: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(noMatch, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonSTSNoMatch {
		t.Fatalf("no match: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(testingQID, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("testing: %+v", j.Rcpts)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if slices.Contains(d.dialed, "198.51.100.1:25") {
		t.Error("an exchanger outside the enforced policy was dialed")
	}

	misnamed.mu.Lock()
	defer misnamed.mu.Unlock()

	if len(misnamed.messages) != 0 {
		t.Error("data reached an exchanger whose certificate does not name it")
	}
}

// TestMXDANEDomainName (M3.4 WP-3): a DANE-TA peer whose
// certificate names only the recipient domain is accepted (RFC 7672
// §3.2.2).
func TestMXDANEDomainName(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "dane domain CA")
	leaf := ca.Server(t, "signed.test")
	leaf.Cert.Certificate = append(leaf.Cert.Certificate, ca.Cert.Raw)
	p := &peer{tls: &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}, rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{"198.51.100.2:25": p.listen(t, "tcp", "127.0.0.1:0")}}
	sum := sha512.Sum512(ca.Cert.Raw)
	dns := fakeDNS{
		secure: true,
		mx:     map[string]dnsres.MX{"signed.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "mx.signed.test")}},
		addrs:  map[string][]string{"mx.signed.test": {"198.51.100.2"}},
		tlsa:   map[string][]dnsres.TLSARecord{"_25._tcp.mx.signed.test": {{Usage: 2, Selector: 0, MatchingType: 2, Data: sum[:]}}},
	}

	qid := f.publish("a@example.test", message, "internet", "x@signed.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("recipient domain as identifier: %+v", j.Rcpts[0])
	}
}

// TestSTSSource (M3.4 WP-4): the policy host is resolved through the
// trusted resolver, dialed only at a permitted address and verified by
// PKIX for mta-sts.<domain>; a redirect and a guarded address fail.
func TestSTSSource(t *testing.T) {
	ca := testpki.NewCA(t, "sts https CA")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "mta-sts.moved.test" {
			http.Redirect(w, r, "https://mta-sts.policy.test/.well-known/mta-sts.txt", http.StatusFound)

			return
		}

		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("version: STSv1\nmode: enforce\nmx: mx.policy.test\nmax_age: 600\n"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "mta-sts.policy.test", "mta-sts.moved.test").Cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	port, _ := strconv.Atoi(srv.URL[strings.LastIndexByte(srv.URL, ':')+1:])
	dns := fakeDNS{
		addrs: map[string][]string{"mta-sts.policy.test": {"127.0.0.1"}, "mta-sts.moved.test": {"127.0.0.1"}, "mta-sts.blocked.test": {"127.0.0.1"}},
		txt:   map[string][]string{"_mta-sts.policy.test": {"v=STSv1; id=7"}},
	}
	loopbackOnly := func(a netip.Addr) bool { return a.IsLoopback() }
	src := STSSource{Resolver: dns, Allow: loopbackOnly, Roots: ca.Pool(), Port: uint16(port)}

	if recs, err := src.DiscoveryRecords(t.Context(), "policy.test"); err != nil || len(recs) != 1 {
		t.Fatalf("discovery: %v %v", recs, err)
	}

	if p, err := src.FetchPolicy(t.Context(), "policy.test"); err != nil || p.Mode != mtasts.ModeEnforce || !p.MatchesAny("mx.policy.test") {
		t.Fatalf("fetch: %+v %v", p, err)
	}

	if _, err := src.FetchPolicy(t.Context(), "moved.test"); err == nil {
		t.Error("a redirect was followed")
	}

	blocked := src
	blocked.Allow = PublicUnicast

	if _, err := blocked.FetchPolicy(t.Context(), "policy.test"); err == nil {
		t.Error("a guarded address was dialed")
	}

	untrusted := src
	untrusted.Roots = testpki.NewCA(t, "other").Pool()

	if _, err := untrusted.FetchPolicy(t.Context(), "policy.test"); err == nil {
		t.Error("an untrusted policy host was accepted")
	}
}

// brokenStore cannot read its records.
type brokenStore struct{}

func (brokenStore) Load(string) (mtasts.Stored, bool, error) {
	return mtasts.Stored{}, false, errors.New("input/output error")
}

func (brokenStore) Save(_ string, s mtasts.Stored) (mtasts.Stored, error) { return s, nil }

// TestMXSTSStateUnknown (release gate 18, ARCHITECTURE "DNS and STS"):
// when the stored policy state cannot be read and the policy host is
// unreachable, an exchanger without DANE is not tried and the recipient
// defers as sts.state_unknown, since an enforce policy may be in force.
func TestMXSTSStateUnknown(t *testing.T) {
	f := newFixture(t)
	plain := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{"198.51.100.4:25": plain.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx:    map[string]dnsres.MX{"unknown.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")}},
		addrs: map[string][]string{"plain.mx": {"198.51.100.4"}},
	}

	qid := f.publish("a@example.test", message, "internet", "x@unknown.test")

	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5,
			STS: &mtasts.Cache{Source: failingSTS{"unknown.test"}, Store: brokenStore{}}}
	})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonSTSState {
		t.Fatalf("unknown state: %+v", j.Rcpts[0])
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.dialed) != 0 {
		t.Errorf("dialed %v", d.dialed)
	}
}

// TestSTSStateUnknownDANE: with the policy state unknown an exchanger
// that DANE authenticates is still tried (RFC 8461 §2); only the others
// are left out.
func TestSTSStateUnknownDANE(t *testing.T) {
	m := MXConfig{STS: &mtasts.Cache{Source: failingSTS{"unknown.test"}, Store: brokenStore{}}}
	levels := []level{
		{MXHost: dnsres.MXHost{Host: "dane.mx"}, dane: danePolicy{records: []dane.Record{{}}}},
		{MXHost: dnsres.MXHost{Host: "plain.mx"}},
	}

	got, reason := m.applySTS(t.Context(), "unknown.test", levels)
	if reason != "" || len(got) != 1 || got[0].Host != "dane.mx" {
		t.Fatalf("levels %+v, reason %q", got, reason)
	}
}
