package deliver

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
)

// failingSTS fails discovery for its domains and finds no record
// elsewhere.
type failingSTS []string

func (f failingSTS) DiscoveryRecords(_ context.Context, domain string) ([]string, error) {
	if slices.Contains(f, domain) {
		return nil, errors.New("discovery failed")
	}

	return nil, nil
}

func (failingSTS) FetchPolicy(context.Context, string) (mtasts.Policy, error) {
	return mtasts.Policy{}, errors.New("no policy")
}

// TestMXRequireTLS (M3.4 WP-5, RFC 8689 §4.2.1): a REQUIRETLS message
// goes only to an exchanger named by a secure MX answer, verified by
// PKIX and advertising REQUIRETLS inside TLS, with the parameter on
// MAIL; one without the advertisement is skipped for the next; none
// with it fails 5.7.30 without data; an insecure MX answer fails before
// any connection; a static route without verified TLS fails too.
func TestMXRequireTLS(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "requiretls test CA")
	accept := func(string) string { return "250 2.1.5 ok" }
	tlsPeer := func(name string, rt bool) *peer {
		return &peer{tls: &tls.Config{Certificates: []tls.Certificate{ca.Server(t, name).Cert}, MinVersion: tls.VersionTLS12}, requireTLS: rt, rcpt: accept, final: all("250 2.0.0 queued")}
	}

	lacking, supporting, only := tlsPeer("lacking.mx", false), tlsPeer("supporting.mx", true), tlsPeer("only.mx", false)
	d := &mxDial{to: map[string]string{
		"198.51.100.1:25": lacking.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.2:25": supporting.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": only.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		secure: true,
		mx: map[string]dnsres.MX{
			"secure.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "lacking.mx", 20, "supporting.mx")},
			"lacking.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "only.mx")},
			"insecure.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "supporting.mx")},
		},
		addrs:      map[string][]string{"lacking.mx": {"198.51.100.1"}, "supporting.mx": {"198.51.100.2"}, "only.mx": {"198.51.100.3"}},
		insecureMX: map[string]bool{"insecure.test": true, "stsfail.test": true},
	}
	dns.mx["stsfail.test"] = dnsres.MX{Kind: dnsres.MXHosts, Hosts: hosts(10, "supporting.mx")}

	sock := f.dir + "/lmtp.sock"
	mailbox := &peer{lmtp: true, rcpt: accept, final: all("250 2.0.0 stored")}
	mailbox.listen(t, "unix", sock)

	rt := queue.Envelope{From: "a@example.test", RequireTLS: true}
	secure := f.publishEnv(rt, message, "internet", "x@secure.test")
	lackingQID := f.publishEnv(rt, message, "internet", "x@lacking.test")
	insecure := f.publishEnv(rt, message, "internet", "x@insecure.test")
	static := f.publishEnv(rt, message, "smarthost", "x@static.test")
	stsFail := f.publishEnv(rt, message, "internet", "x@stsfail.test")
	lmtpTCP := f.publishEnv(rt, message, "lmtp-tcp", "x@example.test")
	lmtpUnix := f.publishEnv(rt, message, "lmtp-unix", "x@example.test")

	f.delivererCfg(map[string]Route{
		"internet":  {MX: true},
		"smarthost": {NextHop: "203.0.113.9:25", TLS: unverifiedTLS("smarthost.test", true)},
		"lmtp-tcp":  {LMTP: true, NextHop: "203.0.113.10:24", TLS: unverifiedTLS("lmtp.test", false)},
		"lmtp-unix": {LMTP: true, NextHop: "unix:" + sock},
	}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5, STSRoots: ca.Pool(),
			STS: &mtasts.Cache{Source: failingSTS{"stsfail.test"}}}
	})

	if j := f.waitFinal(secure, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("secure: %+v", j.Rcpts[0])
	}

	permanent := func(name string, qid queue.QueueID, enhanced, reason string) {
		t.Helper()

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
		if r := j.Rcpts[0]; r.State != queue.StateFailed || r.Code != 550 || r.Enhanced != enhanced || r.Reason != reason {
			t.Fatalf("%s: %+v", name, r)
		}
	}

	permanent("no exchanger supports it", lackingQID, "5.7.30", reasonRequireTLSUnsupported)

	if ev, err := f.st.Contract().Events(t.Context(), lackingQID, 0, 1); err != nil || len(ev) != 1 || !strings.Contains(ev[0].Evidence, "host=only.mx") || !strings.Contains(ev[0].Evidence, "auth=pkix") {
		t.Errorf("the refusal has no evidence: %+v %v", ev, err)
	}

	permanent("insecure MX", insecure, "5.7.10", reasonRequireTLSUnauthenticated)
	permanent("unverified static route", static, "5.7.10", reasonRequireTLSUnauthenticated)
	permanent("LMTP over TCP without verified TLS", lmtpTCP, "5.7.10", reasonRequireTLSUnauthenticated)

	// A failed MTA-STS lookup is no known absence of a policy.
	if j := f.waitFinal(stsFail, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonRequireTLSPolicyUnavailable {
		t.Fatalf("failed STS lookup: %+v", j.Rcpts[0])
	}

	// A final hop over a Unix socket satisfies REQUIRETLS.
	if j := f.waitFinal(lmtpUnix, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		// Not marked final: LMTP alone is a relay.
		t.Fatalf("LMTP over a Unix socket: %+v", j.Rcpts[0])
	}

	checkRequireTLSPeers(t, d, supporting, lacking, only)
}

// checkRequireTLSPeers: only the supporting exchanger saw MAIL, with
// REQUIRETLS, and no unauthenticated next hop was dialed.
func checkRequireTLSPeers(t *testing.T, d *mxDial, supporting, lacking, only *peer) {
	t.Helper()

	supporting.mu.Lock()
	if len(supporting.messages) != 1 || len(supporting.mails) != 1 || !strings.HasSuffix(supporting.mails[0], " REQUIRETLS") {
		t.Errorf("supporting exchanger: %d messages, mails %q", len(supporting.messages), supporting.mails)
	}
	supporting.mu.Unlock()

	for _, p := range []*peer{lacking, only} {
		p.mu.Lock()
		if len(p.mails) != 0 || len(p.messages) != 0 {
			t.Errorf("MAIL reached an exchanger without REQUIRETLS: %q", p.mails)
		}
		p.mu.Unlock()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if n := len(slices.DeleteFunc(slices.Clone(d.dialed), func(a string) bool { return a != "198.51.100.2:25" })); n != 1 {
		t.Errorf("supporting exchanger dialed %d times; the insecure domain must not dial it: %v", n, d.dialed)
	}

	if slices.Contains(d.dialed, "203.0.113.9:25") || slices.Contains(d.dialed, "203.0.113.10:24") {
		t.Error("an unverified static route was dialed")
	}
}
