package receive

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/smtp"
)

// fakeDNS answers from fixed data and counts the questions.
type fakeDNS struct {
	mx    map[string]dnsres.MX
	addrs map[string][]netip.Addr
	ptr   map[netip.Addr]bool
	fail  map[string]bool // names and addresses whose questions fail
	// failAddrs fail only the address questions, failMX only MX.
	failAddrs, failMX map[string]bool
	asked             int
}

func (f *fakeDNS) MX(_ context.Context, d string) (dnsres.MX, error) {
	f.asked++
	if f.fail[d] || f.failMX[d] {
		return dnsres.MX{}, dnsres.ErrIndeterminate
	}

	if m, ok := f.mx[d]; ok {
		return m, nil
	}

	if _, ok := f.addrs[d]; ok {
		return dnsres.MX{Kind: dnsres.MXImplicit}, nil
	}

	return dnsres.MX{Kind: dnsres.MXNoDomain}, nil
}

func (f *fakeDNS) Addrs(_ context.Context, h string) (dnsres.Addrs, error) {
	f.asked++
	if f.fail[h] || f.failAddrs[h] {
		return dnsres.Addrs{}, dnsres.ErrIndeterminate
	}

	return dnsres.Addrs{IPs: f.addrs[h]}, nil
}

func (f *fakeDNS) A(ctx context.Context, h string) ([]netip.Addr, error) {
	a, err := f.Addrs(ctx, h)

	return a.IPs, err
}

func (f *fakeDNS) PTR(ctx context.Context, a netip.Addr) ([]string, error) {
	if ok, err := f.HasPTR(ctx, a); !ok || err != nil {
		return nil, err
	}

	return []string{"client.example.org"}, nil
}

func (f *fakeDNS) HasPTR(_ context.Context, a netip.Addr) (bool, error) {
	f.asked++
	if f.fail[a.String()] {
		return false, dnsres.ErrIndeterminate
	}

	return f.ptr[a], nil
}

func testDNS() *fakeDNS {
	ip := netip.MustParseAddr("192.0.2.25")

	return &fakeDNS{
		mx: map[string]dnsres.MX{
			"mx.example":            {Kind: dnsres.MXHosts, Hosts: []dnsres.MXHost{{Host: "in.mx.example"}}},
			"null.example":          {Kind: dnsres.MXNull},
			"nulladdr.example":      {Kind: dnsres.MXNull},
			"flaky.example":         {Kind: dnsres.MXImplicit},
			"bare.example":          {Kind: dnsres.MXImplicit},
			"xn--bcher-kva.example": {Kind: dnsres.MXHosts, Hosts: []dnsres.MXHost{{Host: "in.xn--bcher-kva.example"}}},
		},
		addrs:     map[string][]netip.Addr{"a.example": {ip}, "host.mx.example": {ip}, "nulladdr.example": {ip}},
		ptr:       map[netip.Addr]bool{netip.MustParseAddr("198.51.100.1"): true},
		fail:      map[string]bool{"down.example": true, "198.51.100.9": true},
		failAddrs: map[string]bool{"mx.example": true, "flaky.example": true},
		failMX:    map[string]bool{"mxdown.example": true},
	}
}

// TestDNSChecks: a domain needs MX hosts or, without MX, an address; a
// Null MX, NXDOMAIN or neither refuses; served domains, address
// literals and the null sender are skipped; a failed question is an
// error, never a refusal; the HELO name needs an address or MX hosts and
// the client a PTR record.
func TestDNSChecks(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{{Domain: "Example.test", Route: "mailbox"}, {DomainMap: "domains", Route: "mailbox"}}
		ic.Maps = map[string]config.LookupMap{"domains": {Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^dyn\.example$`, Values: []string{"OK"}},
			{Expr: `^(x)?gone\.example$`, Values: []string{"$1"}},
		}}}
	})
	dns := testDNS()
	r.dns, r.dnsProfile = dns, "local"

	ctx := context.Background()
	f := sessionFacts{listener: "mx", client: netip.MustParseAddr("198.51.100.1"), heloName: "host.mx.example"}

	for _, tc := range []struct {
		use, addr, want string
	}{
		{"unknown_sender_domain", "a@mx.example", "continue"},
		{"unknown_sender_domain", "a@a.example", "continue"},
		{"unknown_sender_domain", "a@bare.example", actionUnknownDomain},
		{"unknown_sender_domain", "a@null.example", actionUnknownDomain},
		{"unknown_sender_domain", "a@nulladdr.example", actionUnknownDomain},
		{"unknown_sender_domain", "a@nowhere.example", actionUnknownDomain},
		{"unknown_sender_domain", "a@down.example", "error"},
		{"unknown_sender_domain", "a@example.test", "continue"},
		{"unknown_sender_domain", "a@[192.0.2.1]", "continue"},
		{"unknown_sender_domain", "", "continue"},
		{"unknown_recipient_domain", "b@bücher.example", "continue"},
		{"unknown_recipient_domain", "b@nowhere.example", actionUnknownDomain},
		// A domain map's domain is served; its failed lookup is an error.
		{"unknown_recipient_domain", "b@dyn.example", "continue"},
		{"unknown_recipient_domain", "b@gone.example", "error"},
		{"unknown_helo_hostname", "", "continue"},
		{"unknown_reverse_client_hostname", "", "continue"},
	} {
		if got := r.dnsCheck(ctx, tc.use, f, tc.addr); got != tc.want {
			t.Errorf("%s %q: %s, want %s", tc.use, tc.addr, got, tc.want)
		}
	}

	for helo, want := range map[string]string{
		"host.mx.example": "continue", "mx.example": "continue", "nowhere.example": actionUnknownHelo,
		"down.example": "error", "[192.0.2.1]": "continue", "": "continue",
		// A failed address question with MX hosts passes, without them
		// it defers.
		"flaky.example": "error", "mxdown.example": "error",
	} {
		g := f
		g.heloName = helo

		if got := r.dnsCheck(ctx, "unknown_helo_hostname", g, ""); got != want {
			t.Errorf("helo %q: %s, want %s", helo, got, want)
		}
	}

	for client, want := range map[string]string{"198.51.100.1": "continue", "198.51.100.2": actionUnknownClient, "198.51.100.9": "error"} {
		g := f
		g.client = netip.MustParseAddr(client)

		if got := r.dnsCheck(ctx, "unknown_reverse_client_hostname", g, ""); got != want {
			t.Errorf("client %s: %s, want %s", client, got, want)
		}
	}

	// Without a resolver every check is an error.
	r.dns = nil
	if got := r.dnsCheck(ctx, "unknown_sender_domain", f, "a@mx.example"); got != "error" {
		t.Errorf("no resolver: %s", got)
	}
}

// TestDNSMemo: a session keeps conclusive answers per resolver
// profile and asks again after a failure.
func TestDNSMemo(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{{Domain: "Example.test", Route: "mailbox"}}
	})
	dns := testDNS()
	r.dns, r.dnsProfile = dns, "local"

	ctx := context.Background()
	f := sessionFacts{listener: "mx", client: netip.MustParseAddr("198.51.100.1"), heloName: "host.mx.example"}

	// A session keeps conclusive answers and asks again after a failure.
	g := f
	g.dns = &dnsMemo{}
	before := dns.asked

	for range 3 {
		r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@nowhere.example")
		r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@down.example")
	}

	if n := dns.asked - before; n != 1+3 {
		t.Errorf("questions: %d", n)
	}

	// A reload that keeps the profile keeps the answers, even with a new
	// resolver instance; one that selects another profile forgets them.
	other := testDNS()
	other.addrs["nowhere.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.7")}
	r.dns = other

	if got := r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@nowhere.example"); got != actionUnknownDomain || other.asked != 0 {
		t.Errorf("same profile after a reload: %s, %d questions", got, other.asked)
	}

	r.dnsProfile = "other"
	if got := r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@nowhere.example"); got != "continue" || other.asked == 0 {
		t.Errorf("after the profile changed: %s, %d questions", got, other.asked)
	}

	// A → B → A without a question under B forgets A's answers too.
	g.dns.use("other")
	g.dns.use("local")

	if got := r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@nowhere.example"); got != "continue" {
		t.Errorf("A, B, A: %s", got)
	}

	g.dns.use("other")

	r.dns, r.dnsProfile = dns, "local"
	if got := r.dnsCheck(ctx, "unknown_recipient_domain", g, "x@nowhere.example"); got != actionUnknownDomain {
		t.Errorf("back to the first profile: %s", got)
	}
}

// TestDNSRules: the checks as MAIL and RCPT rules, their default
// temporary replies, a permanent smtpd.reject_policy and soft bounce
// over it; a failure takes the lookup replies.
func TestDNSRules(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}}
		ic.MailFromRules = []config.MailFromRule{{ID: "dns", Mode: "enforce", Use: "unknown_sender_domain"}}
		ic.DNSCheckProfile = "local"
		ic.RcptDefault = "permit"
		ic.RcptRules = []config.RcptRule{
			{ID: "helo", Mode: "enforce", Use: "unknown_helo_hostname"},
			{ID: "client", Mode: "enforce", Use: "unknown_reverse_client_hostname"},
			{ID: "domain", Mode: "enforce", Use: "unknown_recipient_domain"},
		}
	})
	r.dns = testDNS()

	if r.dnsProfile != "local" {
		t.Errorf("profile name %q keys no answers", r.dnsProfile)
	}

	ctx := context.Background()
	good := sessionFacts{listener: "mx", client: netip.MustParseAddr("198.51.100.1"), heloName: "host.mx.example"}

	if rp := r.mail(ctx, good, "a@nowhere.example", nil); !sameReply(rp, replyUnknownSenderDomain) {
		t.Errorf("mail unknown: %+v", rp)
	}

	if rp := r.mail(ctx, good, "a@down.example", nil); !sameReply(rp, replySenderDefer) {
		t.Errorf("mail failure: %+v", rp)
	}

	if rp := r.mail(ctx, good, "a@mx.example", nil); rp.Code != 0 {
		t.Errorf("mail known: %+v", rp)
	}

	badHelo, badClient := good, good
	badHelo.heloName = "nowhere.example"
	badClient.client = netip.MustParseAddr("198.51.100.2")

	for name, tc := range map[string]struct {
		f    sessionFacts
		rcpt string
		want smtp.Reply
	}{
		"helo":    {badHelo, "u@example.test", replyUnknownHelo},
		"client":  {badClient, "u@example.test", replyUnknownClient},
		"domain":  {good, "u@nowhere.example", replyUnknownRcptDomain},
		"failure": {good, "u@down.example", replyLookup},
	} {
		if _, rp := r.recipient(ctx, tc.f, tc.rcpt, false, "ops@example.test"); !sameReply(rp, tc.want) {
			t.Errorf("%s: %+v", name, rp)
		}
	}

	for _, tc := range []struct {
		d    map[string]string
		soft bool
		rp   smtp.Reply
		want string
	}{
		{nil, false, replyUnknownRcptDomain, "450 4.0.0 Recipient domain not found"},
		{map[string]string{keyUnknownDomain: "permanent"}, false, replyUnknownRcptDomain, "550 5.1.2 Recipient domain not found"},
		{map[string]string{keyUnknownDomain: "permanent"}, true, replyUnknownRcptDomain, "450 4.0.0 Recipient domain not found"},
		{map[string]string{keyUnknownHelo: "permanent"}, false, replyUnknownHelo, "550 5.7.1 Helo name not found in DNS"},
		{nil, false, replyUnknownClient, "450 4.0.0 Client host name not found in DNS"},
		{map[string]string{keyUnknownClient: "permanent"}, false, replyUnknownClient, "550 5.7.1 Client host name not found in DNS"},
	} {
		s := testSession(discloseGeneric, tc.soft, tc.d)
		if got := wire(s.rcptReply(tc.rp, smtp.RcptTo{Path: smtp.Path{Local: "u", Domain: "x.test"}})); got != tc.want {
			t.Errorf("%v soft=%v: %q, want %q", tc.d, tc.soft, got, tc.want)
		}
	}

	for d, want := range map[string]string{"": "451 4.0.0 Sender domain not found", "permanent": "550 5.1.8 Sender domain not found"} {
		s := testSession(discloseGeneric, false, map[string]string{keySenderUnknown: d})
		if d == "" {
			s = testSession(discloseGeneric, false, nil)
		}

		if got, _ := s.dnsReason(phaseMail, replyUnknownSenderDomain); wire(got) != want {
			t.Errorf("mail %q: %q", d, wire(got))
		}
	}
}

// nxdomainServer is a loopback UDP resolver that answers NXDOMAIN to
// every question, except NOERROR with one A record for names in known.
func nxdomainServer(t *testing.T, known ...string) netip.AddrPort {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 1500)

		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}

			m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError}, Questions: q.Questions}
			if slices.Contains(known, q.Questions[0].Name.String()) {
				m.RCode = dnsmessage.RCodeSuccess
				if q.Questions[0].Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
				}
			}

			if out, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()

	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// TestDNSRulesWired: smtpd.dns_profile_ref reaches a resolver, an
// unknown HELO name defers the recipient by default and refuses it with
// a permanent reject_policy, and a known one passes.
func TestDNSRulesWired(t *testing.T) {
	srv := nxdomainServer(t, "known.example.")

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.DNSCheckProfile = "local"
		ic.RcptRules = append([]config.RcptRule{{ID: "helo", Mode: "enforce", Use: "unknown_helo_hostname"}}, ic.RcptRules...)
		ic.RejectPolicy = []config.RejectPolicy{{ReplyKey: keyUnknownHelo, Disposition: "permanent"}}
		ic.MailFromRules = append(ic.MailFromRules, config.MailFromRule{ID: "dns", Mode: "enforce", Use: "unknown_sender_domain"})
	}, func(o *RoleOptions) {
		o.DNS = map[string]config.DNSProfile{"local": {Servers: []string{srv.Addr().String()}, Port: int64(srv.Port()), Transport: "udp", Attempts: 1, Timeout: config.Duration(2 * time.Second)}}
	})

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO unknown.example"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@nowhere.example>"), "451 4.0.0 Sender domain not found")
	expect(t, c.cmd("MAIL FROM:<sender@known.example>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "550 5.7.1 Helo name not found in DNS")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("EHLO known.example"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@known.example>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
}

// slowDNS answers nothing until its context ends.
type slowDNS struct{ fakeDNS }

func (s *slowDNS) HasPTR(ctx context.Context, _ netip.Addr) (bool, error) {
	<-ctx.Done()

	return false, ctx.Err()
}

// TestDNSRulesCombined: DEFER_IF_REJECT turns a permanent DNS refusal
// into a deferral, and an observed check that hangs keeps its own bound
// and gives its time back to the recipient's budget.
func TestDNSRulesCombined(t *testing.T) {
	var cond condDefer

	cond.note("defer_if_reject")

	for _, a := range []string{actionUnknownDomain, actionUnknownHelo, actionUnknownClient, "reject"} {
		if got := cond.final(a); got != "defer" {
			t.Errorf("defer_if_reject over %s: %s", a, got)
		}
	}

	if got := (&condDefer{ifPermit: true}).final(actionUnknownHelo); got != actionUnknownHelo {
		t.Errorf("defer_if_permit over a refusal: %s", got)
	}

	old := stageBudget
	stageBudget = 200 * time.Millisecond

	t.Cleanup(func() { stageBudget = old })

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.RcptDefault = "permit"
		ic.RcptRules = []config.RcptRule{{ID: "client", Mode: "observe", Use: "unknown_reverse_client_hostname"}}
	})
	r.dns = &slowDNS{}

	b := newBudget(stageBudget)
	f := sessionFacts{listener: "mx", client: netip.MustParseAddr("198.51.100.1")}
	start := time.Now()

	if got := r.rcptAction(context.Background(), b, &r.rcptRules[0], f, "a@example.test", "a@example.test", true); got != "error" {
		t.Errorf("hanging resolver: %s", got)
	}

	if took := time.Since(start); took > 2*stageBudget {
		t.Errorf("observed check took %s", took)
	}

	if left := time.Until(b.deadline); left < stageBudget*3/4 {
		t.Errorf("observed check used the budget: %s left", left)
	}
}

// TestDNSMemoAtPin: pinning a transaction to a generation with another
// resolver profile forgets the session's answers, even when the
// transaction asks nothing.
func TestDNSMemoAtPin(t *testing.T) {
	mk := func(id uint64, profile string) *generation {
		return &generation{id: id, lk: &lookups{}, p: &Policy{Rules: &rules{dnsProfile: profile, obs: newObserver()}}}
	}

	s := &gens{cur: mk(1, "a")}
	sess := &session{gens: s, dnsMemo: &dnsMemo{}}

	sess.pinTransaction()
	sess.dnsMemo.put("a", "domain:x.example", actionUnknownDomain)

	s.swap(mk(2, "b"))
	sess.pinTransaction()
	s.swap(mk(3, "a"))
	sess.pinTransaction()

	if _, ok := sess.dnsMemo.get("a", "domain:x.example"); ok {
		t.Error("answer of profile a kept across a transaction under b")
	}

	sess.dnsMemo.put("a", "domain:x.example", actionUnknownDomain)
	s.swap(mk(4, "a"))
	sess.pinTransaction()

	if _, ok := sess.dnsMemo.get("a", "domain:x.example"); !ok {
		t.Error("answer lost across a reload that kept the profile")
	}

	sess.releaseTransaction()
	s.stop()
}
