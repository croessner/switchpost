package receive

import (
	"context"
	"net/netip"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

func TestDNSBLName(t *testing.T) {
	for a, want := range map[string]string{
		"192.0.2.99": "99.2.0.192.bl.test", "::ffff:192.0.2.99": "99.2.0.192.bl.test",
		"2001:db8:1:2:3:4:567:89ab": "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.bl.test",
	} {
		if got := dnsblName(netip.MustParseAddr(a), "bl.test"); got != want {
			t.Errorf("%s: %s", a, got)
		}
	}
}

// TestDNSBL: only an answer that is a listing refuses, a list's error
// answer or outage defers, and another list's listing wins over it.
func TestDNSBL(t *testing.T) {
	ip := netip.MustParseAddr
	d := &fakeDNS{
		addrs: map[string][]netip.Addr{
			"7.2.0.192.a.test": {ip("127.0.0.4")}, "7.2.0.192.b.test": {ip("127.0.1.2")},
			"8.2.0.192.a.test": {ip("127.255.255.254")}, "9.2.0.192.a.test": {ip("203.0.113.1")},
			"10.2.0.192.a.test": {ip("127.0.0.1")}, "11.2.0.192.b.test": {ip("127.0.0.2")},
		},
		fail: map[string]bool{"11.2.0.192.a.test": true, "12.2.0.192.a.test": true},
	}

	r, _ := testRules(t, nil)
	r.dns, r.dnsProfile = d, "p"

	for name, tc := range map[string]struct {
		client string
		rule   rcptRule
		want   string
	}{
		"listed":           {"192.0.2.7", rcptRule{zones: []string{"a.test"}}, actionListed},
		"not listed":       {"192.0.2.99", rcptRule{zones: []string{"a.test", "b.test"}}, "continue"},
		"other code":       {"192.0.2.7", rcptRule{zones: []string{"b.test"}, codes: prefixes([]string{"127.0.0.0/24"})}, "continue"},
		"wanted code":      {"192.0.2.7", rcptRule{zones: []string{"b.test"}, codes: prefixes([]string{"127.0.1.0/24"})}, actionListed},
		"query refused":    {"192.0.2.8", rcptRule{zones: []string{"a.test"}}, "error"},
		"foreign answer":   {"192.0.2.9", rcptRule{zones: []string{"a.test"}}, "error"},
		"lists everything": {"192.0.2.10", rcptRule{zones: []string{"a.test"}}, "error"},
		"outage and hit":   {"192.0.2.11", rcptRule{zones: []string{"a.test", "b.test"}}, actionListed},
		"outage":           {"192.0.2.12", rcptRule{zones: []string{"a.test"}}, "error"},
		"outage accepted":  {"192.0.2.12", rcptRule{zones: []string{"a.test"}, onError: "continue"}, "continue"},
		"no address":       {"", rcptRule{zones: []string{"a.test"}}, "continue"},
	} {
		var f sessionFacts
		if tc.client != "" {
			f.client = ip(tc.client)
		}

		if got := r.dnsblCheck(t.Context(), &tc.rule, f); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}

	// A session keeps a conclusive answer and asks a failed zone again.
	f := sessionFacts{client: ip("192.0.2.7"), dns: &dnsMemo{}}
	d.asked = 0

	for range 2 {
		r.dnsblCheck(t.Context(), &rcptRule{zones: []string{"a.test"}}, f)
	}

	if d.asked != 1 {
		t.Errorf("%d questions for one client", d.asked)
	}
}

// TestRecipientClasses: the class of a domain selects the reason and the
// destination role, all reasons look alike under generic disclosure, and an
// alias domain has no mailboxes.
func TestRecipientClasses(t *testing.T) {
	dir := func(class string) config.InboundDomain {
		return config.InboundDomain{Domain: class + ".test", Route: "r", RecipientsMap: "dir", Class: class}
	}

	alias := config.InboundDomain{Domain: "alias.test", Route: "r", Class: "virtual_alias"}

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{dir("local"), dir("relay"), {Domain: "vm.test", Route: "r", RecipientsMap: "dir", Class: "virtual_mailbox"}, alias}
		ic.Maps["dir"] = config.LookupMap{Type: "static", Entries: map[string][]string{"known@relay.test": {"x"}}}
		ic.RelayRules = []config.RelayRule{
			{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "defer"},
			{When: config.RelayCondition{Destinations: []string{"relay"}, CertVerified: true}, Action: "permit"},
		}
	})

	ctx := context.Background()

	for addr, want := range map[string]string{
		"x@local.test": keyUnknown, "x@relay.test": keyUnknownRelay, "x@vm.test": keyUnknownVirtual, "x@alias.test": keyUnknownAlias, "known@relay.test": "",
	} {
		rp, _ := r.directory(ctx, sessionFacts{}, addr)
		if got := unknownKey(rp); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}

	var replies []smtp.Reply

	for _, k := range unknownKeys {
		s := &session{p: &Policy{Rules: r, Disclosure: discloseGeneric}, listener: "mx"}
		replies = append(replies, s.rcptReply(k.reply, smtp.RcptTo{}))
	}

	for _, rp := range replies {
		if !sameReply(rp, replies[0]) || rp.Code != 550 {
			t.Errorf("generic replies differ: %+v and %+v", replies[0], rp)
		}
	}

	// The roles in the relay rules.
	for name, tc := range map[string]struct {
		domain string
		f      sessionFacts
		want   int
	}{
		"final":                     {"local.test", sessionFacts{}, 451},
		"relay without certificate": {"relay.test", sessionFacts{}, 550},
		"relay with certificate":    {"relay.test", sessionFacts{certVerified: true}, 0},
		"external":                  {"other.test", sessionFacts{certVerified: true}, 550},
	} {
		if _, rp, _ := r.relay(ctx, tc.f, r.staticServed(tc.domain).destination(), "x@"+tc.domain, false); rp.Code != tc.want && (tc.want != 451 || rp.Code/100 != 4) {
			t.Errorf("%s: %d, want %d", name, rp.Code, tc.want)
		}
	}
}

// TestRelayDefaultPermit: what no rule decides goes to the relay host.
func TestRelayDefaultPermit(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.RelayDefault = "permit"
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{ClientIPs: []string{"192.0.2.0/24"}}, Action: "reject"}}
	})

	if route, _, ok := r.relay(t.Context(), sessionFacts{client: netip.MustParseAddr("198.51.100.1")}, destExternal, "x@example.net", false); !ok || route != "smarthost" {
		t.Errorf("default: %q %v", route, ok)
	}

	if _, rp, ok := r.relay(t.Context(), sessionFacts{client: netip.MustParseAddr("192.0.2.1")}, destExternal, "x@example.net", false); ok || rp.Code != 550 {
		t.Errorf("a rule before it: %d %v", rp.Code, ok)
	}
}

// TestMessageKind: the end-of-message conditions see the kind of the
// message's own Content-Type and an external origin.
func TestMessageKind(t *testing.T) {
	const report = "Content-Type: multipart/report;\r\n report-type=delivery-status; boundary=x\r\n"

	for name, tc := range map[string]struct {
		when    config.StageCondition
		section string
		want    string
	}{
		"dsn":            {config.StageCondition{MessageKinds: []string{"dsn"}}, report, "reject"},
		"message":        {config.StageCondition{MessageKinds: []string{"dsn"}}, "Subject: x\r\n", "permit"},
		"other report":   {config.StageCondition{MessageKinds: []string{"dsn"}}, "Content-Type: multipart/report; report-type=feedback-report\r\n", "permit"},
		"external dsn":   {config.StageCondition{MessageKinds: []string{"dsn"}, Origins: []string{"external"}}, report, "reject"},
		"never a system": {config.StageCondition{Origins: []string{"system"}}, report, "permit"},
	} {
		tc.when.AcceptedRcptGT = -1

		r, _ := testRules(t, nil)
		st := compileStage("end_of_message", "permit", []config.StageRule{{Mode: "enforce", Action: "reject", When: tc.when}}, config.Instance{}, &lookups{maps: map[string]lookup.Map{}})

		var s headerScan

		s.write([]byte(tc.section + "\r\nbody\r\n"))

		if got := st.decide(t.Context(), r, stageFacts{kind: s.kind()}, extRequest{}).action; got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
