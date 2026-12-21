package receive

import (
	"context"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
)

// TestCanonicalRewrite: the class map before the common map, full
// mailbox before @domain, domain-only results keep the local part, no
// recursion, and a list or invalid value defers.
func TestCanonicalRewrite(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["rcpt-names"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"Old.Name@Example.test": {"new.name@example.test"},
			"@legacy.test":          {"@example.test"},
		}}
		ic.Maps["common"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"old.name@example.test": {"never@example.test"},
			"chain@example.test":    {"Old.Name@example.test"},
			"@legacy.test":          {"@never.test"},
		}}
		ic.CanonicalClasses = []string{"envelope_recipient"}
		ic.CanonicalRcptMap, ic.CanonicalMap = "rcpt-names", "common"
	})

	for in, want := range map[string]string{
		"Old.Name@EXAMPLE.test": "new.name@example.test", // domain folded, local part exact
		"old.name@example.test": "never@example.test",    // a case variant misses the class map
		"Kim+tag@Legacy.TEST":   "Kim+tag@example.test",  // @domain keeps the local part
		"chain@example.test":    "Old.Name@example.test", // never rewritten again
		"other@example.test":    "other@example.test",
	} {
		if got, ok := r.canonicalRecipient(context.Background(), in); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}

	if got, ok := r.canonicalSender(context.Background(), "Old.Name@example.test"); !ok || got != "Old.Name@example.test" {
		t.Errorf("sender class not selected: %q", got)
	}

	path := socketmapPeer(t, map[string]string{
		"names a@example.test": netstring("OK x@example.test,y@example.test"),
		"names b@example.test": netstring("OK not-an-address"),
	})

	bad, _ := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.Maps["dyn"] = config.LookupMap{ConnectionRef: "maps", Name: "names", Service: "map"}
		ic.CanonicalClasses = []string{"envelope_sender"}
		ic.CanonicalMap = "dyn"
	})

	for _, in := range []string{"a@example.test", "b@example.test", "c@example.test"} {
		if _, ok := bad.canonicalSender(context.Background(), in); ok {
			t.Errorf("%s: list, invalid value or outage accepted", in)
		}
	}
}

// TestCanonicalSession: through a real pipeline the job keeps the
// received recipient as Original and the canonical one as Effective with
// rule canonical, routed by the canonical domain; a canonical result at an
// unserved domain still needs relay permission; RCPT rules see the
// received address; the canonical sender goes into Sender while From stays
// the report target, and send-as rights hold for both forms.
func TestCanonicalSession(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"names": {Type: "static", Entries: map[string][]string{
				"@legacy.test":        {"@example.test"},
				"out@example.test":    {"someone@elsewhere.test"},
				"anna@example.test":   {"Anna.Smith@other.test"},
				"blocked@legacy.test": {"fine@example.test"},
			}},
		}
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}, {Domain: "legacy.test", Route: "old"}, {Domain: "other.test", Route: "lmtp-b"}}
		ic.CanonicalClasses = []string{"envelope_sender", "envelope_recipient"}
		ic.CanonicalMap = "names"
		ic.RcptRules = []config.RcptRule{{ID: "block", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"other.test"}}, Action: "reject"}}
		ic.MailFromRules = []config.MailFromRule{{ID: "no-other", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"other.test"}}, Action: "reject"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	// The canonical sender is refused although the received one is not.
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "553 5.7.1")
	expect(t, c.cmd("MAIL FROM:<kim@legacy.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Kim@Legacy.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<out@example.test>"), "550 5.7.1") // no relay for the canonical destination
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")     // the rule for other.test sees the received address
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if j.Env.From != "kim@legacy.test" || j.Env.Sender != "kim@example.test" {
		t.Fatalf("sender: from %q sender %q", j.Env.From, j.Env.Sender)
	}

	r := j.Env.Recipients[0]
	if len(j.Env.Recipients) != 2 || j.Env.Recipients[1].Effective != "Anna.Smith@other.test" || j.Env.Recipients[1].Route != "lmtp-b" || r.Original != "Kim@Legacy.test" || r.Effective != "Kim@example.test" || r.Route != "mailbox" ||
		len(r.Via) != 1 || r.Via[0].Rule != "canonical" || r.Via[0].Address != "Kim@Legacy.test" {
		t.Fatalf("recipient %+v", j.Env.Recipients)
	}
}

// TestCanonicalEdges: a joined @domain result longer than an address
// defers; a domain-case-only result is no rewrite (J2); the
// null sender stays null; canonical then alias puts the canonical address
// first in the path; an observed rule logs both sender forms (J4).
func TestCanonicalEdges(t *testing.T) {
	long := strings.Repeat("l", 64) + "." + strings.Repeat("m", 30)

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["names"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"@long.test":       {"@" + strings.Repeat("d", 60) + "." + strings.Repeat("e", 60) + "." + strings.Repeat("f", 60) + ".test"},
			"kim@example.test": {"kim@EXAMPLE.test"},
			"@legacy.test":     {"@example.test"},
		}}
		ic.CanonicalClasses = []string{"envelope_sender", "envelope_recipient"}
		ic.CanonicalMap = "names"
		ic.MailFromRules = []config.MailFromRule{{ID: "watch", Mode: "observe", When: config.MailCondition{Ingress: []string{"smtp"}}, Action: "reject"}}
	})

	if _, ok := r.canonicalRecipient(context.Background(), long+"@long.test"); ok {
		t.Error("overlong result accepted")
	}

	if got, ok := r.canonicalSender(context.Background(), ""); !ok || got != "" {
		t.Errorf("null sender: %q %v", got, ok)
	}

	if got, _ := r.canonicalRecipient(context.Background(), "kim@example.test"); !sameAddress(got, "kim@example.test") {
		t.Errorf("case-only result: %q", got)
	}

	addr, st := aliasPipeline(t, map[string][]string{"team@example.test": {"user@example.test"}}, func(ic *config.Instance) {
		ic.Maps["names"] = config.LookupMap{Type: "static", Entries: map[string][]string{"@legacy.test": {"@example.test"}, "kim@example.test": {"kim@EXAMPLE.test"}}}
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "legacy.test", Route: "old"})
		ic.CanonicalClasses = []string{"envelope_sender", "envelope_recipient"}
		ic.CanonicalMap = "names"
		ic.MailFromRules = []config.MailFromRule{{ID: "watch", Mode: "observe", When: config.MailCondition{Ingress: []string{"smtp"}}, Action: "reject"}}
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<kim@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<team@legacy.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if j.Env.Sender != "" {
		t.Errorf("case-only sender stored: %q", j.Env.Sender)
	}

	v := j.Env.Recipients[0].Via[0]
	if j.Env.Recipients[0].Effective != "user@example.test" || v.Rule != "alias" || v.Address != "team@legacy.test" || len(v.Path) != 1 || v.Path[0] != "team@example.test" {
		t.Fatalf("canonical then alias: %+v", j.Env.Recipients[0])
	}
}

// TestCanonicalObserveForms: an observed MAIL rule logs both sender forms.
func TestCanonicalObserveForms(t *testing.T) {
	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Maps["names"] = config.LookupMap{Type: "static", Entries: map[string][]string{"@legacy.test": {"@example.test"}}}
		ic.CanonicalClasses = []string{"envelope_sender"}
		ic.CanonicalMap = "names"
		ic.MailFromRules = []config.MailFromRule{{ID: "watch", Mode: "observe", When: config.MailCondition{Ingress: []string{"smtp"}}, Action: "reject"}}
	})

	f := sessionFacts{listener: "mx", ingress: "smtp"}
	_ = r.mail(context.Background(), f, "kim@legacy.test", nil)
	f.form = "canonical"
	_ = r.mail(context.Background(), f, "kim@example.test", nil)

	if !strings.Contains(logs.String(), "form=original") || !strings.Contains(logs.String(), "form=canonical") {
		t.Fatalf("forms not logged:\n%s", logs)
	}
}
