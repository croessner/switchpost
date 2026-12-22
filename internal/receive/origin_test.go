package receive

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/smtp"
)

// TestOriginsInJob: every accepted RCPT is an origin; two RCPTs to one
// mailbox share one recipient that keeps both origins; the postmaster
// fallback is its own generating rule (M3.2 WP-5).
func TestOriginsInJob(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"dir": {Type: "static", Entries: map[string][]string{
			"user@example.test": {"u-user"}, "admin@example.test": {"u-admin"},
		}}}
		ic.InboundDomains[0].RecipientsMap = "dir"
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<PostMaster@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if !ok || len(j.Env.Recipients) != 2 {
		t.Fatalf("job %+v", j.Env.Recipients)
	}

	user, pm := j.Env.Recipients[0], j.Env.Recipients[1]
	if len(user.Via) != 2 || user.Via[0].Origin != 0 || user.Via[1].Origin != 2 || user.Via[0].Address != "user@example.test" || user.Via[0].Rule != "" {
		t.Fatalf("merged recipient: %+v", user)
	}

	if pm.Original != "PostMaster@example.test" || pm.Effective != "admin@example.test" || pm.Route != "mailbox" ||
		len(pm.Via) != 1 || pm.Via[0].Origin != 1 || pm.Via[0].Rule != "postmaster" {
		t.Fatalf("postmaster fallback: %+v", pm)
	}
}

// TestLMTPRepliesPerRCPT: LMTP answers once per accepted RCPT, also when
// two RCPTs share one recipient (RFC 2033 §4.2).
func TestLMTPRepliesPerRCPT(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["lm"] = config.Listener{Protocol: "lmtp", Addresses: []string{"127.0.0.1"}, Port: 24, MaxConnections: 10}
	}, nil)

	c := dial(t, addrs["lm"])
	expect(t, c.cmd("LHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(content+"."), "250 ")
	expect(t, c.reply(), "250 ")
}

// TestAddRecipient: differing DSN parameters keep two RCPTs to one
// mailbox apart, because one outbound RCPT carries one ORCPT and NOTIFY.
func TestAddRecipient(t *testing.T) {
	s := &session{}
	r := cleanupwire.Recipient{Original: "a@example.test", Effective: "a@example.test", Route: "mailbox"}

	s.addRecipient(r, queuewire.Via{Origin: 0, Address: "a@example.test", Notify: "FAILURE"})
	s.addRecipient(r, queuewire.Via{Origin: 1, Address: "a@example.test", Notify: "FAILURE"})
	s.addRecipient(r, queuewire.Via{Origin: 2, Address: "a@example.test", Notify: "NEVER"})
	s.addRecipient(r, queuewire.Via{Origin: 3, Address: "a@example.test", Notify: "FAILURE", ORCPT: "rfc822;b@example.test"})

	if len(s.rcpts) != 3 || len(s.rcpts[0].Via) != 2 || s.origins != 4 {
		t.Fatalf("recipients: %+v", s.rcpts)
	}
}

// TestAddRecipientOriginalTo (M4.1 WP-3): on a route whose copies carry
// X-Original-To, two received addresses of one mailbox stay two
// recipients; one address with another domain case and other routes
// still merge, a local part in another case does not (RFC 5321 §2.4).
func TestAddRecipientOriginalTo(t *testing.T) {
	s := &session{p: &Policy{OriginalTo: map[string]bool{"mailbox": true}}}
	add := func(orig, route string, origin int) {
		s.addRecipient(cleanupwire.Recipient{Original: orig, Effective: "box@example.test", Route: route},
			queuewire.Via{Origin: origin, Address: orig, Notify: "FAILURE"})
	}

	add("a@example.test", "mailbox", 0)
	add("b@example.test", "mailbox", 1)
	add("a@EXAMPLE.test", "mailbox", 2)
	add("A@example.test", "mailbox", 5)
	add("a@example.test", "plain", 3)
	add("b@example.test", "plain", 4)

	if len(s.rcpts) != 4 || len(s.rcpts[0].Via) != 2 || len(s.rcpts[1].Via) != 1 || len(s.rcpts[2].Via) != 1 || len(s.rcpts[3].Via) != 2 {
		t.Fatalf("recipients: %+v", s.rcpts)
	}
}

// aliasPipeline serves example.test (mailboxes user, admin, anna) and
// other.test (mailbox ben), with the given aliases.
func aliasPipeline(t *testing.T, entries map[string][]string, mutate func(*config.Instance)) (string, *filestore.Store) {
	t.Helper()

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", Entries: map[string][]string{
				"user@example.test": {"u"}, "admin@example.test": {"u"}, "anna@example.test": {"u"}, "ben@other.test": {"u"},
			}},
			"aliases": {Type: "static", Entries: entries},
		}
		ic.InboundDomains = []config.InboundDomain{
			{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"},
			{Domain: "other.test", Route: "lmtp-b", RecipientsMap: "dir"},
		}
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}

		if mutate != nil {
			mutate(ic)
		}
	}, nil)

	return addrs["mx"], st
}

// TestAliasExpansion: an alias expands recursively into mailboxes at the
// served domains, each with its own route; a leaf also reached by
// another RCPT keeps both origins; a forward needs its domain listed
// (docs/addresses-and-provenance.md, acceptance 1-2 without DSN).
func TestAliasExpansion(t *testing.T) {
	addr, st := aliasPipeline(t, map[string][]string{
		"team@example.test": {"Crew@example.test", "ben@other.test"},
		"crew@example.test": {"user@example.test", "anna@example.test", "fwd@partner.test"},
	}, func(ic *config.Instance) {
		ic.AliasForwardDomains = []string{"partner.test"}
		ic.RoutingDefaults.RelayHost = "smarthost"
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Team@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

	want := map[string]string{"user@example.test": "mailbox", "anna@example.test": "mailbox", "fwd@partner.test": "smarthost", "ben@other.test": "lmtp-b"}
	if len(j.Env.Recipients) != len(want) {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	for _, r := range j.Env.Recipients {
		if want[r.Effective] != r.Route || r.Original != "Team@example.test" || r.Via[0].Rule != "alias" || r.Via[0].Origin != 0 {
			t.Fatalf("recipient %+v", r)
		}

		switch r.Effective {
		case "anna@example.test":
			if len(r.Via) != 2 || r.Via[1].Origin != 1 || r.Via[1].Rule != "" || len(r.Via[0].Path) != 1 || r.Via[0].Path[0] != "Crew@example.test" {
				t.Fatalf("shared leaf %+v", r.Via)
			}
		case "ben@other.test":
			if len(r.Via[0].Path) != 0 {
				t.Fatalf("direct target path %+v", r.Via)
			}
		}
	}
}

// TestAliasForwardAny: lookup.alias_forward_any forwards a target at
// any external domain through the relay host.
func TestAliasForwardAny(t *testing.T) {
	addr, _ := aliasPipeline(t, map[string][]string{"out@example.test": {"someone@elsewhere.test"}}, func(ic *config.Instance) {
		ic.AliasForwardAny = true
		ic.RoutingDefaults.RelayHost = "smarthost"
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<out@example.test>"), "250 ")
}

// TestAliasFailures: a loop, an exceeded limit, an external target
// outside the forwarding domains and a target without a mailbox defer
// the RCPT with 451 4.3.0; nothing is truncated or bounced.
func TestAliasFailures(t *testing.T) {
	fanout := make([]string, 11)
	for i := range fanout {
		fanout[i] = "user@example.test"
	}

	addr, _ := aliasPipeline(t, map[string][]string{
		"loop@example.test":    {"loop2@example.test"},
		"loop2@example.test":   {"user@example.test", "LOOP@example.test"},
		"deep@example.test":    {"d1@example.test"},
		"d1@example.test":      {"d2@example.test"},
		"d2@example.test":      {"d3@example.test"},
		"d3@example.test":      {"d4@example.test"},
		"d4@example.test":      {"user@example.test"},
		"wide@example.test":    fanout,
		"out@example.test":     {"someone@elsewhere.test"},
		"ghost@example.test":   {"nobody@example.test"},
		"diamond@example.test": {"loop3@example.test", "loop3@example.test"},
		"loop3@example.test":   {"user@example.test"},
	}, nil)

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

	for _, rcpt := range []string{"loop", "deep", "wide", "out", "ghost"} {
		expect(t, c.cmd("RCPT TO:<"+rcpt+"@example.test>"), "451 4.3.0")
	}

	// Two paths to one target are no loop.
	expect(t, c.cmd("RCPT TO:<diamond@example.test>"), "250 ")
	// An address that is neither alias nor mailbox stays unknown.
	expect(t, c.cmd("RCPT TO:<nobody@example.test>"), "550 5.0.0 Recipient unavailable")
}

// TestAliasSelfTarget: with lookup.alias_self_target: mailbox an alias
// that names itself delivers to its own mailbox and expands its other
// targets, also when reached with an extension; it needs its mailbox, and
// a target naming an alias further up stays a loop. With the default the
// self-reference is a loop.
func TestAliasSelfTarget(t *testing.T) {
	entries := map[string][]string{
		"anna@example.test":  {"Anna@example.test", "ben@other.test"},
		"ghost@example.test": {"ghost@example.test", "user@example.test"},
		"up@example.test":    {"mid@example.test"},
		"mid@example.test":   {"mid@example.test", "up@example.test"},
	}

	addr, st := aliasPipeline(t, entries, func(ic *config.Instance) {
		ic.AliasSelfTarget = "mailbox"
		ic.RecipientDelimiter = "+"
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<ghost@example.test>"), "451 4.3.0")
	expect(t, c.cmd("RCPT TO:<up@example.test>"), "451 4.3.0")
	expect(t, c.cmd("RCPT TO:<anna+news@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

	want := map[string]string{"Anna+news@example.test": "mailbox", "ben+news@other.test": "lmtp-b"}
	if len(j.Env.Recipients) != len(want) {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	for _, r := range j.Env.Recipients {
		if want[r.Effective] != r.Route || r.Via[0].Rule != "alias" {
			t.Fatalf("recipient %+v", r)
		}
	}

	addr, _ = aliasPipeline(t, entries, nil)

	c = dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "451 4.3.0")

	// The self target counts against the depth like any other: at depth
	// one, admin reaches its own mailbox only directly.
	addr, _ = aliasPipeline(t, map[string][]string{"desk@example.test": {"admin@example.test"}, "admin@example.test": {"admin@example.test"}}, func(ic *config.Instance) {
		ic.AliasSelfTarget = "mailbox"
		ic.AliasLimits.MaxDepth = 1
	})

	c = dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<admin@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<desk@example.test>"), "451 4.3.0")
}

// TestListMapAliasBudget: every member a list map asks counts against
// lookup.max_calls, so a list never multiplies the alias budget.
func TestListMapAliasBudget(t *testing.T) {
	for calls, want := range map[int64]string{3: "451 4.3.0", 8: "250 "} {
		addr, _ := aliasPipeline(t, map[string][]string{"other@example.test": {"anna@example.test"}}, func(ic *config.Instance) {
			ic.Maps["late"] = config.LookupMap{Type: "static", Entries: map[string][]string{"team@example.test": {"user@example.test"}}}
			ic.Maps["middle"] = config.LookupMap{Type: "static", Entries: map[string][]string{"nobody@example.test": {"anna@example.test"}}}
			ic.Maps["all"] = config.LookupMap{Type: "list", MapsRef: []string{"aliases", "middle", "late"}}
			ic.AliasMap = "all"
			ic.AliasLimits.MaxCalls = calls
		})

		c := dial(t, addr)
		expect(t, c.cmd("EHLO client.example.test"), "250 ")
		expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

		if got := c.cmd("RCPT TO:<team@example.test>"); !strings.HasPrefix(got, want) {
			t.Errorf("max_calls %d: %q, want %q", calls, got, want)
		}
	}
}

// TestMergeBounds: a recipient stops merging at MaxVias or its size
// budget; the next origin opens a second entry for the same mailbox and
// every batch still fits.
func TestMergeBounds(t *testing.T) {
	s := &session{}
	r := cleanupwire.Recipient{Original: "a@example.test", Effective: "a@example.test", Route: "mailbox"}

	for i := range queuewire.MaxVias + 1 {
		s.addRecipient(r, queuewire.Via{Origin: i, Address: "a@example.test"})
	}

	if len(s.rcpts) != 2 || len(s.rcpts[0].Via) != queuewire.MaxVias || !queuewire.ValidVias(s.rcpts[0].Via) {
		t.Fatalf("count bound: %d recipients", len(s.rcpts))
	}

	long := make([]string, queuewire.MaxPath)
	for i := range long {
		long[i] = strings.Repeat("p", 240) + "@example.test"
	}

	s = &session{p: &Policy{}}
	for range 20 {
		s.addLeaves(smtp.RcptTo{}, "x@example.test", "x@example.test", []leaf{{address: "a@example.test", route: "mailbox", path: append([]string{"x@example.test"}, long...)}})
	}

	if len(s.rcpts) < 2 {
		t.Fatalf("size bound: %d recipients", len(s.rcpts))
	}

	if _, err := ipc.Batch(s.rcpts, cleanupwire.MaxRecipientsPerFrame); err != nil {
		t.Fatalf("batch: %v", err)
	}

	vias := make([][]queuewire.Via, len(s.rcpts))
	for i, r := range s.rcpts {
		vias[i] = r.Via
	}

	if !queuewire.ConsistentOrigins(vias) {
		t.Fatal("split origins inconsistent")
	}
}

// TestAliasBounds: a chain at the largest max_depth publishes with a
// path the wire accepts; leaves past max_final_recipients get
// 452 4.5.3 at RCPT and leave the transaction unchanged (E2); case
// variants of one mailbox are one leaf (E4).
func TestAliasBounds(t *testing.T) {
	entries := map[string][]string{
		"wide@example.test": {"user@example.test", "anna@example.test", "admin@example.test"},
		"case@example.test": {"Anna@example.test", "anna@example.test"},
	}

	prev := "user@example.test"

	for i := 15; i >= 0; i-- {
		name := "c" + strconv.Itoa(i) + "@example.test"
		entries[name] = []string{prev}
		prev = name
	}

	addr, st := aliasPipeline(t, entries, func(ic *config.Instance) {
		ic.AliasLimits.MaxDepth = 16
		ic.MaxFinalRecipient = 2
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<wide@example.test>"), "452 4.5.3")
	expect(t, c.cmd("RCPT TO:<c0@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<case@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if len(j.Env.Recipients) != 2 || len(j.Env.Recipients[0].Via[0].Path) != 15 || j.Env.Recipients[1].Effective != "Anna@example.test" ||
		j.Env.Recipients[0].Via[0].Origin != 0 || j.Env.Recipients[1].Via[0].Origin != 1 {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}
}

// TestOriginalTo: only routes with smtp.x_original_to keep received
// addresses apart.
func TestOriginalTo(t *testing.T) {
	got := originalTo(map[string]config.Route{
		"o": {DeliveryHeaders: config.DeliveryHeaders{XOriginalTo: true}}, "d": {DeliveryHeaders: config.DeliveryHeaders{DeliveredTo: true}}, "plain": {},
	})

	if !got["o"] || got["d"] || got["plain"] {
		t.Fatalf("original-to routes %v", got)
	}
}

// TestAliasOriginalTo (M4.1 WP-3, ARCHITECTURE "Isolated copies"): two
// aliases of one mailbox give one recipient, and two when its route
// writes X-Original-To, each with its own received address.
func TestAliasOriginalTo(t *testing.T) {
	for _, split := range []bool{false, true} {
		addrs, st := pipelineOpts(t, func(ic *config.Instance) {
			ic.Maps = map[string]config.LookupMap{
				"dir":     {Type: "static", Entries: map[string][]string{"anna@example.test": {"u"}}},
				"aliases": {Type: "static", Entries: map[string][]string{"team@example.test": {"anna@example.test"}, "crew@example.test": {"anna@example.test"}}},
			}
			ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"}}
			ic.AliasMap = "aliases"
			ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
		}, func(o *RoleOptions) {
			o.Routes = map[string]config.Route{"mailbox": {DeliveryHeaders: config.DeliveryHeaders{XOriginalTo: split}}}
		})

		c := dial(t, addrs["mx"])
		expect(t, c.cmd("EHLO client.example.test"), "250 ")
		expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<team@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<crew@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		got := c.cmd(content + ".")
		expect(t, got, "250 2.0.0 Queued as ")

		j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

		want := 1
		if split {
			want = 2
		}

		if len(j.Env.Recipients) != want || (split && j.Env.Recipients[0].Original == j.Env.Recipients[1].Original) {
			t.Fatalf("split %v: recipients %+v", split, j.Env.Recipients)
		}
	}
}

// TestAliasPatterns: a regexp alias map tries its patterns in order and
// substitutes submatches; the directory still confirms each target.
func TestAliasPatterns(t *testing.T) {
	addr, st := aliasPipeline(t, nil, func(ic *config.Instance) {
		ic.Maps["aliases"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^(postmaster|abuse)@example\.test$`, Values: []string{"user@example.test"}},
			{Expr: `^box-([a-z]+)@example\.test$`, Values: []string{"$1@example.test"}},
			{Expr: `^abuse@`, Values: []string{"ben@other.test"}},
			{Expr: `^dup@example\.test$`, Values: []string{"$0@partner.test"}},
		}}
		ic.AliasForwardDomains = []string{"partner.test"}
		ic.RoutingDefaults.RelayHost = "smarthost"
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Abuse@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<box-anna@example.test>"), "250 ")
	// A target the directory does not know is a broken mapping.
	expect(t, c.cmd("RCPT TO:<box-nobody@example.test>"), "451 4.3.0")
	// A substitution that is no mailbox is a contract error.
	expect(t, c.cmd("RCPT TO:<dup@example.test>"), "451 4.3.0")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

	var eff []string
	for _, r := range j.Env.Recipients {
		eff = append(eff, r.Effective)
	}

	slices.Sort(eff)

	if !slices.Equal(eff, []string{"anna@example.test", "user@example.test"}) {
		t.Fatalf("recipients: %q", eff)
	}
}

// TestDirectoryPatternEmpty: a regexp recipients map whose substitution
// is empty defers the recipient, never accepts it.
func TestDirectoryPatternEmpty(t *testing.T) {
	addr, _ := aliasPipeline(t, map[string][]string{"team@example.test": {"anna@example.test"}}, func(ic *config.Instance) {
		ic.Maps["dir"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^(x-)?(anna|user)@example\.test$`, Values: []string{"$1"}},
		}}
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x-user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "451 4.3.0")
	expect(t, c.cmd("RCPT TO:<carla@example.test>"), "550 5.0.0")
}

// TestRecipientDelimiter (Postfix recipient_delimiter): with
// lookup.recipient_delimiter the directory and the alias map are asked
// for the address without its extension when the full one misses; the
// extension stays on the mailbox and passes on to an alias's targets.
// Without the setting, or for a full-address hit, nothing is split.
func TestRecipientDelimiter(t *testing.T) {
	entries := map[string][]string{
		"team@example.test":     {"user@example.test", "ben@other.test"},
		"team+ops@example.test": {"admin@example.test"},
	}

	addr, st := aliasPipeline(t, entries, func(ic *config.Instance) { ic.RecipientDelimiter = "+-" })

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna+news@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna-x+y@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<team+dev@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<team+ops@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<nobody+x@example.test>"), "550 ")
	expect(t, c.cmd("RCPT TO:<+anna@example.test>"), "550 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

	var eff []string
	for _, r := range j.Env.Recipients {
		eff = append(eff, r.Effective)
	}

	slices.Sort(eff)

	if want := []string{"admin@example.test", "anna+news@example.test", "anna-x+y@example.test", "ben+dev@other.test", "user+dev@example.test"}; !slices.Equal(eff, want) {
		t.Errorf("recipients %v, want %v", eff, want)
	}

	plain, _ := aliasPipeline(t, entries, nil)
	c = dial(t, plain)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna+news@example.test>"), "550 ")
}

// TestExtension: the split itself; a leading delimiter and a quoted
// local part are never split, and a quoted target keeps its form.
func TestExtension(t *testing.T) {
	r := &rules{delimiters: "+"}

	for in, want := range map[string][2]string{
		"anna+news@example.test": {"anna@example.test", "+news"},
		"anna@example.test":      {"", ""},
		"+anna@example.test":     {"", ""},
		`"anna+x"@example.test`:  {"", ""},
		"a+b+c@example.test":     {"a@example.test", "+b+c"},
		"anna@sub+x.example":     {"", ""},
	} {
		base, ext, ok := r.extension(in)
		if base != want[0] || ext != want[1] || ok != (want[0] != "") {
			t.Errorf("%s: %q %q %v", in, base, ext, ok)
		}
	}

	if _, _, ok := (&rules{}).extension("anna+news@example.test"); ok {
		t.Error("split without a delimiter")
	}

	if got := withExtension([]string{"ben@other.test", `"b c"@other.test`}, "+x"); !slices.Equal(got, []string{"ben+x@other.test", `"b c"@other.test`}) {
		t.Errorf("targets %q", got)
	}
}

// listMap answers every key with one fixed list of values.
type listMap []string

func (m listMap) Lookup(_ context.Context, key string) lookup.Result {
	if strings.Contains(key, "+") {
		return lookup.Result{Kind: lookup.Miss}
	}

	return lookup.Result{Kind: lookup.Hit, List: m}
}

// TestExtensionTargets: a target the map got wrong defers even when the
// extension would repair it, and a list over the direct-target limit is
// refused before any target is extended.
func TestExtensionTargets(t *testing.T) {
	r := &rules{delimiters: "+", log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	limits := config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 2, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(time.Second)}

	for name, tc := range map[string]struct {
		targets []string
		ok      bool
	}{
		"valid":    {[]string{"user@example.test"}, true},
		"repaired": {[]string{"user.@example.test"}, false},
		"too many": {[]string{"a@example.test", "b@example.test", "c@example.test"}, false},
		// Valid alone, too long with the extension (RFC 5321 §4.5.3.1.1).
		"overlong": {[]string{strings.Repeat("u", 62) + "@example.test"}, false},
	} {
		x := &expansion{r: r, a: &aliases{name: "aliases", m: listMap(tc.targets), limits: limits}, deadline: time.Now().Add(time.Second)}

		got, err := x.lookupAlias(context.Background(), "team+news@example.test")
		if (err == nil) != tc.ok || tc.ok && !slices.Equal(got, []string{"user+news@example.test"}) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// TestListMaps: list maps (M5.3) serve as recipients, alias and access
// maps; members answer in order, a miss asks the next member, and every
// member is normalized for its consumer.
func TestListMaps(t *testing.T) {
	addr, st := aliasPipeline(t, map[string][]string{"team@example.test": {"user@example.test"}}, func(ic *config.Instance) {
		ic.Maps["relay"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^dsn-relay(\+[^@]*)?@example\.test$`, Values: []string{"relay"}}}}
		ic.Maps["rcpts"] = config.LookupMap{Type: "list", MapsRef: []string{"dir", "relay"}}
		ic.Maps["trap"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^ghost@example\.test$`, Values: []string{"anna@example.test"}}}}
		ic.Maps["allaliases"] = config.LookupMap{Type: "list", MapsRef: []string{"aliases", "trap"}}
		ic.Maps["blocked"] = config.LookupMap{Type: "static", Entries: map[string][]string{"user@EXAMPLE.test": {"REJECT"}}}
		ic.Maps["roles"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^(?i)admin@`, Values: []string{"REJECT"}}}}
		ic.Maps["access"] = config.LookupMap{Type: "list", MapsRef: []string{"blocked", "roles"}}
		ic.InboundDomains[0].RecipientsMap = "rcpts"
		ic.AliasMap = "allaliases"
		ic.RcptRules = []config.RcptRule{{ID: "access", Mode: "enforce", Use: "access_map", MapRef: "access"}}
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "550 5.7.1")   // first access member
	expect(t, c.cmd("RCPT TO:<Admin@example.test>"), "550 5.7.1")  // second access member
	expect(t, c.cmd("RCPT TO:<dsn-relay+x@example.test>"), "250 ") // second recipients member
	expect(t, c.cmd("RCPT TO:<team@example.test>"), "250 ")        // first alias member
	expect(t, c.cmd("RCPT TO:<ghost@example.test>"), "250 ")       // second alias member
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

	want := map[string]bool{"dsn-relay+x@example.test": true, "user@example.test": true, "anna@example.test": true}
	if len(j.Env.Recipients) != len(want) {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	for _, r := range j.Env.Recipients {
		if !want[r.Effective] {
			t.Fatalf("recipient %+v", r)
		}
	}
}

// TestUnlistedSender: unlisted_sender (M5.3) accepts a sender at a served
// domain that is an alias or a recipient, also by its base address, and
// any sender elsewhere, the null sender and one at a served domain
// without a directory; it rejects one listed in neither map and defers
// when a map fails.
func TestUnlistedSender(t *testing.T) {
	// The empty alias value would defer, but a sender at another domain
	// is never looked up.
	addr, _ := aliasPipeline(t, map[string][]string{"team@example.test": {"user@example.test"}}, func(ic *config.Instance) {
		ic.Maps["odd"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^(x)?odd@remote\.test$`, Values: []string{"$1"}},
			{Expr: `^(x)?anyone@open\.test$`, Values: []string{"$1"}},
			{Expr: `^weird@example\.test$`, Values: []string{"not-an-address"}},
		}}
		ic.Maps["all"] = config.LookupMap{Type: "list", MapsRef: []string{"aliases", "odd"}}
		ic.AliasMap = "all"
		ic.Maps["broken"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^(x)?broken@flaky\.test$`, Values: []string{"$1"}}}}
		ic.InboundDomains = append(ic.InboundDomains,
			config.InboundDomain{Domain: "open.test", Route: "mailbox"},
			config.InboundDomain{Domain: "flaky.test", Route: "mailbox", RecipientsMap: "broken"},
			config.InboundDomain{DomainMap: "domains", Route: "mailbox", RecipientsMap: "dir"})
		ic.Maps["domains"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^dyn\.test$`, Values: []string{"OK"}},
			{Expr: `^(x)?gone\.test$`, Values: []string{"$1"}},
		}}
		ic.RecipientDelimiter = "+"
		ic.MailFromRules = []config.MailFromRule{{ID: "listed", Mode: "enforce", Use: "unlisted_sender"}}
	})

	for sender, want := range map[string]string{
		"":                      "250 ",
		"user@example.test":     "250 ",
		"User+tag@Example.TEST": "250 ",
		"team@example.test":     "250 ",
		"team+x@example.test":   "250 ",
		"stranger@remote.test":  "250 ",
		"odd@remote.test":       "250 ",
		"anyone@open.test":      "250 ",
		"ghost@example.test":    "553 5.7.1",
		"weird@example.test":    "451 4.7.1",
		"ghost+x@other.test":    "553 5.7.1",
		"broken@flaky.test":     "451 4.7.1",
		"nobody@flaky.test":     "553 5.7.1",
		"nobody@dyn.test":       "553 5.7.1",
		"someone@gone.test":     "451 4.7.1",
	} {
		c := dial(t, addr)
		expect(t, c.cmd("EHLO client.example.test"), "250 ")

		if got := c.cmd("MAIL FROM:<" + sender + ">"); !strings.HasPrefix(got, want) {
			t.Errorf("%q: %q, want %q", sender, got, want)
		}

		expect(t, c.cmd("QUIT"), "221 ")
		_ = c.c.Close()
	}
}

// TestDomainMap: an inbound domain entry with smtpd.domain_map_ref (M5.3)
// serves every domain its map answers, with its route and directory, for
// RCPT and for alias targets; a miss is no served domain and a failed
// lookup defers.
func TestDomainMap(t *testing.T) {
	addr, st := aliasPipeline(t, map[string][]string{"team@example.test": {"ben@other.test"}, "bad@example.test": {"x@broken.test"}}, func(ic *config.Instance) {
		// Forwarding is open, so only the failed lookup defers bad@.
		ic.AliasForwardAny, ic.RoutingDefaults.RelayHost = true, "smarthost"
		ic.Maps["domains"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^other\.test$`, Values: []string{"OK"}},
			{Expr: `^(x)?broken\.test$`, Values: []string{"$1"}},
		}}
		ic.InboundDomains = []config.InboundDomain{
			{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"},
			{DomainMap: "domains", Route: "lmtp-b", RecipientsMap: "dir"},
		}
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<nobody@other.test>"), "550 5.0.0 Recipient unavailable")
	expect(t, c.cmd("RCPT TO:<someone@elsewhere.test>"), "5")
	expect(t, c.cmd("RCPT TO:<someone@broken.test>"), "451 ")
	expect(t, c.cmd("RCPT TO:<bad@example.test>"), "451 4.3.0")
	expect(t, c.cmd("RCPT TO:<ben@other.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<team@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if len(j.Env.Recipients) != 1 || j.Env.Recipients[0].Effective != "ben@other.test" || j.Env.Recipients[0].Route != "lmtp-b" || len(j.Env.Recipients[0].Via) != 2 {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}
}

// TestAliasItems: a dynamic alias value drops spaces and tabs around each
// comma-separated target, as Postfix reads a virtual alias result; a
// static list stays as configured, and an empty element stays invalid.
func TestAliasItems(t *testing.T) {
	for _, tc := range []struct {
		res  lookup.Result
		want string
		ok   bool
	}{
		{lookup.Result{Kind: lookup.Hit, Value: []byte("a@x.test, b@y.test")}, "a@x.test|b@y.test", true},
		{lookup.Result{Kind: lookup.Hit, Value: []byte("a@x.test,\tb@y.test ")}, "a@x.test|b@y.test", true},
		{lookup.Result{Kind: lookup.Hit, Value: []byte("a@x.test")}, "a@x.test", true},
		{lookup.Result{Kind: lookup.Hit, Value: []byte("a@x.test, ")}, "a@x.test|", false},
		{lookup.Result{Kind: lookup.Hit, List: []string{" a@x.test"}}, " a@x.test", false},
	} {
		got := aliasItems(tc.res)
		if strings.Join(got, "|") != tc.want || validAliasTargets(got) != tc.ok {
			t.Errorf("%q %q: got %q valid %v", tc.res.Value, tc.res.List, got, validAliasTargets(got))
		}
	}
}

// TestMapKinds (M10.5): sender logins and account access from list maps with
// a regexp member, copies from a list, and internationalized keys met by the
// U-label and the A-label of a sender.
func TestMapKinds(t *testing.T) {
	static := func(entries map[string][]string) config.LookupMap {
		return config.LookupMap{Type: "static", Entries: entries}
	}
	pattern := func(expr, value string) config.LookupMap {
		return config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: expr, Values: []string{value}}}}
	}

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"known": static(map[string][]string{"Jörg@bücher.test": {"u1"}, "a@example.test": {"u2"}}), "own": pattern(`^(u[0-9])@example\.test$`, "$1"),
			"logins": {Type: "list", MapsRef: []string{"known", "own"}},
			"copies": {Type: "list", MapsRef: []string{"none", "copy"}}, "none": static(map[string][]string{}), "copy": pattern(`^@bücher|^@xn--bcher-kva\.test$`, "copy@example.test"),
		}
		ic.MailFromRules = []config.MailFromRule{{ID: "login", Mode: "enforce", Use: "sender_login", MapRef: "logins"}}
		ic.BccRules = []config.BccRule{{ID: "c", Source: "sender", MapRef: "copies", AllowedDomains: []string{"example.test"}, Route: "mailbox"}}
	})
	f := sessionFacts{account: "u1", prepend: &prependSet{log: r.log}}

	for sender, want := range map[string]int{
		"jörg@BÜCHER.test": 0, "jörg@xn--bcher-kva.test": 0, "u1@example.test": 0, "u2@example.test": 553, "a@example.test": 553, "x@other.test": 553,
	} {
		if rp := r.mail(t.Context(), f, sender, nil); rp.Code != want {
			t.Errorf("%s: %+v, want %d", sender, rp, want)
		}
	}

	if got, ok := r.copyTarget(t.Context(), r.bcc[0], "x@bücher.test"); !ok || got != "copy@example.test" {
		t.Errorf("copy target %q %t", got, ok)
	}
}
