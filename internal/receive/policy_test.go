package receive

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/testlog"
)

func testRules(t *testing.T, mutate func(*config.Instance)) (*rules, *testlog.Buffer) {
	t.Helper()

	ic := config.Instance{
		RoutingDefaults: config.RoutingDefaults{RelayHost: "smarthost"},
		RelayRules: []config.RelayRule{
			{When: config.RelayCondition{Listeners: []string{"mx"}, Destinations: []string{"final"}}, Action: "permit"},
			{When: config.RelayCondition{ClientIPs: []string{"192.0.2.0/24"}}, Action: "defer"},
			{When: config.RelayCondition{Authenticated: true}, Action: "permit"},
		},
		MailFromDefault: "permit",
		MailFromRules: []config.MailFromRule{
			{ID: "watch-null", Mode: "observe", When: config.MailCondition{Ingress: []string{"smtp"}, SenderIsNull: true}, Action: "reject"},
			{ID: "blocked", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"Blocked.example"}}, Action: "reject"},
			{ID: "exact", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"Bad@Example.test"}}, Action: "reject"},
			{ID: "logins", Mode: "enforce", When: config.MailCondition{Ingress: []string{"submission"}}, Use: "sender_login", MapRef: "logins"},
		},
		Maps: map[string]config.LookupMap{"logins": {Type: "static", Entries: map[string][]string{
			"Sales@Example.test": {"u-anna", "u-ben"}, "anna@example.test": {"u-anna"},
		}}},
	}
	if mutate != nil {
		mutate(&ic)
	}

	var logs testlog.Buffer

	lk, err := openLookups("mx", ic, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(lk.close)

	return compileRules(ic, lk, slog.New(slog.NewTextHandler(&logs, nil))), &logs
}

// TestRelayRules: the first matching rule decides; no match rejects; a
// permitted external recipient takes the relay host's route (WP-4).
func TestRelayRules(t *testing.T) {
	r, _ := testRules(t, nil)
	lan, other := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.1")

	for name, tc := range map[string]struct {
		f     sessionFacts
		final bool
		route string
		code  int
	}{
		"final on mx":                   {sessionFacts{listener: "mx", client: other}, true, "", 0},
		"external on mx":                {sessionFacts{listener: "mx", client: other}, false, "", 550},
		"deferred network":              {sessionFacts{listener: "s587", client: lan, account: "u-anna"}, false, "", 451},
		"authenticated external":        {sessionFacts{listener: "s587", client: other, account: "u-anna"}, false, "smarthost", 0},
		"authenticated final":           {sessionFacts{listener: "s587", client: other, account: "u-anna"}, true, "", 0},
		"unauthenticated on submission": {sessionFacts{listener: "s587", client: other}, true, "", 550},
	} {
		dest := map[bool]string{true: destFinal, false: destExternal}

		route, rp, ok := r.relay(context.Background(), tc.f, dest[tc.final], "x@example.net", false)
		if route != tc.route || rp.Code != tc.code || ok != (tc.code == 0) {
			t.Errorf("%s: route %q reply %d ok %v", name, route, rp.Code, ok)
		}
	}

	noHost, _ := testRules(t, func(ic *config.Instance) { ic.RoutingDefaults.RelayHost = "" })
	if _, rp, ok := noHost.relay(context.Background(), sessionFacts{account: "u-anna", client: other}, destExternal, "x@example.net", false); ok || rp.Code != 451 {
		t.Fatalf("external without relay host: %d %v", rp.Code, ok)
	}
}

// TestMailRules: observe only logs; enforce decides; sender_login needs a
// positive mapping and defers without an account, even when the list
// default is permit (ARCHITECTURE "Optional sender authorization").
func TestMailRules(t *testing.T) {
	r, logs := testRules(t, nil)
	sub := func(account string) sessionFacts {
		return sessionFacts{listener: "s587", ingress: "submission", account: account}
	}

	for name, tc := range map[string]struct {
		f      sessionFacts
		sender string
		code   int
	}{
		"observed null sender":       {sessionFacts{listener: "mx", ingress: "smtp"}, "", 0},
		"blocked domain":             {sessionFacts{listener: "mx", ingress: "smtp"}, "x@blocked.example", 553},
		"own address":                {sub("u-anna"), "anna@example.test", 0},
		"shared address, case":       {sub("u-ben"), "SALES@example.TEST", 0},
		"foreign address":            {sub("u-ben"), "anna@example.test", 553},
		"unknown address":            {sub("u-anna"), "nobody@example.test", 553},
		"null sender on submission":  {sub("u-anna"), "", 553},
		"no account":                 {sub(""), "anna@example.test", 451},
		"mx skips the login check":   {sessionFacts{listener: "mx", ingress: "smtp"}, "anna@example.test", 0},
		"blocked before login check": {sub("u-anna"), "x@blocked.example", 553},
		"exact local part":           {sessionFacts{listener: "mx", ingress: "smtp"}, "Bad@example.TEST", 553},
		"other local part case":      {sessionFacts{listener: "mx", ingress: "smtp"}, "bad@example.test", 0},
	} {
		if rp := r.mail(context.Background(), tc.f, tc.sender, nil); rp.Code != tc.code {
			t.Errorf("%s: %d", name, rp.Code)
		}
	}

	if !strings.Contains(logs.String(), "rule=watch-null") || !strings.Contains(logs.String(), "intended=reject") {
		t.Fatalf("observation not logged: %s", logs)
	}

	// A permit before the login check does not skip it.
	early, _ := testRules(t, func(ic *config.Instance) {
		ic.MailFromRules = append([]config.MailFromRule{{ID: "ours", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"example.test"}}, Action: "permit"}}, ic.MailFromRules...)
	})
	if rp := early.mail(context.Background(), sub("u-ben"), "anna@example.test", nil); rp.Code != 553 {
		t.Fatalf("permit skipped the login check: %d", rp.Code)
	}

	if rp := early.mail(context.Background(), sub("u-anna"), "anna@example.test", nil); rp.Code != 0 {
		t.Fatalf("permit with a valid login: %d", rp.Code)
	}

	// An observed login check behind a permit logs its would-be result.
	watched, wlogs := testRules(t, func(ic *config.Instance) {
		ic.MailFromRules = append([]config.MailFromRule{{ID: "ours", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"example.test"}}, Action: "permit"}}, ic.MailFromRules...)
		ic.MailFromRules[len(ic.MailFromRules)-1].Mode = "observe"
	})
	if rp := watched.mail(context.Background(), sub("u-ben"), "anna@example.test", nil); rp.Code != 0 || !strings.Contains(wlogs.String(), "rule=logins") || !strings.Contains(wlogs.String(), "intended=reject") {
		t.Fatalf("observed login check behind a permit: %d %s", rp.Code, wlogs)
	}

	deny, _ := testRules(t, func(ic *config.Instance) { ic.MailFromDefault, ic.MailFromRules = "reject", nil })
	if rp := deny.mail(context.Background(), sub("u-anna"), "anna@example.test", nil); rp.Code != 553 {
		t.Fatalf("default reject: %d", rp.Code)
	}
}

// TestRelayThroughSession: an authenticated session relays an external
// recipient to the relay host's route; without a login the same
// recipient is refused, and sender_login refuses a foreign sender.
func TestRelayThroughSession(t *testing.T) {
	addrs, ca, _, logs, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.RoutingDefaults.RelayHost = "smarthost"
		ic.RelayRules = []config.RelayRule{
			{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "permit"},
			{When: config.RelayCondition{Authenticated: true}, Action: "permit"},
			{When: config.RelayCondition{Listeners: []string{"mx"}, ClientIPs: []string{"127.0.0.0/8"}}, Action: "defer"},
		}
		ic.MailFromDefault = "permit"
		ic.MailFromRules = []config.MailFromRule{
			{ID: "watch-null", Mode: "observe", When: config.MailCondition{SenderIsNull: true}, Action: "reject"},
			{Mode: "enforce", Use: "sender_login", MapRef: "logins", When: config.MailCondition{Ingress: []string{"submission"}}},
		}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", Entries: map[string][]string{"anna@example.test": {"u-anna"}}}}
	})

	// Per recipient on one transaction: served accepted, external
	// deferred by the rule for the MX; the observed null sender passes.
	mx := dial(t, addrs["mx"])
	mx.ehlo()
	expect(t, mx.cmd("MAIL FROM:<>"), "250 ")
	expect(t, mx.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, mx.cmd("RCPT TO:<someone@example.org>"), "451 4.7.1")
	expect(t, mx.cmd("RSET"), "250 ")

	if !strings.Contains(logs.String(), "rule=watch-null") || !strings.Contains(logs.String(), "intended=reject") {
		t.Fatalf("observation not logged:\n%s", logs)
	}

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
	expect(t, c.cmd("MAIL FROM:<ben@example.test>"), "553 5.7.1")
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<someone@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	line := c.cmd("Subject: t\r\n\r\nbody\r\n.")
	expect(t, line, "250 ")

	qid := line[strings.LastIndexByte(line, ' ')+1:]
	qid = strings.TrimSpace(qid)

	j, ok := st.Job(queue.QueueID(qid))
	if !ok || len(j.Env.Recipients) != 2 || j.Env.Recipients[0].Route != "smarthost" || j.Env.Recipients[1].Route == "smarthost" || j.Env.From != "anna@example.test" {
		t.Fatalf("job: %+v", j)
	}
}
