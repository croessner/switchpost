package receive

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// countingMap answers every key with its result and counts the lookups.
type countingMap struct {
	n   int
	res lookup.Result
}

func (c *countingMap) Lookup(context.Context, string) lookup.Result {
	c.n++

	return c.res
}

// domainRules are rules with a static entry before a domain map entry;
// the map's lookups are counted.
func domainRules(t *testing.T, res lookup.Result) (*rules, *countingMap) {
	t.Helper()

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.InboundDomains = []config.InboundDomain{
			{Domain: "example.test", Route: "mailbox"},
			{DomainMap: "domains", Route: "lmtp-b"},
		}
		ic.Maps = map[string]config.LookupMap{"domains": {Type: "static", Entries: map[string][]string{"x.test": {"OK"}}}}
	})

	m := &countingMap{res: res}

	for i := range r.domainEntries {
		if r.domainEntries[i].m != nil {
			r.domainEntries[i].m = m
		}
	}

	return r, m
}

// TestDomainOrder: a static entry answers without asking the map; a map
// hit serves with the map entry's route; a failed lookup or an empty
// value defers, also in the directory.
func TestDomainOrder(t *testing.T) {
	hit := lookup.Result{Kind: lookup.Hit, Value: []byte("OK")}
	ctx := context.Background()

	r, m := domainRules(t, hit)
	if sd, failed := r.resolve(ctx, sessionFacts{}, "x@example.test"); failed || sd.route != "mailbox" || m.n != 0 {
		t.Fatalf("static: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	if sd, failed := r.resolve(ctx, sessionFacts{}, "x@dyn.test"); failed || sd.route != "lmtp-b" || m.n != 1 {
		t.Fatalf("map: %+v failed=%v lookups=%d", sd, failed, m.n)
	}

	r, _ = domainRules(t, lookup.Result{Kind: lookup.Miss})
	if sd, failed := r.resolve(ctx, sessionFacts{}, "x@dyn.test"); failed || sd.served {
		t.Fatalf("miss: %+v failed=%v", sd, failed)
	}

	r, _ = domainRules(t, lookup.Result{Kind: lookup.Unavailable})
	if _, failed := r.resolve(ctx, sessionFacts{}, "x@dyn.test"); !failed {
		t.Fatal("a failed map did not defer")
	}

	// The directory defers on it instead of skipping the check.
	if rp, ok := r.directory(ctx, sessionFacts{}, "a@dyn.test"); ok || rp.Code != replyLookup.Code {
		t.Fatalf("directory: %v %v", rp, ok)
	}

	// An empty hit grants nothing.
	r, _ = domainRules(t, lookup.Result{Kind: lookup.Hit})
	if sd, failed := r.resolve(ctx, sessionFacts{}, "x@dyn.test"); !failed || sd.served {
		t.Fatalf("empty hit: %+v failed=%v", sd, failed)
	}
}

// TestDomainMemo: a session asks the map once per domain, reads the same
// answer without a lookup afterwards, and defers past its limit.
func TestDomainMemo(t *testing.T) {
	r, m := domainRules(t, lookup.Result{Kind: lookup.Hit, Value: []byte("OK")})
	f := sessionFacts{domains: &domainMemo{}}
	ctx := context.Background()

	for range 3 {
		if served, failed := r.isServed(ctx, f, "dyn.test"); !served || failed {
			t.Fatal("dyn.test not served")
		}
	}

	if route, ok := r.knownRoute(f, map[string]string{}, "dyn.test"); !ok || route != "lmtp-b" || m.n != 1 {
		t.Fatalf("route %q %v, lookups %d", route, ok, m.n)
	}

	if _, ok := r.knownRoute(f, nil, "dyn.test"); ok {
		t.Fatal("a prepared input served an alias domain")
	}

	// A new policy generation drops the answers of the last one.
	r2, m2 := domainRules(t, lookup.Result{Kind: lookup.Miss})
	if served, _ := r2.isServed(ctx, f, "dyn.test"); served || m2.n != 1 {
		t.Fatalf("a reload kept the old answer: served=%v lookups=%d", served, m2.n)
	}

	r.isServed(ctx, f, "dyn.test") // back to the first generation's answer

	if _, ok := r2.knownRoute(f, map[string]string{}, "dyn.test"); ok {
		t.Fatal("knownRoute read the old generation")
	}

	for i := range maxSessionDomains {
		r.resolve(ctx, f, "x@"+"d"+strconv.Itoa(i)+".test")
	}

	if _, failed := r.resolve(ctx, f, "x@one-more.test"); !failed {
		t.Fatal("the session limit did not defer")
	}
}

// peopleService answers for addresses and notes what it was asked.
type peopleService struct {
	asked   []string
	answers map[string]lookup.Recipient
	down    bool
}

func (s *peopleService) ResolveRecipient(_ context.Context, addr string) (lookup.Recipient, lookup.Result) {
	s.asked = append(s.asked, addr)

	if s.down {
		return lookup.Recipient{}, lookup.Result{Kind: lookup.Timeout}
	}

	if r, ok := s.answers[addr]; ok {
		return r, lookup.Result{Kind: lookup.Hit}
	}

	if domainOf(addr) == "dyn.test" {
		return lookup.Recipient{Status: lookup.UnknownRecipient}, lookup.Result{Kind: lookup.Hit}
	}

	return lookup.Recipient{Status: lookup.NotServed}, lookup.Result{Kind: lookup.Hit}
}

func serviceSession(t *testing.T, edit func(*config.Instance)) (*session, *peopleService) {
	t.Helper()

	svc := &peopleService{answers: map[string]lookup.Recipient{
		"anna@dyn.test": {Status: lookup.ValidRecipient}, "far@dyn.test": {Status: lookup.ValidRecipient, Route: "lmtp-b"}, "bad@dyn.test": {Status: lookup.ValidRecipient, Route: "relay"},
		"team@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"anna@dyn.test", "all@dyn.test"}}, "all@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"far@dyn.test", "anna@dyn.test"}},
		"loop@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"loop@dyn.test"}}, "dead@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"nobody@dyn.test"}},
		"out@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"x@elsewhere.example"}}, "junk@dyn.test": {Status: lookup.AliasRecipient, Targets: []string{"no address"}},
	}}

	ic := config.Instance{
		Postmaster: "u@example.test", RcptDefault: "permit", RecipientDelimiter: "+",
		InboundDomains: []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}, {RecipientService: "people", Route: "mailbox", Routes: []string{"lmtp-b"}}},
		AliasLimits:    config.AliasLimits{MaxDepth: 10, MaxReferences: 100, MaxCalls: 100, MaxDirectTargets: 10, Timeout: config.Duration(5e9)},
	}
	if edit != nil {
		edit(&ic)
	}

	p := policy("mx1", ic)
	p.Rules = compileRules(ic, &lookups{recipients: map[string]lookup.RecipientResolver{"people": svc}}, quiet)

	return newSession(p, "192.0.2.7", false), svc
}

// TestBarePostmaster: the configured mailbox behind RCPT TO:<Postmaster> is confirmed
// like any other; without one, or without an answer, the sender tries again.
func TestBarePostmaster(t *testing.T) {
	for name, tc := range map[string]struct {
		m    lookup.Map
		code int
	}{"known": {lookup.Static{"u@example.test": {"x"}}, 0}, "unknown": {lookup.Static{}, 451}, "no answer": {failingMap{}, 451}} {
		ic := config.Instance{Postmaster: "u@example.test", RcptDefault: "permit", InboundDomains: []config.InboundDomain{{Domain: "example.test", Route: "mailbox", RecipientsMap: "people"}}, Maps: map[string]config.LookupMap{"people": {ConnectionRef: "c"}}}
		p := policy("mx1", ic)
		p.Rules = compileRules(ic, &lookups{maps: map[string]lookup.Map{"people": tc.m}}, quiet)
		s := newSession(p, "192.0.2.7", false)

		if rp := s.Mail(t.Context(), smtp.MailFrom{Path: smtp.Path{Local: "s", Domain: "client.example"}}); rp.Code != 0 {
			t.Fatal(rp)
		}

		if rp := s.Rcpt(t.Context(), smtp.RcptTo{Path: smtp.Path{Postmaster: true, Local: "Postmaster"}}); rp.Code != tc.code || len(s.rcpts) != map[bool]int{true: 1}[tc.code == 0] {
			t.Errorf("%s: %v, recipients %v", name, rp, s.rcpts)
		}
	}
}

// TestRecipientService (M17.2): one answer decides whether a domain is served, whether
// a recipient exists, its route and its alias targets. What contradicts the
// configuration or fails defers, and nothing here opens relaying.
func TestRecipientService(t *testing.T) {
	for addr, want := range map[string]struct {
		code   int
		routes string
	}{
		"anna@dyn.test": {0, "anna@dyn.test:mailbox"}, "Anna@DYN.test": {0, "Anna@DYN.test:mailbox"}, "anna+tag@dyn.test": {0, "anna+tag@dyn.test:mailbox"},
		"far@dyn.test": {0, "far@dyn.test:lmtp-b"}, "bad@dyn.test": {451, ""}, "nobody@dyn.test": {550, ""},
		"team@dyn.test": {0, "anna@dyn.test:mailbox far@dyn.test:lmtp-b"}, "team+x@dyn.test": {0, "anna+x@dyn.test:mailbox far+x@dyn.test:lmtp-b"},
		"loop@dyn.test": {451, ""}, "dead@dyn.test": {451, ""}, "out@dyn.test": {451, ""}, "junk@dyn.test": {451, ""},
		"x@elsewhere.example": {550, ""}, "u@example.test": {0, "u@example.test:mailbox"}, "postmaster@dyn.test": {0, "u@example.test:mailbox"},
	} {
		s, svc := serviceSession(t, nil)

		if rp := s.Mail(t.Context(), smtp.MailFrom{Path: smtp.Path{Local: "s", Domain: "client.example"}}); rp.Code != 0 {
			t.Fatal(rp)
		}

		path, err := smtp.ParseMailbox(addr)
		if err != nil {
			t.Fatal(err)
		}

		rp := s.Rcpt(t.Context(), smtp.RcptTo{Path: path})

		var got []string
		for _, r := range s.rcpts {
			got = append(got, r.Effective+":"+r.Route)
		}

		if rp.Code != want.code || strings.Join(got, " ") != want.routes {
			t.Errorf("%s: %v %v, want %d %s; asked %v", addr, rp, got, want.code, want.routes, svc.asked)
		}
	}
}

// TestRecipientServiceView (M17.2): a transaction asks once about an address and the
// next one asks again; static domains never ask; a service that fails defers, and an
// alias that names itself is its own mailbox where the instance allows it.
func TestRecipientServiceView(t *testing.T) {
	s, svc := serviceSession(t, func(ic *config.Instance) { ic.AliasSelfTarget = "mailbox" })
	path := func(local, domain string) smtp.Path { return smtp.Path{Local: local, Domain: domain} }
	from := smtp.MailFrom{Path: path("s", "client.example")}

	for range 2 {
		s.Mail(t.Context(), from)

		if rp := s.Rcpt(t.Context(), smtp.RcptTo{Path: path("anna", "dyn.test")}); rp.Code != 0 {
			t.Fatal(rp)
		}

		s.Rcpt(t.Context(), smtp.RcptTo{Path: path("u", "example.test")})
		s.Reset(t.Context())
	}

	if got := strings.Join(svc.asked, " "); got != "anna@dyn.test anna@dyn.test" {
		t.Errorf("asked %s", got)
	}

	// The base address has one answer for every extension and spelling.
	svc.asked = nil

	s.Mail(t.Context(), from)

	for _, local := range []string{"anna+work", "anna", "Anna+x", "ANNA"} {
		s.Rcpt(t.Context(), smtp.RcptTo{Path: path(local, "dyn.test")})
	}

	if got := strings.Join(svc.asked, " "); got != "anna+work@dyn.test anna@dyn.test anna+x@dyn.test" {
		t.Errorf("asked %s", got)
	}

	if rp := s.Rcpt(t.Context(), smtp.RcptTo{Path: path("loop", "dyn.test")}); rp.Code != 0 || s.rcpts[len(s.rcpts)-1].Effective != "loop@dyn.test" {
		t.Errorf("an alias with its own mailbox: %+v %v", rp, s.rcpts)
	}

	svc.down = true

	if rp := s.Rcpt(t.Context(), smtp.RcptTo{Path: path("far", "dyn.test")}); rp.Code != 451 {
		t.Errorf("a service that fails: %+v", rp)
	}

	f := s.facts()
	svc.down = false

	for sender, want := range map[string]string{"anna@dyn.test": "continue", "team@dyn.test": "continue", "nobody@dyn.test": "reject", "x@elsewhere.example": "continue"} {
		if got := s.p.Rules.unlistedSender(t.Context(), f, sender); got != want {
			t.Errorf("unlisted_sender %s: %s", sender, got)
		}
	}
}
