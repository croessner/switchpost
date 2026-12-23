package receive

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/manage"
)

// simConfig has every kind of source outside the process.
func simConfig() config.Instance {
	return config.Instance{
		Hostname: "mx.example.test", Listeners: map[string]config.Listener{"mx": {Protocol: "smtp"}, "sub": {Protocol: "submission"}},
		InboundDomains: []config.InboundDomain{{Domain: "example.test", Route: "store", RecipientsMap: "users"}},
		Maps: map[string]config.LookupMap{
			"users":  {Type: "socketmap", ConnectionRef: "maps", Name: "users"},
			"access": {Type: "static", Entries: map[string][]string{"bad.example": {"REJECT"}}},
		},
		Connections:     map[string]config.LookupConnection{"maps": {Type: "socketmap", Endpoint: "unix:/nonexistent.sock"}},
		RcptDefault:     "permit",
		MailFromDefault: "permit",
		ConnectDefault:  "permit", HeloDefault: "permit", BeforeDataDefault: "permit", EndOfMessageDefault: "permit",
		MailFromRules: []config.MailFromRule{{ID: "senders", Mode: "enforce", Use: "access_map", MapRef: "access"}},
		RcptRules: []config.RcptRule{
			{ID: "watch", Mode: "observe", PolicyServiceRef: "grey"},
			{ID: "grey", Mode: "enforce", PolicyServiceRef: "grey", OnError: "continue"},
		},
		PolicyServices: map[string]config.PolicyService{"grey": {Endpoint: "unix:/nonexistent.sock"}},
		Limits:         config.SessionLimits{MaxAcceptedRecipients: 10, MaxMessageBytes: 1 << 20},
	}
}

func simulate(t *testing.T, ic config.Instance, sc Scenario) Simulation {
	t.Helper()

	if !sc.Client.IsValid() {
		sc.Client = netip.MustParseAddr("192.0.2.7")
	}

	out, err := Simulate(t.Context(), RoleOptions{Instance: "mx1", Config: ic}, sc)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func results(s Simulation) string {
	var out []string
	for _, st := range s.Steps {
		out = append(out, st.Command+"="+st.Result)
	}

	return s.Result + ": " + strings.Join(out, " ")
}

// TestSimulate (M16.1): given answers lead to the decision of the session, a
// missing one to no decision, also where a rule goes on after a failure; an
// observed rule asks nothing.
func TestSimulate(t *testing.T) {
	user := Answer{Source: "map", Name: "users", Key: "user@example.test", Result: "hit", Values: []string{"1"}}
	grey := func(result string) Answer { return Answer{Source: "policy", Name: "grey", Result: result} }
	nobody := Answer{Source: "map", Name: "users", Result: "miss"}

	base := Scenario{Listener: "mx", Hello: "client.example", From: "<a@good.example>", To: []string{"<user@example.test>"}}

	for name, tc := range map[string]struct {
		edit func(*Scenario)
		want string
		code int
	}{
		"accepted":           {func(s *Scenario) { s.Answers = []Answer{user, grey("continue")} }, "accepted: connect=accepted helo=accepted mail_from=accepted rcpt=accepted", 250},
		"refused by service": {func(s *Scenario) { s.Answers = []Answer{user, grey("reject")} }, "refused: connect=accepted helo=accepted mail_from=accepted rcpt=replied", 550},
		"service failed":     {func(s *Scenario) { s.Answers = []Answer{user, grey("failed")} }, "accepted: connect=accepted helo=accepted mail_from=accepted rcpt=accepted", 250},
		"no answer":          {func(s *Scenario) { s.Answers = []Answer{user} }, "undefined: connect=accepted helo=accepted mail_from=accepted rcpt=undefined", 250},
		"no map answer":      {func(s *Scenario) { s.Answers = []Answer{grey("continue")} }, "undefined: connect=accepted helo=accepted mail_from=accepted rcpt=undefined", 451},
		"unknown":            {func(s *Scenario) { s.Answers = []Answer{nobody} }, "refused: connect=accepted helo=accepted mail_from=accepted rcpt=replied", 550},
		"local map":          {func(s *Scenario) { s.From = "<a@bad.example>" }, "refused: connect=accepted helo=accepted mail_from=replied", 553},
		"syntax":             {func(s *Scenario) { s.From = "a@bad.example" }, "refused: connect=accepted helo=accepted mail_from=replied", 501},
		"no login":           {func(s *Scenario) { s.Listener = "sub" }, "refused: connect=accepted helo=accepted mail_from=replied", 530},
		"no hello":           {func(s *Scenario) { s.Hello = "" }, "refused: connect=accepted mail_from=replied", 503},
		"too large":          {func(s *Scenario) { s.From = "<a@good.example> SIZE=2000000" }, "refused: connect=accepted helo=accepted mail_from=replied", 552},
		"parameter":          {func(s *Scenario) { s.To = []string{"<user@example.test> NOSUCH=1"} }, "refused: connect=accepted helo=accepted mail_from=accepted rcpt=replied", 555},
		"long content": {func(s *Scenario) {
			s.Answers, s.Message = []Answer{user, grey("continue")}, bytes.Repeat([]byte("0123456789\r\n"), 100000)
		}, "refused: connect=accepted helo=accepted mail_from=accepted rcpt=accepted data=accepted end_of_message=replied", 552},
		"exact key wins": {func(s *Scenario) {
			s.Answers = []Answer{user, grey("reject"), {Source: "policy", Name: "grey", Key: "rcpt user@example.test", Result: "continue"}}
		}, "accepted: connect=accepted helo=accepted mail_from=accepted rcpt=accepted", 250},
		"content": {func(s *Scenario) {
			s.Answers, s.Message = []Answer{user, grey("continue")}, []byte("Subject: x\r\n\r\ntext\r\n")
		}, "accepted: connect=accepted helo=accepted mail_from=accepted rcpt=accepted data=accepted end_of_message=accepted", 250},
	} {
		sc := base
		tc.edit(&sc)

		got := simulate(t, simConfig(), sc)
		if last := got.Steps[len(got.Steps)-1]; results(got) != tc.want || last.Code != tc.code {
			t.Errorf("%s: %s (%d %s), want %s (%d)", name, results(got), last.Code, last.Text, tc.want, tc.code)
		}

		if got.Result == simAccepted && (len(got.Recipients) != 1 || got.Recipients[0].Route != "store") {
			t.Errorf("%s: recipients %+v", name, got.Recipients)
		}
	}
}

// TestSimulateOpen (M16.1): an open question comes back in the form of an answer,
// and DATA never follows one.
func TestSimulateOpen(t *testing.T) {
	got := simulate(t, simConfig(), Scenario{
		Listener: "mx", Hello: "h.example", From: "<>", To: []string{"<user@example.test>", "<b@example.test>"}, Message: []byte("\r\n"),
		Answers: []Answer{{Source: "map", Name: "users", Key: "user@example.test", Result: "hit", Values: []string{"1"}}, {Source: "policy", Name: "grey", Result: "permit"}},
	})

	last := got.Steps[len(got.Steps)-1]
	if got.Result != simUndefined || last.Command != "rcpt" || len(last.Undefined) != 1 || last.Undefined[0].Key != "b@example.test" || last.Undefined[0].Name != "users" {
		t.Errorf("%s: %+v", results(got), last)
	}

	// An observed entry is asked, but its answer is not needed.
	ic := simConfig()
	ic.RcptRules = ic.RcptRules[:1]

	if got := simulate(t, ic, Scenario{Listener: "mx", Hello: "h.example", From: "<>", To: []string{"<user@example.test>"}, Answers: []Answer{{Source: "map", Name: "users", Result: "hit", Values: []string{"1"}}}}); got.Result != simAccepted {
		t.Errorf("observed entry without an answer: %s", results(got))
	}

	ic = simConfig()
	ic.EndOfMessageRules = []config.StageRule{{ID: "scan", Mode: "enforce", MilterRef: "scan", OnError: "defer"}}
	ic.MilterFilters = map[string]config.MilterFilter{"scan": {Endpoint: "unix:/nonexistent.sock"}}
	sc := Scenario{
		Listener: "mx", Hello: "h.example", From: "<>", To: []string{"<user@example.test>"}, Message: []byte("Subject: x\r\n\r\nx\r\n"),
		Answers: []Answer{{Source: "map", Name: "users", Result: "hit", Values: []string{"1"}}, {Source: "policy", Name: "grey", Result: "continue"}},
	}

	if got := simulate(t, ic, sc); got.Result != simUndefined || got.Steps[len(got.Steps)-1].Undefined[0].Source != "milter" {
		t.Errorf("content filter without an answer: %s", results(got))
	}

	sc.Answers = append(sc.Answers, Answer{Source: "milter", Name: "scan", Result: "reject"})
	if got := simulate(t, ic, sc); got.Result != simRefused || got.Steps[len(got.Steps)-1].Code != 550 {
		t.Errorf("content filter that rejects: %s", results(got))
	}

	if _, err := Simulate(t.Context(), RoleOptions{Config: ic}, Scenario{Listener: "none"}); err == nil {
		t.Error("an unknown listener was simulated")
	}
}

// TestJournals (M16.1): records are bounded in number and in entries, found by
// session and by queue ID, and one that is gone is gone.
func TestJournals(t *testing.T) {
	k := &journals{max: 2}

	var js []*journal
	for _, id := range []string{"a", "b", "c"} {
		js = append(js, k.start(manage.SessionRecord{Session: id}))
	}

	js[2].message("Q1")
	js[2].end()

	if _, ok := k.find("a", ""); ok {
		t.Error("a record past the bound is still there")
	}

	if r, ok := k.find("", "Q1"); !ok || r.Session != "c" || r.Ended == nil {
		t.Errorf("by queue ID: %+v %t", r, ok)
	}

	for range maxJournal + 5 {
		js[2].add(manage.Decision{Kind: "lookup"})
	}

	if r, _ := k.find("c", ""); len(r.Decisions) != maxJournal || !r.Truncated {
		t.Errorf("%d entries, truncated %t", len(r.Decisions), r.Truncated)
	}

	k.start(manage.SessionRecord{Session: "d"})

	if _, ok := k.find("c", ""); !ok {
		t.Error("a full record leaves no room for itself")
	}

	var none *journal

	none.add(manage.Decision{})
	none.end()

	if none.with(context.Background()) != context.Background() {
		t.Error("no journal, yet a context for it")
	}
}

// TestJournalRoom (M16.1): two full records are more than a small history holds.
func TestJournalRoom(t *testing.T) {
	k := &journals{max: 3}
	for _, id := range []string{"e", "f"} {
		j := k.start(manage.SessionRecord{Session: id})
		for range maxJournal {
			j.add(manage.Decision{})
		}
	}

	k.start(manage.SessionRecord{Session: "g"})

	_, e := k.find("e", "")
	if _, f := k.find("f", ""); e || !f {
		t.Errorf("full records: the older kept %t, the newer kept %t", e, f)
	}

	if (&journals{}).start(manage.SessionRecord{}) != nil {
		t.Error("a role without a history keeps records")
	}
}

// TestJournalSession (M16.1): the record of a live session names its rules, keys and
// replies, and no value of a map.
func TestJournalSession(t *testing.T) {
	ic := simConfig()
	ic.Maps["users"] = config.LookupMap{Type: "static", Entries: map[string][]string{"user@example.test": {"secret-value"}}}
	ic.RcptRules = nil

	lk := &lookups{}
	p := policy("mx1", ic)
	p.Rules = compileRules(ic, lk, slog.New(slog.DiscardHandler))

	s := newSession(p, "192.0.2.7", false)
	s.listener, s.ingress = "mx", "smtp"
	k := &journals{max: 1}
	s.journal = k.start(manage.SessionRecord{Session: s.sid})
	r := &simRun{m: &simulation{}, s: s}

	if err := r.converse(t.Context(), ic, ic.Listeners["mx"], Scenario{Hello: "h.example", From: "<a@good.example>", To: []string{"<user@example.test>", "<no@example.test>"}}); err != nil {
		t.Fatal(err)
	}

	rec, ok := k.find(s.sid, "")
	if !ok {
		t.Fatal("no record")
	}

	var all strings.Builder
	for _, d := range rec.Decisions {
		all.WriteString(strings.Join([]string{d.Stage, d.Kind, d.Rule, d.Map, d.About, d.Result, d.Text}, "|") + "\n")
	}

	for _, want := range []string{
		"connect|reply|||192.0.2.7|accepted|", "|lookup||access|a@good.example|miss|", "mail_from|access_map|senders||a@good.example|continue|",
		"|lookup||users|user@example.test|hit|", "|lookup||users|no@example.test|miss|", "rcpt|reply|||<no@example.test>|replied|",
	} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("the record lacks %q:\n%s", want, all.String())
		}
	}

	if strings.Contains(all.String(), "secret-value") {
		t.Error("the record holds a map value")
	}
}
