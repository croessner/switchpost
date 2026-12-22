package receive

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// TestHeaderScan: the header section ends at the first empty line, also
// across chunk boundaries and with bare LF; content without an empty
// line is all header; an oversized section is marked.
func TestHeaderScan(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"crlf":        {"From: a@x.test\r\nSubject: s\r\n\r\nbody\r\n", "From: a@x.test\r\nSubject: s\r\n"},
		"lf":          {"From: a@x.test\nSubject: s\n\nbody\n", "From: a@x.test\nSubject: s\n"},
		"empty":       {"\r\nbody\r\n", ""},
		"header only": {"From: a@x.test\r\n", "From: a@x.test\r\n"},
		"folded":      {"From: a@x.test,\r\n b@x.test\r\n\r\n", "From: a@x.test,\r\n b@x.test\r\n"},
	}

	for name, c := range cases {
		for _, step := range []int{1, 2, 3, len(c.in)} {
			var s headerScan

			for i := 0; i < len(c.in); i += step {
				s.write([]byte(c.in[i:min(i+step, len(c.in))]))
			}

			if string(s.buf) != c.want || s.over {
				t.Errorf("%s step %d: %q over=%v", name, step, s.buf, s.over)
			}
		}
	}

	var s headerScan

	s.write([]byte("X: " + strings.Repeat("a", maxHeaderScan) + "\r\n"))

	if !s.over || s.buf != nil {
		t.Fatal("oversized section not marked")
	}
}

// TestVisibleSenders: every From mailbox and each Sender; a missing or
// empty From, or an unparseable From or Sender, is not ok.
func TestVisibleSenders(t *testing.T) {
	cases := map[string]struct {
		in           string
		from, sender []string
		ok           bool
	}{
		"one":                {"From: Anna <anna@x.test>\r\n", []string{"anna@x.test"}, nil, true},
		"two authors":        {"From: anna@x.test, \"B\" <ben@x.test>\r\nSender: team@x.test\r\n", []string{"anna@x.test", "ben@x.test"}, []string{"team@x.test"}, true},
		"folded":             {"From: anna@x.test,\r\n ben@x.test\r\n", []string{"anna@x.test", "ben@x.test"}, nil, true},
		"two fields":         {"From: anna@x.test\r\nFrom: ben@x.test\r\n", []string{"anna@x.test", "ben@x.test"}, nil, true},
		"unknown charset":    {"From: =?x-unknown?q?A?= <anna@x.test>\r\n", []string{"anna@x.test"}, nil, true},
		"missing":            {"Subject: s\r\n", nil, nil, false},
		"group only":         {"From: undisclosed:;\r\n", nil, nil, false},
		"bad from":           {"From: <<anna\r\n", nil, nil, false},
		"bad sender":         {"From: anna@x.test\r\nSender: a@x.test, b@x.test\r\n", nil, nil, false},
		"space before colon": {"From: ok@x.test\r\nFrom : ceo@x.test\r\n", nil, nil, false},
		"sender with space":  {"From: ok@x.test\r\nSender : ceo@x.test\r\n", nil, nil, false},
		"tokens at bound":    {"From: " + strings.Repeat("w ", 33) + "<a@x.test>\r\n", []string{"a@x.test"}, nil, true},
		"tokens over bound":  {"From: " + strings.Repeat("w ", 34) + "<a@x.test>\r\n", nil, nil, false},
		"sender over bound":  {"From: a@x.test\r\nSender: " + strings.Repeat("w ", 34) + "<a@x.test>\r\n", nil, nil, false},
		"bad line":           {"From: anna@x.test\r\nno colon here\r\n", nil, nil, false},
	}

	for name, c := range cases {
		from, sender, ok := visibleSenders([]byte(c.in), 40)
		if ok != c.ok || (ok && (!slices.Equal(from, c.from) || !slices.Equal(sender, c.sender))) {
			t.Errorf("%s: %v %v %v", name, from, sender, ok)
		}
	}
}

type failingMap struct{}

func (failingMap) Lookup(context.Context, string) lookup.Result {
	return lookup.Result{Kind: lookup.Timeout}
}

// TestHeaderActions: each mailbox needs its own permission; reject wins
// over a failed lookup, which defers; an anonymous session is not
// checked; observe continues.
func TestHeaderActions(t *testing.T) {
	logins := lookup.Static{"anna@x.test": {"u-anna"}, "team@x.test": {"u-anna"}, "boss@x.test": {"u-ben"}}
	r, logs := testRules(t, nil)
	r.headerRules = []headerRule{{check: mailRule{id: "visible", mode: "enforce", use: "header_sender_login", mapName: "logins", logins: logins}, from: true, sender: true}}

	f := sessionFacts{listener: "s587", account: "u-anna"}
	run := func(f sessionFacts, hdr string) int {
		var s headerScan

		s.write([]byte(hdr + "\r\nbody\r\n"))

		rp, _ := r.headers(context.Background(), f, &s)

		return rp.Code
	}

	cases := map[string]struct {
		hdr  string
		want int
	}{
		"own author":                  {"From: anna@x.test\r\n", 0},
		"permitted author and sender": {"From: anna@x.test, team@x.test\r\nSender: team@x.test\r\n", 0},
		"foreign second author":       {"From: anna@x.test, boss@x.test\r\n", 550},
		"foreign sender":              {"From: team@x.test\r\nSender: boss@x.test\r\n", 550},
		"unknown author":              {"From: nobody@x.test\r\n", 550},
		"missing from":                {"Subject: s\r\n", 550},
	}

	for name, c := range cases {
		if got := run(f, c.hdr); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}

	if got := run(sessionFacts{listener: "mx"}, "From: boss@x.test\r\n"); got != 0 {
		t.Errorf("anonymous session checked: %d", got)
	}

	// Sender only: From is still required, but not compared.
	r.headerRules[0].from = false

	if got := run(f, "From: boss@x.test\r\nSender: anna@x.test\r\n"); got != 0 {
		t.Errorf("sender only: %d", got)
	}

	r.headerRules[0].from = true

	// A failed lookup defers; a later genuine refusal still rejects.
	r.headerRules[0].check.logins = failingMap{}

	if got := run(f, "From: anna@x.test\r\n"); got != 451 {
		t.Errorf("failed lookup: %d", got)
	}

	// An observed failure is logged and continues.
	r.headerRules[0].check.mode = "observe"

	if got := run(f, "From: anna@x.test\r\n"); got != 0 {
		t.Errorf("observed failure: %d", got)
	}

	r.headerRules[0].check.mode = "enforce"

	r.headerRules = append(r.headerRules, headerRule{check: mailRule{id: "strict", mode: "enforce", logins: logins}, from: true})
	r.headerRules[0].check.mode = "observe"

	if got := run(f, "From: boss@x.test\r\n"); got != 550 {
		t.Errorf("observe then enforce: %d", got)
	}

	if !strings.Contains(logs.String(), "header rule observed") || !strings.Contains(logs.String(), "rule=visible") {
		t.Fatalf("observation not logged:\n%s", logs)
	}

	if strings.Contains(logs.String(), "boss@") {
		t.Fatalf("mailbox in the log:\n%s", logs)
	}
}

// TestHeaderSenderSession: an authenticated submission is refused at the
// end of DATA when a visible sender lacks permission, even with a
// permitted envelope sender; nothing is queued and the session goes on.
func TestHeaderSenderSession(t *testing.T) {
	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "permit"}}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", Entries: map[string][]string{
			"anna@example.test": {"u-anna"}, "team@example.test": {"u-anna"}, "boss@example.test": {"u-ben"},
		}}}
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "visible", Mode: "enforce", Use: "header_sender_login", MapRef: "logins"}}
	})

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

	send := func(hdr string) string {
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		return c.cmd(hdr + "Subject: t\r\n\r\nbody\r\n.")
	}

	expect(t, send("From: boss@example.test\r\n"), "550 5.7.1")
	expect(t, send("From: team@example.test\r\nSender: boss@example.test\r\n"), "550 5.7.1")
	expect(t, send(""), "550 5.7.1")

	if n := len(st.Select(100, nil)); n != 0 {
		t.Fatalf("%d jobs after refusals", n)
	}

	expect(t, send("From: anna@example.test, team@example.test\r\nSender: team@example.test\r\n"), "250 ")

	// The anonymous MX is not compared.
	mx := dial(t, addrs["mx"])
	mx.ehlo()
	expect(t, mx.cmd("MAIL FROM:<x@example.org>"), "250 ")
	expect(t, mx.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, mx.cmd("DATA"), "354")
	expect(t, mx.cmd("From: boss@example.test\r\n\r\nbody\r\n."), "250 ")
}

// TestHeaderLuaPermit: a Lua permit at end_of_headers ends the list for
// the later Lua rules only; the sender-login check behind it still
// refuses, and anonymous sessions run the Lua rules (M3.3 WP-6b).
func TestHeaderLuaPermit(t *testing.T) {
	logins := lookup.Static{"anna@x.test": {"u-anna"}}
	r, _ := testRules(t, nil)
	permit, reject := &fakeExternal{action: "permit"}, &fakeExternal{action: "reject"}
	r.headerAll = true
	r.headerRules = []headerRule{
		{check: mailRule{id: "lua-permit", mode: "enforce"}, ext: &extEntry{ext: permit, onError: "defer"}},
		{check: mailRule{id: "lua-reject", mode: "enforce"}, ext: &extEntry{ext: reject, onError: "defer"}},
		{check: mailRule{id: "visible", mode: "enforce", use: "header_sender_login", mapName: "logins", logins: logins}, from: true},
	}

	run := func(f sessionFacts, hdr string) int {
		var s headerScan

		s.write([]byte(hdr + "\r\nbody\r\n"))

		rp, _ := r.headers(context.Background(), f, &s)

		return rp.Code
	}

	if got := run(sessionFacts{listener: "s587", account: "u-anna"}, "From: boss@x.test\r\n"); got != 550 || reject.calls.Load() != 0 {
		t.Fatalf("permit skipped the sender check or ran the later Lua rule: %d, %d calls", got, reject.calls.Load())
	}

	if got := run(sessionFacts{listener: "s587", account: "u-anna"}, "From: anna@x.test\r\n"); got != 0 {
		t.Fatalf("permitted own author: %d", got)
	}

	r.headerRules[0].ext = &extEntry{ext: &fakeExternal{action: "continue"}, onError: "defer"}

	if got := run(sessionFacts{listener: "mx"}, "From: anna@x.test\r\n"); got != 550 || reject.calls.Load() != 1 {
		t.Fatalf("anonymous Lua rule: %d, %d calls", got, reject.calls.Load())
	}
}

// recordingExternal keeps the requests it was called with.
type recordingExternal struct {
	mu   sync.Mutex
	reqs []extRequest
}

func (r *recordingExternal) kind() string       { return "test" }
func (r *recordingExternal) needsContent() bool { return false }

func (r *recordingExternal) call(_ context.Context, req extRequest) (extResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.reqs = append(r.reqs, req)

	return extResult{action: "reject"}, nil
}

// TestHeaderLuaObservedAndOversized: an observed Lua header rule sees the
// section and never changes the reply, and a section
// beyond the scan bound is refused permanently as cleanup would refuse it
// (NN2).
func TestHeaderLuaObservedAndOversized(t *testing.T) {
	r, logs := testRules(t, nil)
	rec := &recordingExternal{}
	r.headerAll = true
	r.headerRules = []headerRule{{check: mailRule{id: "watch", mode: "observe"}, ext: &extEntry{ext: rec, onError: "continue"}}}

	var s headerScan

	s.write([]byte("Subject: s\r\nX-Bad: 1\r\n\r\nbody\r\n"))

	if got, _ := r.headers(context.Background(), sessionFacts{listener: "mx"}, &s); got.Code != 0 {
		t.Fatalf("observed rule changed the reply: %d", got.Code)
	}

	rec.mu.Lock()
	n, content := len(rec.reqs), len(rec.reqs) == 1 && rec.reqs[0].content != nil && rec.reqs[0].size > 0
	rec.mu.Unlock()

	if n != 1 || !content || !strings.Contains(logs.String(), "intended=reject") {
		t.Fatalf("observed call: %d calls, content %v\n%s", n, content, logs)
	}

	big := headerScan{}
	big.write([]byte("X-Big: " + strings.Repeat("a", maxHeaderScan) + "\r\n\r\nbody\r\n"))

	if got, _ := r.headers(context.Background(), sessionFacts{listener: "mx"}, &big); got.Code != 552 {
		t.Fatalf("oversized section: %d, want 552", got.Code)
	}
}

// TestMailLuaPermitKeepsStaticRules: a Lua permit at MAIL FROM ends the
// list for later Lua rules only; a static null-sender refusal behind it
// still applies (ARCHITECTURE "inbound.mail_from").
func TestMailLuaPermitKeepsStaticRules(t *testing.T) {
	r, _ := testRules(t, nil)
	later := &fakeExternal{action: "reject"}
	r.mailOK = false
	r.mailRules = []mailRule{
		{id: "lua", mode: "enforce", lua: true, ext: &extEntry{ext: &fakeExternal{action: "permit"}, onError: "defer"}},
		{id: "lua-later", mode: "enforce", lua: true, ext: &extEntry{ext: later, onError: "defer"}},
		{id: "null", mode: "enforce", null: true, action: "reject"},
	}

	if got := r.mail(context.Background(), sessionFacts{listener: "mx"}, "", nil); got.Code != 553 {
		t.Fatalf("null sender after a Lua permit: %d, want 553", got.Code)
	}

	if got := r.mail(context.Background(), sessionFacts{listener: "mx"}, "a@example.org", nil); got.Code != 0 || later.calls.Load() != 0 {
		t.Fatalf("Lua permit: %d, later Lua calls %d", got.Code, later.calls.Load())
	}
}

// TestMailLuaPermitKeepsHooks: a Lua permit at MAIL FROM never skips a
// later MTA hook entry, and a hook entry is not asked again for the
// canonical form.
func TestMailLuaPermitKeepsHooks(t *testing.T) {
	r, _ := testRules(t, nil)
	hook := &fakeExternal{action: "reject"}
	r.mailRules = []mailRule{
		{id: "lua", mode: "enforce", lua: true, ext: &extEntry{ext: &fakeExternal{action: "permit"}, onError: "defer"}},
		{id: "hook", mode: "enforce", once: true, ext: &extEntry{ext: hook, onError: "defer"}},
	}

	if got := r.mail(context.Background(), sessionFacts{listener: "mx"}, "a@example.org", nil); got.Code != 553 || hook.calls.Load() != 1 {
		t.Fatalf("hook after a Lua permit: %d, calls %d", got.Code, hook.calls.Load())
	}

	if got := r.mail(context.Background(), sessionFacts{listener: "mx", form: "canonical"}, "c@example.org", nil); got.Code != 0 || hook.calls.Load() != 1 {
		t.Fatalf("canonical form: %d, calls %d", got.Code, hook.calls.Load())
	}
}
