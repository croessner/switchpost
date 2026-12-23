package receive

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// heldAs sends a message on c and returns the hold it was published with and
// the final reply.
func heldAs(t *testing.T, c *smtpClient, st *filestore.Store, from, to, msg string) (*queue.AcceptHold, string) {
	t.Helper()

	expect(t, c.cmd("MAIL FROM:<"+from+">"), "250 ")
	expect(t, c.cmd("RCPT TO:<"+to+">"), "250 ")

	got := sendMessage(t, c, msg)

	qid, ok := strings.CutPrefix(got, "250 2.0.0 Queued as ")
	if !ok {
		return nil, got
	}

	j, ok := st.Job(queue.QueueID(qid))
	if !ok {
		t.Fatalf("no job %s", qid)
	}

	for _, r := range j.Rcpts {
		if r.Held() != (j.Env.Hold != nil) {
			t.Errorf("hold %+v, recipient %+v", j.Env.Hold, r)
		}
	}

	return j.Env.Hold, got
}

const holdContent = "From: a@example.org\r\nSubject: t\r\n\r\nbody\r\n"

// TestHoldByRule (M13.1): a hold of a sender, recipient, header or later rule
// publishes the message held and names the rule; the list goes on, so a later
// refusal still refuses and a later permit keeps it. A refused recipient and
// an observed rule hold nothing, nor does a hold reach the next message.
func TestHoldByRule(t *testing.T) {
	all := config.StageCondition{AcceptedRcptGT: -1}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"acc": {Type: "static", Entries: map[string][]string{
				"mapped@example.test": {"HOLD look at this"}, "gone@example.test": {"HOLD"}, "bare@example.test": {"hold"},
			}},
			"watch": {Type: "static", Entries: map[string][]string{"watched@example.test": {"HOLD"}}},
			"deny":  {Type: "static", Entries: map[string][]string{"gone@example.test": {"REJECT"}}},
		}
		ic.MailFromRules = []config.MailFromRule{{ID: "sender", When: config.MailCondition{SenderAddresses: []string{"held@example.org"}}, Action: "hold"}}
		ic.RcptRules = []config.RcptRule{
			{ID: "map", Use: "access_map", MapRef: "acc"}, {ID: "watch", Mode: "observe", Use: "access_map", MapRef: "watch"},
			{ID: "deny", Use: "access_map", MapRef: "deny"},
		}
		ic.RcptDefault = "permit"
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "subject", When: config.HeaderCondition{Matches: config.HeaderMatch{Name: "Subject", View: "decoded", Pattern: "^win"}}, Action: "hold"}}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "null", When: config.StageCondition{AcceptedRcptGT: -1, SenderIsNull: true}, Action: "hold"}, {ID: "rest", When: all, Action: "permit"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()

	for _, tc := range []struct{ from, to, subject, source, reason string }{
		{"a@example.org", "user@example.test", "t", "", ""},
		{"held@example.org", "user@example.test", "t", "rule:sender", ""},
		{"a@example.org", "mapped@example.test", "t", "rule:map", "look at this"},
		{"a@example.org", "bare@example.test", "t", "rule:map", ""},
		{"a@example.org", "watched@example.test", "t", "", ""},
		{"a@example.org", "user@example.test", "win now", "rule:subject", ""},
		{"", "user@example.test", "t", "rule:null", ""},
		{"held@example.org", "mapped@example.test", "win now", "rule:sender", ""},
		{"a@example.org", "user@example.test", "t", "", ""},
	} {
		h, got := heldAs(t, c, st, tc.from, tc.to, strings.Replace(holdContent, "Subject: t", "Subject: "+tc.subject, 1))
		if h == nil {
			h = &queue.AcceptHold{}
		}

		if !strings.HasPrefix(got, "250 ") || h.Source != tc.source || h.Reason != tc.reason {
			t.Errorf("%+v: %+v %s", tc, h, got)
		}
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<gone@example.test>"), "550 ")
	expect(t, c.cmd("RSET"), "250 ")

	if h, got := heldAs(t, c, st, "a@example.org", "user@example.test", holdContent); h != nil {
		t.Errorf("a refused recipient held the next message: %+v %s", h, got)
	}
}

// TestMilterHold (M13.1): a filter quarantines and discards only where the
// configuration names it; otherwise a DISCARD refuses and a quarantine is not
// even negotiated. A message both held and discarded is held.
func TestMilterHold(t *testing.T) {
	var (
		mu     sync.Mutex
		answer []miltertest.Packet
	)

	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActQuarantine,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd != 'E' {
				return []miltertest.Packet{miltertest.Continue}
			}

			mu.Lock()
			defer mu.Unlock()

			return slices.Clone(answer)
		},
	})

	for name, tc := range map[string]struct {
		hold, discard bool
		mode          string
		answer        []miltertest.Packet
		source        string
		reply         string
	}{
		"quarantine":            {true, false, "enforce", []miltertest.Packet{miltertest.Quarantine("bad\r\nthing \xff"), miltertest.Continue}, "milter:m", "250 2.0.0 Queued"},
		"quarantine and accept": {true, false, "enforce", []miltertest.Packet{miltertest.Quarantine("x"), miltertest.Accept}, "milter:m", "250 2.0.0 Queued"},
		"quarantine and reject": {true, false, "enforce", []miltertest.Packet{miltertest.Quarantine("x"), miltertest.Reject}, "", "550 5.7.1"},
		"observed":              {true, true, "observe", []miltertest.Packet{miltertest.Quarantine("x"), miltertest.Continue}, "", "250 2.0.0 Queued"},
		"not allowed":           {false, true, "enforce", []miltertest.Packet{miltertest.Quarantine("x"), miltertest.Continue}, "", "451 4.7.1"},
		"discard":               {false, true, "enforce", []miltertest.Packet{miltertest.Discard}, "", "250 2.0.0 Message accepted"},
		"discard observed":      {false, true, "observe", []miltertest.Packet{miltertest.Discard}, "", "250 2.0.0 Queued"},
		"discard not allowed":   {true, false, "enforce", []miltertest.Packet{miltertest.Discard}, "", "550 5.7.1"},
		"both":                  {true, true, "enforce", []miltertest.Packet{miltertest.Discard}, "rule:sender", "250 2.0.0 Queued"},
	} {
		t.Run(name, func(t *testing.T) {
			mu.Lock()
			answer = tc.answer
			mu.Unlock()

			addrs, st := pipelineWith(t, func(ic *config.Instance) {
				ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
				ic.EndOfMessageRules = []config.StageRule{{ID: "scan", Mode: tc.mode, When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}

				if tc.hold {
					ic.HoldSources = []config.FilterSource{{MilterRef: "m"}}
				}

				if tc.discard {
					ic.DiscardSources = []config.FilterSource{{MilterRef: "m"}}
				}

				if name == "both" {
					ic.MailFromRules = []config.MailFromRule{{ID: "sender", Action: "hold"}}
				}
			}, nil)

			c := dial(t, addrs["mx"])
			c.ehlo()

			h, got := heldAs(t, c, st, "a@example.org", "user@example.test", holdContent)
			if h == nil {
				h = &queue.AcceptHold{}
			}

			if !strings.HasPrefix(got, tc.reply) || h.Source != tc.source || name == "quarantine" && h.Reason != "bad??thing ?" {
				t.Errorf("%q, hold %+v", got, h)
			}

			// The session goes on: the next message is a message of its own.
			if tc.reply != "451 4.7.1" {
				_, again := heldAs(t, c, st, "a@example.org", "user@example.test", holdContent)
				expect(t, again, tc.reply)
			}
		})
	}
}

// TestHookHold (M13.1): a scanner quarantines at mail, rcpt and data and
// discards at data, where a grant names the action; an /action grant without
// values does not reach that far.
func TestHookHold(t *testing.T) {
	var (
		mu            sync.Mutex
		stage, action string
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		if body["stage"] == stage {
			return 200, `[{"op":"replace","path":"/action","value":"` + action + `"}]`
		}

		return 204, ""
	})

	named := config.HookGrant{Path: "/action", Values: []string{"accept", "quarantine", "discard"}, Max: -1}

	for _, tc := range []struct {
		stage, action string
		grant         config.HookGrant
		source, reply string
	}{
		{"rcpt", "quarantine", named, "hook:scanner", "250 2.0.0 Queued"},
		{"data", "quarantine", named, "hook:scanner", "250 2.0.0 Queued"},
		{"data", "discard", named, "", "250 2.0.0 Message accepted"},
		{"data", "quarantine", grants("/action")[0], "", "451 4.3.0"},
	} {
		mu.Lock()
		stage, action = tc.stage, tc.action
		mu.Unlock()

		reg := hookRegistration(t, s, config.HookSub{Stages: []string{"rcpt", "data"}, Properties: []string{"/envelope"}, Grants: []config.HookGrant{tc.grant}, OnFailure: "tempfail"})

		addrs, st := pipelineWith(t, func(ic *config.Instance) {
			ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
			ic.RcptRules = []config.RcptRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
			ic.RcptDefault = "permit"
			ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
		}, nil)

		c := dial(t, addrs["mx"])
		c.ehlo()

		h, got := heldAs(t, c, st, "a@example.org", "user@example.test", holdContent)
		if h == nil {
			h = &queue.AcceptHold{}
		}

		if !strings.HasPrefix(got, tc.reply) || h.Source != tc.source {
			t.Errorf("%s at %s: %q, hold %+v", tc.action, tc.stage, got, h)
		}
	}
}

// TestHoldText: a filter's text is cut to what every role accepts, never in
// the middle of a character.
func TestHoldText(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "plain text": "plain text", "a\tb\x00c": "a?b?c", "gr\u00fcn": "gr\u00fcn", strings.Repeat("\u00fc", 200): strings.Repeat("\u00fc", 128),
		"x" + strings.Repeat("\u00fc", 200): "x" + strings.Repeat("\u00fc", 127),
	} {
		if got := queuewire.HoldText(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}

	for h, ok := range map[*queuewire.Hold]bool{nil: true, {Source: "rule:x"}: true, {}: false, {Source: "a\n"}: false, {Source: "a", Reason: strings.Repeat("x", 257)}: false} {
		if queuewire.ValidHold(h) != ok {
			t.Errorf("%+v", h)
		}
	}
}

// TestHookRcptAction (M14, draft-03 §6.4): at rcpt a scanner's quarantine and
// discard count for an accepted recipient only; a discarded one gets 250 and a
// recorded end without a report, and is shown so at data.
func TestHookRcptAction(t *testing.T) {
	var (
		mu     sync.Mutex
		action string
		shown  []string
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		env, _ := body["envelope"].(map[string]any)
		to, _ := env["to"].([]any)

		if body["stage"] == "data" {
			shown = nil

			for _, r := range to {
				m, _ := r.(map[string]any)
				shown = append(shown, m["status"].(string))
			}

			return 204, ""
		}

		if m, _ := to[len(to)-1].(map[string]any); m["address"] == "user@example.test" {
			return 200, `[{"op":"replace","path":"/action","value":"` + action + `"}]`
		}

		return 204, ""
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"rcpt", "data"}, Properties: []string{"/envelope"}, OnFailure: "tempfail",
		Grants: []config.HookGrant{{Path: "/action", Values: []string{"quarantine", "discard"}, Max: -1}}})

	for _, tc := range []struct {
		action, late string // the scanner's action, a rule after it
		want, status string
		held         bool
	}{
		{"discard", "OK", "user-,other", "discarded,accepted", false},
		{"discard", "REJECT", "other", "failed,accepted", false},
		{"quarantine", "OK", "user,other", "accepted,accepted", true},
		{"quarantine", "REJECT", "other", "failed,accepted", false},
	} {
		mu.Lock()
		action = tc.action
		mu.Unlock()

		addrs, st := pipelineWith(t, func(ic *config.Instance) {
			removalConfig(ic)

			ic.Maps["late"] = config.LookupMap{Type: "static", Entries: map[string][]string{"user@example.test": {tc.late}}}
			ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
			ic.RcptRules = []config.RcptRule{
				{ID: "hook", Mode: "enforce", HookRef: "scanner"},
				{ID: "late", Mode: "enforce", Use: "access_map", MapRef: "late"},
			}
			ic.RcptDefault = "permit"
			ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
		}, nil)

		c := dial(t, addrs["mx"])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

		want := "250 "
		if tc.late == "REJECT" {
			want = "550 "
		}

		expect(t, c.cmd("RCPT TO:<user@example.test>"), want)
		expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")

		got := sendMessage(t, c, holdContent)
		expect(t, got, "250 2.0.0 Queued as ")

		j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
		if ends(j) != tc.want || (j.Env.Hold != nil) != tc.held {
			t.Errorf("%s then %s: %s, hold %+v", tc.action, tc.late, ends(j), j.Env.Hold)
		}

		mu.Lock()
		if strings.Join(shown, ",") != tc.status {
			t.Errorf("%s then %s: shown %v", tc.action, tc.late, shown)
		}
		mu.Unlock()
	}
}

// TestHookRelax (M14.1, draft-03 §6.3): a scanner sees a quarantine set before
// it, by a rule or another scanner, with who set it. With relax it may lift
// any; without, it may only move its own chain's to a discard.
func TestHookRelax(t *testing.T) {
	var (
		mu     sync.Mutex
		answer string
		shown  string
	)

	first := startHookScanner(t, func(map[string]any) (int, string) {
		return 200, `[{"op":"replace","path":"/action","value":"quarantine"}]`
	})
	second := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		shown = body["action"].(string) + " by " + body["decidedBy"].(string)

		return 200, `[{"op":"replace","path":"/action","value":"` + answer + `"}]`
	})

	for _, tc := range []struct {
		rule, relax  bool
		answer       string
		reply, shown string
		held         bool
	}{
		{true, true, "accept", "250 2.0.0 Queued", "quarantine by mta", false},
		{true, false, "accept", "451 ", "quarantine by mta", false},
		{true, false, "discard", "250 2.0.0 Queued", "quarantine by mta", true},
		{true, true, "discard", "250 2.0.0 Message accepted", "quarantine by mta", false},
		{false, true, "accept", "250 2.0.0 Queued", "quarantine by one", false},
		{false, false, "discard", "250 2.0.0 Message accepted", "quarantine by one", false},
		{false, false, "quarantine", "250 2.0.0 Queued", "quarantine by one", true},
	} {
		mu.Lock()
		answer = tc.answer
		mu.Unlock()

		grant := config.HookGrant{Path: "/action", Values: []string{"accept", "quarantine", "discard"}, Max: -1, Relax: tc.relax}
		one := hookRegistration(t, first, config.HookSub{Stages: []string{"data"}, OnFailure: "tempfail", Grants: []config.HookGrant{grant}})
		one.Label = "one"
		two := hookRegistration(t, second, config.HookSub{Stages: []string{"data"}, OnFailure: "tempfail", Grants: []config.HookGrant{grant}})

		addrs, st := pipelineWith(t, func(ic *config.Instance) {
			ic.HookRegistrations = map[string]config.HookRegistration{"one": one, "two": two}

			before := config.StageRule{ID: "one", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "one"}
			if tc.rule {
				before.HookRef, before.Action = "", "hold"
			}

			ic.EndOfMessageRules = []config.StageRule{before, {ID: "two", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "two"}}
		}, nil)

		c := dial(t, addrs["mx"])
		c.ehlo()

		h, got := heldAs(t, c, st, "a@example.org", "user@example.test", holdContent)

		mu.Lock()
		if !strings.HasPrefix(got, tc.reply) || (h != nil) != tc.held || shown != tc.shown {
			t.Errorf("%+v: %q, hold %+v, shown %q", tc, got, h, shown)
		}
		mu.Unlock()
	}
}
