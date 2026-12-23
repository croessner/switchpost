package receive

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// luaEnvelopePolicy changes the envelope by the message's subject.
const luaEnvelopePolicy = `
local p = { inbound = {} }

function p.inbound.rcpt(ctx, params)
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_message(ctx, params)
  local subject = ""
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" then subject = h.value end
  end
  local ops = {
    { "add", { { op = "add_recipient", address = "extra@example.test" } } },
    { "quoted", { { op = "add_recipient", address = "\"x y\"@example.test" } } },
    { "sender", { { op = "set_sender", address = "b@example.org" } } },
    { "renamed", { { op = "add_recipient", address = "renamed@example.test" } } },
    { "team", { { op = "add_recipient", address = "team@example.test" } } },
    { "team-extra", { { op = "add_recipient", address = "team@example.test" }, { op = "add_recipient", address = "extra@example.test" } } },
    { "extra-team", { { op = "add_recipient", address = "extra@example.test" }, { op = "add_recipient", address = "team@example.test" } } },
    { "twice", { { op = "add_recipient", address = "extra@example.test" }, { op = "add_recipient", address = "extra@EXAMPLE.test" } } },
    { "blocked", { { op = "add_recipient", address = "trap@example.test" } } },
    { "null", { { op = "set_sender", address = "" } } },
    { "relay", { { op = "add_recipient", address = "x@elsewhere.test" } } },
    { "away", { { op = "add_recipient", address = "away@example.test" } } },
    { "unknown", { { op = "add_recipient", address = "nobody@example.test" } } },
    { "bad", { { op = "add_recipient", address = "not an address" } } },
    { "route", { { op = "add_recipient", address = "@a.test:x@example.test" } } },
    { "denied", { { op = "set_sender", address = "c@example.org" } } },
  }
  local changes = nil
  for _, o in ipairs(ops) do
    if subject == o[1] or subject == " " .. o[1] then changes = o[2] end
  end
  if changes == nil then
    return { action = "continue", reason = "tagged" }
  end
  return { action = "edit", reason = "tagged", changes = changes }
end

return p
`

// TestLuaEnvelopeChanges (M3.4 WP-9b): a Lua binding at the end of the
// message adds and removes recipients and sets the sender; receive
// resolves the changed envelope again (directory, static relay and RCPT
// rules for the address and its canonical target, static MAIL rules) before cleanup sees it. An invalid result takes the
// binding's error policy, a refused address defers, and nothing is
// queued in either case.
func TestLuaEnvelopeChanges(t *testing.T) {
	mutate := luaInstance(t, luaEnvelopePolicy)
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)

		b := ic.LuaBindings["tag"]
		b.Read = []string{"sender", "recipients", "headers"}
		b.Operations = []string{"add_header", "set_sender", "add_recipient"}
		b.Params, b.ParamSchema = nil, nil
		ic.LuaBindings["tag"] = b
		ic.Maps["users"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"user@example.test": {"1"}, "other@example.test": {"1"}, "extra@example.test": {"1"}, "\"x y\"@example.test": {"1"}, "trap@example.test": {"1"},
		}}
		ic.Maps["rcpt-access"] = config.LookupMap{Type: "static", Entries: map[string][]string{"trap@example.test": {"REJECT spam trap"}}}
		ic.RcptRules = append(ic.RcptRules, config.RcptRule{ID: "access", Mode: "enforce", Use: "access_map", MapRef: "rcpt-access"})
		ic.Maps["sender-copies"] = config.LookupMap{Type: "static", Entries: map[string][]string{"a@example.org": {"arch-a@company.test"}, "b@example.org": {"arch-b@company.test"}}}
		ic.Maps["rcpt-copies"] = config.LookupMap{Type: "static", Entries: map[string][]string{"extra@example.test": {"desk@company.test"}, "other@example.test": {"rec-o@company.test"}}}
		ic.BccRules = []config.BccRule{
			{ID: "out", Source: "sender", Key: "canonical", MapRef: "sender-copies", AllowedDomains: []string{"company.test"}, Route: "hub"},
			{ID: "in", Source: "recipient", Key: "original", MapRef: "rcpt-copies", AllowedDomains: []string{"company.test"}, Route: "hub"},
		}
		ic.InboundDomains[0].RecipientsMap = "users"
		ic.Maps["rcpt-names"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"away@example.test": {"x@elsewhere.test"}, "renamed@example.test": {"extra@example.test"},
		}}
		ic.CanonicalClasses, ic.CanonicalRcptMap = []string{"envelope_recipient"}, "rcpt-names"
		ic.Maps["aliases"] = config.LookupMap{Type: "static", Entries: map[string][]string{"team@example.test": {"extra@example.test"}}}
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
		ic.MailFromRules = []config.MailFromRule{{ID: "no-c", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"c@example.org"}}, Action: "reject"}}
	}, nil)

	var c *smtpClient

	send := func(subject string) string {
		t.Helper()

		// A fresh session each time: deferrals count as errors.
		if c != nil {
			_ = c.c.Close()
		}

		c = dial(t, addrs["mx"])
		c.ehlo()

		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")

		return sendMessage(t, c, "Subject: "+subject+"\r\n\r\nbody\r\n")
	}

	job := func(subject string) queue.Envelope {
		t.Helper()

		got := send(subject)
		expect(t, got, "250 2.0.0")

		j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
		if !ok {
			t.Fatalf("%s: no job", subject)
		}

		return j.Env
	}

	checkEditedJobs(t, job)

	for _, subject := range []string{"null", "relay", "away", "unknown", "bad", "route", "denied", "blocked"} {
		if got := send(subject); !strings.HasPrefix(got, "4") {
			t.Errorf("%s: %q", subject, got)
		}
	}

	qids := map[queue.QueueID]bool{}
	for _, cd := range st.Select(100, func(*filestore.Candidate) bool { return true }) {
		qids[cd.QID] = true
	}

	if len(qids) != 8 {
		t.Fatalf("%d messages, want the eight valid changes", len(qids))
	}
}

// checkEditedJobs checks the envelopes of the valid changes: the
// received sender stays the report target, the copies follow the
// resulting envelope.
func checkEditedJobs(t *testing.T, job func(string) queue.Envelope) {
	t.Helper()

	visible := func(e queue.Envelope) []string {
		var out []string

		for _, r := range e.Recipients {
			out = append(out, r.Effective)
		}

		return out
	}

	checkAdded(t, job("add"))

	if e := job("quoted"); len(e.Recipients) != 5 || e.Recipients[2].Effective != "\"x y\"@example.test" {
		t.Errorf("quoted: %+v", e.Recipients)
	}

	// The outbound sender changes, the report target does not; the old
	// sender's copy is gone.
	if e := job("sender"); e.From != "a@example.org" || e.Sender != "b@example.org" ||
		strings.Join(visible(e), ",") != "user@example.test,other@example.test,arch-b@company.test,rec-o@company.test" {
		t.Errorf("sender: %q %q %v", e.From, e.Sender, visible(e))
	}

	// An address added twice is handed off once.
	if e := job("twice"); len(e.Recipients) != 6 {
		t.Errorf("twice: %v", visible(e))
	}

	// A canonical target is resolved like the address itself.
	if e := job("renamed"); len(e.Recipients) < 3 || e.Recipients[2].Original != "renamed@example.test" || e.Recipients[2].Effective != "extra@example.test" || e.Recipients[2].Via[0].Expanded {
		t.Errorf("renamed: %+v", e.Recipients)
	}

	checkEditedAlias(t, job)
}

// checkEditedAlias: an alias target of an added address records the
// expansion (M6.1).
func checkEditedAlias(t *testing.T, job func(string) queue.Envelope) {
	t.Helper()

	if e := job("team"); len(e.Recipients) < 3 || e.Recipients[2].Original != "team@example.test" || e.Recipients[2].Effective != "extra@example.test" ||
		e.Recipients[2].Via[0].Rule != "edit" || !e.Recipients[2].Via[0].Expanded {
		t.Errorf("team: %+v", e.Recipients)
	}

	// Named directly as well, the mailbox is no pure alias target, in
	// either order of the edits.
	for _, subject := range []string{"team-extra", "extra-team"} {
		if e := job(subject); len(e.Recipients) < 3 || e.Recipients[2].Effective != "extra@example.test" || e.Recipients[2].Via[0].Expanded {
			t.Errorf("%s: %+v", subject, e.Recipients)
		}
	}
}

// checkAdded checks an added recipient and the copies: arch-a is the
// sender copy, rec-o the copy of the second RCPT, desk the copy of the
// added address.
func checkAdded(t *testing.T, e queue.Envelope) {
	t.Helper()

	var got []string
	for _, r := range e.Recipients {
		got = append(got, r.Effective)
	}

	if strings.Join(got, ",") != "user@example.test,other@example.test,extra@example.test,arch-a@company.test,rec-o@company.test,desk@company.test" ||
		len(e.Recipients[2].Via) != 1 || e.Recipients[2].Via[0].Rule != "edit" || e.Recipients[2].Via[0].Expanded || e.Recipients[2].Via[0].Origin != queuewire.NoOrigin ||
		e.Recipients[4].Via[0].Origin != 1 || e.Recipients[5].Via[0].Origin != queuewire.NoOrigin {
		t.Errorf("add: %+v", e.Recipients)
	}
}

// TestEnvelopeView: a later entry sees the earlier changes; a sender
// for the null reverse-path and a non-mailbox address are invalid.
func TestEnvelopeView(t *testing.T) {
	v := envView{received: "a@example.org", sender: "a@example.org", accepted: []string{"x@example.test"}}

	w, err := v.apply([]luaapi.Change{{Op: "add_recipient", Address: "z@example.test"}, {Op: "set_sender", Address: "b@example.org"}})
	if err != nil || strings.Join(w.addresses(), ",") != "x@example.test,z@example.test" || w.sender != "b@example.org" || !w.senderChanged || len(v.added) != 0 {
		t.Fatalf("view: %+v %v", w, err)
	}

	for name, c := range map[string][]luaapi.Change{
		"no mailbox":  {{Op: "add_recipient", Address: "postmaster"}},
		"route":       {{Op: "add_recipient", Address: "@a.test:x@b.test"}},
		"null sender": {{Op: "set_sender", Address: ""}},
		"no such ID":  {{Op: "remove_recipient", ID: "r2"}},
		"not an ID":   {{Op: "remove_recipient", ID: "r01"}},
		"twice":       {{Op: "remove_recipient", ID: "r1"}, {Op: "remove_recipient", ID: "r1"}},
	} {
		if _, err := v.apply(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	null := envView{accepted: []string{"x@example.test"}}
	if _, err := null.apply([]luaapi.Change{{Op: "set_sender", Address: "b@example.org"}}); err == nil {
		t.Error("sender for the null reverse-path accepted")
	}
}

// TestMilterEnvelopeChanges (M3.4 WP-9c): a filter granted
// change_sender and change_recipients sets the outbound sender and adds
// recipients, resolved again like a Lua change; a deletion of the only
// recipient, the null sender, ESMTP arguments and an unresolvable address defer.
func TestMilterEnvelopeChanges(t *testing.T) {
	var (
		mu   sync.Mutex
		mods []miltertest.Packet
	)

	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActChgFrom | milter.ActAddRcpt | milter.ActDelRcpt,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'E' {
				mu.Lock()
				defer mu.Unlock()

				return append(slices.Clone(mods), miltertest.Continue)
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"users": {Type: "static", Entries: map[string][]string{
			"user@example.test": {"1"}, "extra@example.test": {"1"},
		}}}
		ic.InboundDomains[0].RecipientsMap = "users"
		m := milterConfig(f)
		m.Permissions = config.MilterPermissions{ChangeSender: true, ChangeRecipients: true}
		ic.MilterFilters = map[string]config.MilterFilter{"m": m}
		ic.EndOfMessageRules = []config.StageRule{{ID: "envelope", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}
	}, nil)

	send := func(ps ...miltertest.Packet) string {
		t.Helper()

		mu.Lock()
		mods = ps
		mu.Unlock()

		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}

	got := send(miltertest.AddRcpt("<extra@example.test>"), miltertest.ChgFrom("<b@example.org>"))
	expect(t, got, "250 2.0.0")

	j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if !ok || j.Env.From != "a@example.org" || j.Env.Sender != "b@example.org" || len(j.Env.Recipients) != 2 ||
		j.Env.Recipients[1].Effective != "extra@example.test" || j.Env.Recipients[1].Via[0].Rule != "edit" {
		t.Fatalf("milter envelope: %+v", j.Env)
	}

	for name, ps := range map[string][]miltertest.Packet{
		"delete":    {miltertest.DelRcpt("<user@example.test>")},
		"null":      {miltertest.ChgFrom("<>")},
		"arguments": {{Cmd: 'e', Data: []byte("<b@example.org>\x00SIZE=10\x00")}},
		"unknown":   {miltertest.AddRcpt("<nobody@example.test>")},
		"bracket":   {miltertest.AddRcpt("<extra@example.test")},
	} {
		if got := send(ps...); !strings.HasPrefix(got, "4") {
			t.Errorf("%s: %q", name, got)
		}
	}

	if n := len(st.Select(100, func(*filestore.Candidate) bool { return true })); n != 1 {
		t.Fatalf("%d jobs, want the valid change only", n)
	}
}

// TestHookEnvelopeChanges (M3.4 WP-9c): a data-stage scanner granted
// /envelope/from/address and /envelope/to/* sets the outbound sender and
// appends recipients, resolved again like a Lua change; it sees the
// recipients an earlier Milter added. Discarding an existing recipient,
// sender parameters and an appended recipient with parameters make the
// result invalid, so the failure policy defers.
func TestHookEnvelopeChanges(t *testing.T) {
	var (
		mu    sync.Mutex
		patch string
		shown []any
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		env, _ := body["envelope"].(map[string]any)
		shown, _ = env["to"].([]any)

		return 200, patch
	})
	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, Properties: []string{"/envelope"},
		Grants: grants("/envelope/from/address", "/envelope/to/*"), OnFailure: "tempfail"})

	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddRcpt,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'E' {
				return []miltertest.Packet{miltertest.AddRcpt("<other@example.test>"), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"users": {Type: "static", Entries: map[string][]string{
			"user@example.test": {"1"}, "other@example.test": {"1"}, "extra@example.test": {"1"},
		}}}
		ic.InboundDomains[0].RecipientsMap = "users"
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		m := milterConfig(f)
		m.Permissions = config.MilterPermissions{ChangeRecipients: true}
		ic.MilterFilters = map[string]config.MilterFilter{"m": m}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "milter", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"},
			{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"},
		}
	}, nil)

	send := func(p string) string {
		t.Helper()

		mu.Lock()
		patch = p
		mu.Unlock()

		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}

	got := send(`[{"op":"add","path":"/envelope/to/-","value":{"address":"extra@example.test","parameters":{},"status":"accepted"}},` +
		`{"op":"replace","path":"/envelope/from/address","value":"b@example.org"}]`)
	expect(t, got, "250 2.0.0")

	j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if !ok || j.Env.From != "a@example.org" || j.Env.Sender != "b@example.org" || len(j.Env.Recipients) != 3 ||
		j.Env.Recipients[1].Effective != "other@example.test" || j.Env.Recipients[2].Effective != "extra@example.test" {
		t.Fatalf("hook envelope: %+v", j.Env)
	}

	mu.Lock()
	n := len(shown)
	mu.Unlock()

	if n != 2 {
		t.Errorf("the scanner saw %d recipients, want the Milter's addition too", n)
	}

	for name, p := range map[string]string{
		"discard":     `[{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`,
		"parameters":  `[{"op":"add","path":"/envelope/from/parameters/SIZE","value":"10"}]`,
		"rcpt params": `[{"op":"add","path":"/envelope/to/-","value":{"address":"extra@example.test","parameters":{"NOTIFY":"NEVER"},"status":"accepted"}}]`,
		"unknown":     `[{"op":"add","path":"/envelope/to/-","value":{"address":"nobody@example.test","parameters":{},"status":"accepted"}}]`,
	} {
		if got := send(p); !strings.HasPrefix(got, "4") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestHookEnvelopeFollowUp: a later data scanner is
// selected by the staged envelope and sees the first scanner as the
// decider of the recipient it added; an invalid result with
// onFailure continue leaves neither its envelope nor its extension data
// behind.
func TestHookEnvelopeFollowUp(t *testing.T) {
	var mixed atomic.Bool

	first := startHookScanner(t, func(map[string]any) (int, string) {
		add := `{"op":"add","path":"/envelope/to/-","value":{"address":"extra@example.test","parameters":{},"status":"accepted"}}`
		if mixed.Load() {
			return 200, `[{"op":"add","path":"/ext/org.example.mail","value":{"seen":"yes"}},` + add +
				`,{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`
		}

		return 200, `[` + add + `]`
	})
	r1 := hookRegistration(t, first, config.HookSub{Stages: []string{"data"}, Properties: []string{"/envelope", "/ext"},
		Grants: grants("/envelope/to/*", "/ext"), OnFailure: "continue"})

	second := startHookScanner(t, func(map[string]any) (int, string) { return 200, `[]` })
	r2 := hookRegistration(t, second, config.HookSub{Stages: []string{"data"}, Filter: config.HookFilter{HookCondition: config.HookCondition{EnvelopeTo: "extra@example.test"}},
		Properties: []string{"/envelope"}, OnFailure: "tempfail"})
	r2.Label = "second"

	third := startHookScanner(t, func(map[string]any) (int, string) { return 200, `[]` })
	r3 := hookRegistration(t, third, config.HookSub{Stages: []string{"data"}, Properties: []string{"/ext"}, OnFailure: "tempfail"})
	r3.Label = "third"

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"users": {Type: "static", Entries: map[string][]string{
			"user@example.test": {"1"}, "extra@example.test": {"1"},
		}}}
		ic.InboundDomains[0].RecipientsMap = "users"
		ic.HookRegistrations = map[string]config.HookRegistration{"first": r1, "second": r2, "third": r3}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "first", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "first"},
			{ID: "second", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "second"},
			{ID: "third", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "third"},
		}
	}, nil)

	send := func() {
		t.Helper()

		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n"), "250 2.0.0")
	}

	send()

	reqs := second.requests()
	if len(reqs) != 1 {
		t.Fatalf("second scanner called %d times, want once for the added recipient", len(reqs))
	}

	env, _ := reqs[0]["envelope"].(map[string]any)
	to, _ := env["to"].([]any)
	added, _ := to[len(to)-1].(map[string]any)

	if len(to) != 2 || added["decidedBy"] != "scan" {
		t.Errorf("second scanner saw %v", to)
	}

	mixed.Store(true)
	send()

	if n := len(second.requests()); n != 1 {
		t.Errorf("second scanner called %d times; the invalid result added a recipient", n)
	}

	last := third.requests()
	if ext, _ := last[len(last)-1]["ext"].(map[string]any); ext["org.example.mail"] != nil {
		t.Errorf("extension data of an invalid result: %v", ext)
	}
}
