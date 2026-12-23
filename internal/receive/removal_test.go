package receive

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// ends describes each recipient: its address and, for a removed one, who
// removed it, with ! where the sender gets a report.
func ends(j queue.Job) string {
	var out []string

	for i, r := range j.Env.Recipients {
		e := strings.TrimSuffix(r.Effective, "@example.test")

		if info := j.Rcpts[i]; info.State == queue.StateFailed && info.Reason == queue.ReasonRemoved {
			e += "-"
			if info.ReportPending {
				e += "!"
			}
		}

		out = append(out, e)
	}

	return strings.Join(out, ",")
}

// origins names the RCPTs each recipient serves with their NOTIFY.
func origins(j queue.Job) string {
	var out []string

	for _, r := range j.Env.Recipients {
		var vias []string

		for _, v := range r.Via {
			vias = append(vias, strings.TrimSuffix(strconv.Itoa(v.Origin)+":"+v.Notify, ":"))
		}

		out = append(out, strings.Join(vias, "+"))
	}

	return strings.Join(out, " ")
}

func removalConfig(ic *config.Instance) {
	ic.Maps = map[string]config.LookupMap{
		"users":   {Type: "static", Entries: map[string][]string{"user@example.test": {"1"}, "other@example.test": {"1"}, "extra@example.test": {"1"}, "team@example.test": {"1"}}},
		"aliases": {Type: "static", Entries: map[string][]string{"team@example.test": {"user@example.test", "extra@example.test"}}},
	}
	ic.InboundDomains[0].RecipientsMap = "users"
	ic.AliasMap = "aliases"
	ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
}

// removalSender sends one message to the recipients and returns the reply.
func removalSender(t *testing.T, addr string) func(rcpts ...string) string {
	return func(rcpts ...string) string {
		t.Helper()

		c := dial(t, addr)
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

		for _, r := range rcpts {
			user, opt, _ := strings.Cut(r, " ")
			expect(t, c.cmd(strings.TrimSpace("RCPT TO:<"+user+"@example.test> "+opt)), "250 ")
		}

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}
}

// TestMilterRemoval (M13.2): DELRCPT ends an accepted recipient with a
// report as NOTIFY asks for it, none where the filter names another recipient
// instead or may discard; an unknown address changes nothing; without any
// recipient left nothing is published.
func TestMilterRemoval(t *testing.T) {
	for _, silent := range []bool{false, true} {
		var (
			mu   sync.Mutex
			mods []miltertest.Packet
		)

		f := miltertest.Start(t, miltertest.Options{
			Actions: milter.ActAddRcpt | milter.ActDelRcpt,
			Answer: func(e miltertest.Event) []miltertest.Packet {
				mu.Lock()
				defer mu.Unlock()

				if e.Cmd == 'E' {
					return append(slices.Clone(mods), miltertest.Continue)
				}

				return []miltertest.Packet{miltertest.Continue}
			},
		})

		addrs, st := pipelineWith(t, func(ic *config.Instance) {
			removalConfig(ic)

			m := milterConfig(f)
			m.Permissions = config.MilterPermissions{ChangeRecipients: true}
			ic.MilterFilters = map[string]config.MilterFilter{"m": m}
			ic.EndOfMessageRules = []config.StageRule{{ID: "envelope", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}

			if silent {
				ic.DiscardSources = []config.FilterSource{{MilterRef: "m", Stage: "inbound.end_of_message"}}
			}
		}, nil)

		send := removalSender(t, addrs["mx"])

		mark := "!"
		if silent {
			mark = ""
		}

		for _, tc := range []struct {
			rcpts []string
			mods  []miltertest.Packet
			want  string
		}{
			{[]string{"user", "other"}, []miltertest.Packet{miltertest.DelRcpt("<user@example.test>")}, "user-" + mark + ",other"},
			{[]string{"user", "other"}, []miltertest.Packet{miltertest.DelRcpt("user@example.test")}, "user-" + mark + ",other"},
			{[]string{"user NOTIFY=NEVER", "other"}, []miltertest.Packet{miltertest.DelRcpt("<user@example.test>")}, "user-,other"},
			{[]string{"user", "other"}, []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.AddRcpt("<extra@example.test>")}, "user-,other,extra"},
			{[]string{"user"}, []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.AddRcpt("<user@example.test>")}, "user-,user"},
			{[]string{"user"}, []miltertest.Packet{miltertest.AddRcpt("<extra@example.test>"), miltertest.DelRcpt("<extra@example.test>")}, "user"},
			{[]string{"user"}, []miltertest.Packet{miltertest.DelRcpt("<nobody@example.test>")}, "user"},
			// An added recipient that goes again takes over nothing.
			{[]string{"user", "other"}, []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.AddRcpt("<extra@example.test>"), miltertest.DelRcpt("<extra@example.test>")}, "user-" + mark + ",other"},
			// The alias ends with a record of its own where another RCPT keeps
			// its mailbox.
			{[]string{"team", "user", "extra"}, []miltertest.Packet{miltertest.DelRcpt("<team@example.test>")}, "user,extra,user-" + mark},
		} {
			mu.Lock()
			mods = tc.mods
			mu.Unlock()

			got := send(tc.rcpts...)
			expect(t, got, "250 2.0.0 Queued as ")

			j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
			if !ok || ends(j) != tc.want {
				t.Errorf("%v silent=%t: %s, want %s", tc.rcpts, silent, ends(j), tc.want)
			}
		}

		mu.Lock()
		mods = []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.DelRcpt("<other@example.test>")}
		mu.Unlock()

		// The replacement takes over what the sender asked for (RFC 3461 §4.1).
		for _, tc := range [][3]string{
			{"user NOTIFY=NEVER", "", "0:NEVER -1:NEVER"},
			{"user NOTIFY=SUCCESS,FAILURE", "", "0:SUCCESS,FAILURE -1:SUCCESS,FAILURE"},
			{"user NOTIFY=NEVER", "other NOTIFY=SUCCESS", "0:NEVER 1:SUCCESS -1:SUCCESS"},
			{"user", "other NOTIFY=SUCCESS", "0 1:SUCCESS -1:DELAY,FAILURE,SUCCESS"},
		} {
			mu.Lock()
			mods = []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.DelRcpt("<other@example.test>"), miltertest.AddRcpt("<extra@example.test>")}
			mu.Unlock()

			got := send(slices.DeleteFunc([]string{tc[0], tc[1]}, func(s string) bool { return s == "" })...)

			j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
			if !ok || origins(j) != tc[2] {
				t.Errorf("%v: %s, %s", tc, origins(j), got)
			}
		}

		mu.Lock()
		mods = []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.DelRcpt("<other@example.test>")}
		mu.Unlock()

		want := "451 "
		if silent {
			want = "250 2.0.0 Message accepted"
		}

		expect(t, send("user", "other"), want)

		// The only recipient and what replaced it are gone.
		mu.Lock()
		mods = []miltertest.Packet{miltertest.DelRcpt("<user@example.test>"), miltertest.AddRcpt("<extra@example.test>"), miltertest.DelRcpt("<extra@example.test>")}
		mu.Unlock()

		expect(t, send("user"), want)
	}
}

// TestMilterDiscardStage (M13.1): the grant names the end of the message, so a
// DISCARD of the same filter at RCPT refuses.
func TestMilterDiscardStage(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'R' {
			return []miltertest.Packet{miltertest.Discard}
		}

		return []miltertest.Packet{miltertest.Continue}
	}})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.DiscardSources = []config.FilterSource{{MilterRef: "m", Stage: "inbound.end_of_message"}}
		ic.RcptRules = append([]config.RcptRule{{ID: "m", MilterRef: "m"}}, ic.RcptRules...)
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "550 ")
}

// TestHookRecipientDiscard (M13.2): a scanner discards a recipient at data
// where a grant names it, without a report, and a later scanner sees the
// status; a rejected RCPT in between does not shift the recipients.
func TestHookRecipientDiscard(t *testing.T) {
	var (
		mu    sync.Mutex
		patch string
		later []string
	)

	first := startHookScanner(t, func(map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		return 200, patch
	})
	second := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		later = nil

		env, _ := body["envelope"].(map[string]any)
		to, _ := env["to"].([]any)

		for _, r := range to {
			m, _ := r.(map[string]any)
			later = append(later, strings.TrimSuffix(m["address"].(string), "@example.test")+"="+m["status"].(string))
		}

		return 200, "[]"
	})

	sub := config.HookSub{Stages: []string{"data"}, Properties: []string{"/envelope"}, OnFailure: "tempfail",
		Grants: []config.HookGrant{{Path: "/envelope/to/*/status", Values: []string{"discarded"}, Max: -1}}}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		removalConfig(ic)

		ic.HookRegistrations = map[string]config.HookRegistration{"one": hookRegistration(t, first, sub), "two": hookRegistration(t, second, config.HookSub{Stages: []string{"data"}, Properties: []string{"/envelope"}, OnFailure: "tempfail"})}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "one", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "one"},
			{ID: "two", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "two"},
		}
	}, nil)

	discard := func(i string) string {
		return `[{"op":"replace","path":"/envelope/to/` + i + `/status","value":"discarded"}]`
	}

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
		expect(t, c.cmd("RCPT TO:<nobody@example.test>"), "550 ")
		expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}

	got := send(discard("2"))
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if ends(j) != "user,other-" {
		t.Errorf("recipients %s", ends(j))
	}

	mu.Lock()
	seen := strings.Join(later, ",")
	mu.Unlock()

	if seen != "user=accepted,nobody=failed,other=discarded" {
		t.Errorf("the later scanner saw %s", seen)
	}

	if got := send(discard("1")); !strings.HasPrefix(got, "451 ") {
		t.Errorf("a refused recipient discarded: %s", got)
	}

	both := strings.TrimSuffix(discard("0"), "]") + "," + strings.TrimPrefix(discard("2"), "[")
	expect(t, send(both), "250 2.0.0 Message accepted")
}

// TestRemovalOfOrigins (M13.2): an RCPT that is an alias takes its targets
// with it, except one that another RCPT still reaches, and a Lua ID keeps its
// meaning.
func TestRemovalOfOrigins(t *testing.T) {
	via := func(o int, addr string) queuewire.Via { return queuewire.Via{Origin: o, Address: addr} }
	v := envView{received: "a@example.org", accepted: []string{"user@b.test", "extra@b.test"}, origins: 2, final: []cleanupwire.Recipient{
		{Effective: "user@b.test", Via: []queuewire.Via{via(0, "team@b.test"), via(1, "user@b.test")}},
		{Effective: "extra@b.test", Via: []queuewire.Via{via(0, "team@b.test")}},
	}}

	w, err := v.apply([]luaapi.Change{{Op: opRemoveAddress, Address: "team@b.test"}})
	if err != nil || strings.Join(w.addresses(), ",") != "user@b.test" || !w.originGone(0) || w.originGone(1) || w.left() != 1 {
		t.Fatalf("alias: %+v %v", w, err)
	}

	if w, err = w.apply([]luaapi.Change{{Op: opRemoveAddress, Address: "user@b.test"}}); err != nil || w.left() != 0 || !w.originGone(1) {
		t.Fatalf("both: %+v %v", w, err)
	}

	w, err = v.apply([]luaapi.Change{{Op: opRemove, ID: "r1"}, {Op: "add_recipient", Address: "z@b.test"}, {Op: opRemove, ID: "r3"}})
	if err != nil || strings.Join(w.addresses(), ",") != "extra@b.test" || w.originGone(0) || !w.originGone(1) {
		t.Fatalf("IDs: %+v %v", w, err)
	}
}

// TestRemovedOriginCopies (M13.2): a removed RCPT causes no recipient copy,
// and the others keep their numbers.
func TestRemovedOriginCopies(t *testing.T) {
	r := &rules{bcc: []bccRule{{id: "r", source: "recipient", m: lookup.Static{"@b.test": {"copy@c.test"}}, allowed: []string{"c.test"}}}}

	origins := []origin{{received: "team@b.test", canonical: "team@b.test", gone: true}, {received: "user@b.test", canonical: "user@b.test"}}

	c, ok := r.copies(t.Context(), "a@example.org", "", origins)
	if !ok || len(c) != 1 || len(c[0].Via) != 1 || c[0].Via[0].Origin != 1 {
		t.Errorf("copies: %+v %t", c, ok)
	}
}

// TestHookAddressChange (M14, draft-03 §6.5): a scanner gives the sender another
// address at mail and a recipient one at rcpt and again at data. The recipient
// keeps its place and shows the address of RCPT TO; the new one is resolved
// like an added one and takes over NOTIFY. A refused RCPT leaves no change, and
// parameters are not the scanner's.
func TestHookAddressChange(t *testing.T) {
	var (
		mu     sync.Mutex
		atData string
		shown  []string
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		env, _ := body["envelope"].(map[string]any)
		from, _ := env["from"].(map[string]any)
		to, _ := env["to"].([]any)

		switch body["stage"] {
		case "mail":
			return 200, `[{"op":"replace","path":"/envelope/from/address","value":"b@example.org"}]`
		case "rcpt":
			last, _ := to[len(to)-1].(map[string]any)
			if last["address"] == "user@example.test" || last["address"] == "nobody@example.test" {
				return 200, `[{"op":"replace","path":"/envelope/to/` + strconv.Itoa(len(to)-1) + `/address","value":"extra@example.test"}]`
			}

			return 204, ""
		}

		shown = append([]string{from["address"].(string)}, rcptViews(to)...)

		if atData != "" {
			return 200, atData
		}

		return 204, ""
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"mail", "rcpt", "data"}, Properties: []string{"/envelope"}, OnFailure: "tempfail",
		Grants: []config.HookGrant{{Path: "/envelope/from/address", Max: -1}, {Path: "/envelope/to/*/address", Max: -1}, {Path: "/envelope/to/*/parameters", Max: -1}, {Path: "/envelope/to/*/status", Values: []string{"discarded"}, Max: -1}}})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		removalConfig(ic)

		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.MailFromRules = []config.MailFromRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.RcptRules = append([]config.RcptRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}, ic.RcptRules...)
		ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
	}, nil)

	run := func(data string) string {
		t.Helper()

		mu.Lock()
		atData = data
		mu.Unlock()

		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<nobody@example.test>"), "550 ")
		expect(t, c.cmd("RCPT TO:<user@example.test> NOTIFY=NEVER"), "250 ")

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}

	job := func(got string) queue.Job {
		t.Helper()
		expect(t, got, "250 2.0.0 Queued as ")

		j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))

		return j
	}

	checkReplaced(t, func(data string) queue.Job { return job(run(data)) }, func() string { return strings.Join(shown, " ") })

	for name, p := range map[string]string{
		"a refused RCPT": `[{"op":"replace","path":"/envelope/to/1/address","value":"extra@example.test"}]`,
		"no mailbox":     `[{"op":"replace","path":"/envelope/to/0/address","value":"postmaster"}]`,
		"no directory":   `[{"op":"replace","path":"/envelope/to/0/address","value":"nobody@example.test"}]`,
		"parameters":     `[{"op":"add","path":"/envelope/to/0/parameters/NOTIFY","value":"NEVER"}]`,
	} {
		if got := run(p); !strings.HasPrefix(got, "451 ") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func rcptViews(to []any) []string {
	var out []string

	for _, r := range to {
		m, _ := r.(map[string]any)
		out = append(out, fmt.Sprintf("%v/%v/%v/%v", m["address"], m["originalRecipient"], m["status"], m["decidedBy"]))
	}

	return out
}

// checkReplaced: a replaced recipient keeps its RCPT's place in the message.
func checkReplaced(t *testing.T, sent func(data string) queue.Job, shown func() string) {
	t.Helper()

	j := sent("")
	if ends(j) != "other,extra" || origins(j) != "0 1:NEVER" || j.Env.Recipients[1].Original != "user@example.test" || j.Env.From != "a@example.org" || j.Env.Sender != "b@example.org" {
		t.Errorf("replaced at rcpt: %s, %s, from %s for %s", ends(j), origins(j), j.Env.Sender, j.Env.From)
	}

	if got := shown(); got != "b@example.org other@example.test/<nil>/accepted/mta nobody@example.test/<nil>/failed/mta extra@example.test/user@example.test/accepted/scan" {
		t.Errorf("shown at data: %s", got)
	}

	if j := sent(`[{"op":"replace","path":"/envelope/to/2/address","value":"team@example.test"}]`); ends(j) != "other,user,extra" || origins(j) != "0 1:NEVER 1:NEVER" {
		t.Errorf("replaced again: %s", ends(j))
	}

	// Another RCPT that wants to be told keeps a path of its own (RFC 3461).
	if j := sent(`[{"op":"replace","path":"/envelope/to/0/address","value":"extra@example.test"}]`); ends(j) != "extra,extra" || origins(j) != "1:NEVER 0" {
		t.Errorf("two for one mailbox: %s, %s", ends(j), origins(j))
	}

	if j := sent(`[{"op":"replace","path":"/envelope/to/2/status","value":"discarded"}]`); ends(j) != "other,user-" {
		t.Errorf("discarded after all: %s", ends(j))
	}
}

// TestHookChangesCarryOn (M14, draft-03 §§6.2, 6.5): the scanners after one that
// changed the sender or the recipient under way see the envelope as changed, and
// their filters judge the same.
func TestHookChangesCarryOn(t *testing.T) {
	var shown atomic.Value

	first := startHookScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] == "mail" {
			return 200, `[{"op":"replace","path":"/envelope/from/address","value":"b@example.org"}]`
		}

		return 200, `[{"op":"replace","path":"/envelope/to/0/address","value":"extra@example.test"}]`
	})
	second := startHookScanner(t, func(body map[string]any) (int, string) {
		env, _ := body["envelope"].(map[string]any)
		to, _ := env["to"].([]any)
		shown.Store(strings.Join(rcptViews(to), " "))

		return 204, ""
	})

	a := hookRegistration(t, first, config.HookSub{Stages: []string{"mail", "rcpt"}, Properties: []string{"/envelope"}, OnFailure: "tempfail",
		Grants: []config.HookGrant{{Path: "/envelope/from/address", Max: -1}, {Path: "/envelope/to/*/address", Max: -1}}})
	b := hookRegistration(t, second, config.HookSub{Stages: []string{"rcpt"}, Properties: []string{"/envelope"}, OnFailure: "tempfail",
		Filter: config.HookFilter{HookCondition: config.HookCondition{EnvelopeFrom: "b@example.org", EnvelopeTo: "extra@example.test"}}})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		removalConfig(ic)

		ic.HookRegistrations = map[string]config.HookRegistration{"first": a, "second": b}
		ic.MailFromRules = []config.MailFromRule{{ID: "hook", Mode: "enforce", HookRef: "first"}}
		ic.RcptRules = append([]config.RcptRule{{ID: "one", Mode: "enforce", HookRef: "first"}, {ID: "two", Mode: "enforce", HookRef: "second"}}, ic.RcptRules...)
	}, nil)

	c := dial(t, addrs["mx"])
	defer func() { _ = c.c.Close() }()

	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	if got := shown.Load(); got != "extra@example.test/user@example.test/pending/scan" {
		t.Errorf("the second scanner saw %v", got)
	}
}
