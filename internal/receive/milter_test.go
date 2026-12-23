package receive

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// milterConfig is a filter on the test socket with all header and body
// rights.
func milterConfig(f *miltertest.Filter) config.MilterFilter {
	return config.MilterFilter{
		Endpoint: "unix:" + f.Socket, Protocol: 6,
		Macros:      config.MilterMacros{Connect: map[string]config.MilterMacro{"sp_session_id": {From: "session.id"}}},
		Permissions: config.MilterPermissions{AddHeaders: true, ChangeHeaders: true, ChangeBody: true},
		Timeouts: config.MilterTimeouts{
			Connect: config.Duration(time.Second), Command: config.Duration(time.Second), EndOfMessage: config.Duration(2 * time.Second),
		},
	}
}

func sendMessage(t *testing.T, c *smtpClient, body string) string {
	t.Helper()

	expect(t, c.cmd("DATA"), "354")

	return c.cmd(body + ".")
}

// TestMilterStages: a filter at RCPT and at the end of message in one
// session. RCPT answers per recipient, a skipped RCPT is never replayed,
// the end of message sees the accepted envelope as context, its header
// and body changes reach the queue, RSET aborts the dialogue's message,
// and the standard and added macros arrive (ARCHITECTURE "Milter
// protocol 6 and standard macros").
func TestMilterStages(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddHeaders | milter.ActChgHeaders | milter.ActChgBody,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			switch {
			case e.Cmd == 'R' && e.Args[0] == "<bad@example.test>":
				return []miltertest.Packet{miltertest.Reject}
			case e.Cmd == 'R' && e.Args[0] == "<later@example.test>":
				return []miltertest.Packet{miltertest.Tempfail}
			case e.Cmd == 'E':
				return []miltertest.Packet{
					miltertest.AddHeader("X-Spam", "no"),
					miltertest.ChgHeader(1, "Subject", "changed"),
					miltertest.ReplBody([]byte("new body\n")),
					miltertest.Continue,
				}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["mx"] = withService(ic.Listeners["mx"], "MX")
		ic.MilterFilters = map[string]config.MilterFilter{"rspamd": milterConfig(f)}
		ic.RcptRules = []config.RcptRule{
			{ID: "vip", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"vip.example.test"}}, Action: "permit"},
			{ID: "filter", Mode: "enforce", MilterRef: "rspamd"},
		}
		ic.RcptDefault = "permit"
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "vip.example.test", Route: "mailbox"})
		ic.EndOfMessageRules = []config.StageRule{{ID: "content", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "rspamd"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")

	// An aborted transaction: the filter sees MAIL and RCPT, then ABORT.
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<bad@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<later@example.test>"), "450 4.7.1")
	expect(t, c.cmd("RCPT TO:<boss@vip.example.test>"), "250 ") // the filter's entry is skipped
	expect(t, c.cmd("RCPT TO:<good@example.test>"), "250 ")

	got := sendMessage(t, c, "Subject: hi\r\nFrom: a@example.org\r\n\r\nold body\r\n")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	if qid == got {
		t.Fatalf("end of message: %q", got)
	}

	stored := readContent(t, st, qid)
	if !strings.Contains(stored, "Subject: changed\r\n") || !strings.Contains(stored, "X-Spam: no\r\n") ||
		!strings.HasSuffix(stored, "\r\n\r\nnew body\r\n") || strings.Contains(stored, "old body") {
		t.Fatalf("stored message: %q", stored)
	}

	expect(t, c.cmd("QUIT"), "221")
	time.Sleep(100 * time.Millisecond)

	checkMilterEvents(t, f.Events())
}

func withService(l config.Listener, service string) config.Listener {
	l.MilterService = service

	return l
}

// checkMilterEvents checks the commands of TestMilterStages in order.
func checkMilterEvents(t *testing.T, conns [][]miltertest.Event) {
	t.Helper()

	if len(conns) != 1 {
		t.Fatalf("connections: %d", len(conns))
	}

	var seq []string

	for _, e := range conns[0] {
		s := string(e.Cmd)
		if len(e.Args) > 0 && (e.Cmd == 'M' || e.Cmd == 'R') {
			s += e.Args[0]
		}

		seq = append(seq, s)
	}

	want := "C H M<a@example.org> R<x@example.test> A M<a@example.org> R<bad@example.test> R<later@example.test> R<good@example.test> T L L N B E Q"
	if strings.Join(seq, " ") != want {
		t.Errorf("events:\n got %s\nwant %s", strings.Join(seq, " "), want)
	}

	connect := conns[0][0].Macros
	if connect["j"] != "mx.example.test" || connect["{daemon_name}"] != "MX" || connect["{client_addr}"] != "127.0.0.1" || len(connect["{sp_session_id}"]) == 0 {
		t.Errorf("connect macros: %v", connect)
	}

	if m := conns[0][2].Macros; m["{mail_addr}"] != "a@example.org" {
		t.Errorf("mail macros: %v", m)
	}
}

// TestMilterFailures: a filter that is down defers, or continues with
// on_error continue; a filter that answers too late defers within its
// command timeout; an observed filter that rejects changes nothing; a
// change outside the grants is a contract error that defers and leaves
// no change behind.
func TestMilterFailures(t *testing.T) {
	var mu sync.Mutex

	slow := false
	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddHeaders,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			mu.Lock()
			s := slow
			mu.Unlock()

			switch {
			case e.Cmd == 'R' && s:
				time.Sleep(500 * time.Millisecond)
			case e.Cmd == 'R' && e.Args[0] == "<obs@example.test>":
				return []miltertest.Packet{miltertest.Reject}
			case e.Cmd == 'E':
				return []miltertest.Packet{miltertest.ReplBody([]byte("x")), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	down := config.MilterFilter{Endpoint: "unix:/nonexistent/m.sock", Protocol: 6, Timeouts: config.MilterTimeouts{
		Connect: config.Duration(time.Second), Command: config.Duration(time.Second), EndOfMessage: config.Duration(time.Second),
	}}
	fast := milterConfig(f)
	fast.Timeouts.Command = config.Duration(100 * time.Millisecond)
	fast.Permissions = config.MilterPermissions{AddHeaders: true}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"down": down, "f": fast}
		ic.RcptRules = []config.RcptRule{
			{ID: "down-ok", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"ok.example.test"}}, MilterRef: "down", OnError: "continue"},
			{ID: "down", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"down.example.test"}}, MilterRef: "down"},
			{ID: "watch", Mode: "observe", MilterRef: "f"},
		}

		ic.RcptDefault = "permit"
		for _, d := range []string{"ok.example.test", "down.example.test"} {
			ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: d, Route: "mailbox"})
		}

		ic.EndOfMessageRules = []config.StageRule{{ID: "content", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "f"}}
	}, nil)
	_ = st

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<a@ok.example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<a@down.example.test>"), "450 4.7.1")
	expect(t, c.cmd("RCPT TO:<obs@example.test>"), "250 ") // observed REJECT

	// REPLBODY without the change_body grant breaks the protocol.
	expect(t, sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n"), "451 4.7.1")

	mu.Lock()
	slow = true
	mu.Unlock()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	start := time.Now()

	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ") // observed: the timeout is only logged

	if time.Since(start) > 400*time.Millisecond {
		t.Errorf("timeout took %v", time.Since(start))
	}

	expect(t, c.cmd("QUIT"), "221")
}

// TestMilterFromRecheck: a filter that changes From with granted rights
// cannot bypass the visible sender check; the changed message is checked
// again and refused (ARCHITECTURE "Change rights per milter").
func TestMilterFromRecheck(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddHeaders | milter.ActChgHeaders,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'E' {
				return []miltertest.Packet{miltertest.ChgHeader(1, "From", "boss@example.test"), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "permit"}}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", Entries: map[string][]string{
			"anna@example.test": {"u-anna"}, "boss@example.test": {"u-ben"},
		}}}
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "visible", Mode: "enforce", Use: "header_sender_login", MapRef: "logins"}}
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.EndOfMessageRules = []config.StageRule{{ID: "content", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}
	})

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "From: anna@example.test\r\nSubject: t\r\n\r\nbody\r\n"), "550 5.7.1")

	if n := len(st.Select(100, nil)); n != 0 {
		t.Fatalf("%d jobs after the refusal", n)
	}

	// The filter saw the authenticated session's macros only as granted:
	// no {auth_authen} without a release.
	for _, e := range f.Events()[0] {
		if _, ok := e.Macros["{auth_authen}"]; ok {
			t.Errorf("auth macro without release: %+v", e)
		}
	}
}

// TestMilterAccept: ACCEPT at the end of message ends that filter only;
// a later rule still rejects the whole transaction, and nothing is
// queued (docs/developers View 07 acceptance scenario). ACCEPT at RCPT
// ends the filter's part in the message: the next RCPT is not sent.
func TestMilterAccept(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'E' || (e.Cmd == 'R' && e.Args[0] == "<first@example.test>") {
			return []miltertest.Packet{miltertest.Accept}
		}

		return []miltertest.Packet{miltertest.Continue}
	}})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.RcptRules = []config.RcptRule{{ID: "m", Mode: "enforce", MilterRef: "m"}}
		ic.RcptDefault = "permit"
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "m", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"},
			{ID: "after", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, Action: "reject"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<first@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<second@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n"), "550 5.7.1")

	if n := len(st.Select(100, nil)); n != 0 {
		t.Fatalf("%d jobs after the later reject", n)
	}

	// The next message is a new one for the filter: it sees MAIL again.
	expect(t, c.cmd("MAIL FROM:<b@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<third@example.test>"), "250 ")
	expect(t, c.cmd("QUIT"), "221")
	time.Sleep(100 * time.Millisecond)

	var seq []string
	for _, e := range f.Events()[0] {
		seq = append(seq, string(e.Cmd))
	}

	if got := strings.Join(seq, " "); got != "C H M R M R A Q" {
		t.Errorf("events: %s", got)
	}
}

// TestMilterInsertPosition: libmilter positions count the MTA's own
// Received field, which the spool does not have yet, so 0 and 1 insert
// at the top and a client field never sits above the filter's.
func TestMilterInsertPosition(t *testing.T) {
	fields := []headerField{
		{name: "Authentication-Results", raw: []byte("Authentication-Results: forged\r\n")},
		{name: "Subject", raw: []byte("Subject: t\r\n")},
	}

	for _, tc := range []struct {
		index uint32
		at    int
	}{{0, 0}, {1, 0}, {2, 1}, {3, 2}, {9, 2}} {
		got, err := editHeader(slices.Clone(fields), milter.Modification{Kind: milter.ModInsHeader, Index: tc.index, Name: "Authentication-Results", Value: "mx; dkim=pass"})
		if err != nil || len(got) != 3 || string(got[tc.at].raw) != "Authentication-Results: mx; dkim=pass\r\n" {
			t.Errorf("index %d: want position %d, got %q", tc.index, tc.at, got)
		}
	}
}

// TestMilterObservedIsolated: an observed filter neither shortens the
// stage budget of a later enforced entry nor needs a usable spool.
func TestMilterObservedIsolated(t *testing.T) {
	old := stageBudget
	stageBudget = 300 * time.Millisecond

	t.Cleanup(func() { stageBudget = old })

	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'E' {
			time.Sleep(500 * time.Millisecond)
		}

		return []miltertest.Packet{miltertest.Continue}
	}})

	for _, broken := range []bool{false, true} {
		later := &fakeExternal{action: "continue", delay: 50 * time.Millisecond}
		addrs, st := pipelineOpts(t, func(ic *config.Instance) {
			ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
			ic.EndOfMessageRules = []config.StageRule{{ID: "watch", Mode: "observe", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}
		}, func(o *RoleOptions) {
			o.testPolicy = func(pp *Policy) {
				if broken {
					pp.SpoolDir = "/dev/null/spool"
				} else {
					pp.Rules.endOfMessage.rules = append(pp.Rules.endOfMessage.rules, extRule("later", "enforce", &extEntry{ext: later}))
				}
			}
		})

		c := dial(t, addrs["mx"])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n"), "250 ")

		if n := len(st.Candidates(100)); n != 1 {
			t.Fatalf("broken spool %v: %d jobs", broken, n)
		}
	}
}

// TestMilterOversizedHeader: a header section the filter cannot be
// given is refused, so on_error continue never lets a client skip the
// filter.
func TestMilterOversizedHeader(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{})
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.EndOfMessageRules = []config.StageRule{{ID: "m", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m", OnError: "continue"}}
	}, nil)

	var b strings.Builder
	for b.Len() <= maxMilterHeader {
		b.WriteString("X-Pad: " + strings.Repeat("a", 900) + "\r\n")
	}

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	if rp := sendMessage(t, c, b.String()+"\r\nbody\r\n"); strings.HasPrefix(rp, "250") {
		t.Fatalf("oversized header accepted: %s", rp)
	}

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs", n)
	}
}

// TestMilterContextRcptAbort: a REJECT to a context RCPT decides the
// stage but leaves the filter inside the message, so RSET sends ABORT
// before the next MAIL; a filter that saw DATA but no end of message
// gets ABORT when the transaction ends.
func TestMilterContextRcptAbort(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'R' && e.Args[0] == "<bad@example.test>" {
			return []miltertest.Packet{miltertest.Reject}
		}

		return []miltertest.Packet{miltertest.Continue}
	}})

	mc := milterConfig(f)

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"m": mc}
		ic.BeforeDataRules = []config.StageRule{{ID: "m", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<bad@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "554 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<good@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	queued := c.cmd("Subject: t\r\n\r\nbody\r\n.")
	expect(t, queued, "250 ")
	expect(t, c.cmd("QUIT"), "221")
	time.Sleep(100 * time.Millisecond)

	var seq []string
	for _, e := range f.Events()[0] {
		seq = append(seq, string(e.Cmd))
	}

	if got := strings.Join(seq, " "); got != "C H M R A M R T A Q" {
		t.Errorf("events: %s", got)
	}

	// i is the message's queue ID in every event, another one per message.
	ev, ids := f.Events()[0], map[string]bool{}

	for _, m := range [][]int{{2, 3}, {5, 6, 7}} {
		for _, i := range m {
			if id := ev[i].Macros["i"]; !queue.ValidID(id) || id != ev[m[0]].Macros["i"] {
				t.Errorf("event %d: i %q", i, id)
			}
		}

		ids[ev[m[0]].Macros["i"]] = true
	}

	if len(ids) != 2 || ev[0].Macros["i"] != "" || ev[1].Macros["i"] != "" || !strings.HasSuffix(queued, ev[5].Macros["i"]) {
		t.Errorf("queue IDs %v, reply %q", ids, queued)
	}
}

// TestMilterLeadingSpace: a filter that negotiates SMFIP_HDR_LEADSPC sees
// each header value exactly as it stands after the colon, and its own
// values are stored without an added space. A signature over the exact
// field depends on both. Another filter in the same stage without the
// option keeps the one-space rule.
func TestMilterLeadingSpace(t *testing.T) {
	edits := func(prefix string) func(miltertest.Event) []miltertest.Packet {
		return func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd != 'E' {
				return []miltertest.Packet{miltertest.Continue}
			}

			return []miltertest.Packet{
				miltertest.InsHeader(0, prefix+"-Ins", " a;\n\tb"), miltertest.AddHeader(prefix+"-Add", "tight"),
				miltertest.ChgHeader(1, prefix+"-Old", "  two"), miltertest.ChgHeader(1, prefix+"-Gone", ""), miltertest.Continue,
			}
		}
	}

	actions := milter.ActAddHeaders | milter.ActChgHeaders
	exact := miltertest.Start(t, miltertest.Options{Actions: actions, Protocol: 0x100000, Answer: edits("Exact")})
	plain := miltertest.Start(t, miltertest.Options{Actions: actions, Answer: edits("Plain")})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"exact": milterConfig(exact), "plain": milterConfig(plain)}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "exact", Mode: "enforce", MilterRef: "exact"}, {ID: "plain", Mode: "enforce", MilterRef: "plain"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<good@example.test>"), "250 ")

	got := sendMessage(t, c, "From: a@example.org\r\nSubject:none\r\nX-Two:  two\r\nX-Fold: a\r\n b\r\nX-Obs \t: o\r\n"+
		"Exact-Old: 1\r\nPlain-Old: 1\r\nExact-Gone: 1\r\nPlain-Gone: 1\r\n\r\nbody\r\n")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	if qid == got {
		t.Fatalf("end of message: %q", got)
	}

	stored := readContent(t, st, qid)
	for _, want := range []string{
		"\nExact-Ins: a;\r\n\tb\r\n", "\nExact-Add:tight\r\n", "\nExact-Old:  two\r\n",
		"\nPlain-Ins:  a;\r\n\tb\r\n", "\nPlain-Add: tight\r\n", "\nPlain-Old:   two\r\n",
	} {
		if !strings.Contains("\n"+stored, want) {
			t.Errorf("missing %q in %q", want, stored)
		}
	}

	if strings.Contains(stored, "-Gone") {
		t.Errorf("deleted field stored: %q", stored)
	}

	expect(t, c.cmd("QUIT"), "221")
	time.Sleep(100 * time.Millisecond)

	for name, tc := range map[string]struct {
		events [][]miltertest.Event
		want   []string
	}{
		"exact": {exact.Events(), []string{" a@example.org", "none", "  two", " a\n b", " o"}},
		"plain": {plain.Events(), []string{"a@example.org", "none", " two", "a\n b", "o"}},
	} {
		values := map[string]string{}

		for _, e := range tc.events[0] {
			if e.Cmd == 'L' {
				values[e.Args[0]] = e.Args[1]
			}
		}

		if got := []string{values["From"], values["Subject"], values["X-Two"], values["X-Fold"], values["X-Obs"]}; !slices.Equal(got, tc.want) {
			t.Errorf("%s saw %q, want %q", name, got, tc.want)
		}
	}
}
