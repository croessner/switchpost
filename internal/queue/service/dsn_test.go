package service

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"

	"github.com/croessner/switchpost/internal/queue"
)

// TestForwardDSN (M3.5 WP-1): the DSN parameters deliver passes on per
// recipient (RFC 3461 §5.2; the expansion profile of
// docs/addresses-and-provenance.md).
func TestForwardDSN(t *testing.T) {
	env := queue.Envelope{From: "a@example.org", Recipients: []queue.Recipient{
		// 0: direct, parameters as received.
		{Original: "b@example.test", Effective: "b@example.test", Via: []queue.Via{{Origin: 0, Address: "b@example.test", Notify: "SUCCESS,FAILURE", ORCPT: "rfc822;b@example.test"}}},
		// 1, 2: a split alias, SUCCESS removed; no ORCPT received, so
		// the received address is named.
		{Original: "list@example.test", Effective: "x@example.test", Via: []queue.Via{{Origin: 1, Address: "list@example.test", Notify: "SUCCESS", Rule: "alias", Path: []string{"list@example.test"}}}},
		{Original: "list@example.test", Effective: "y@example.test", Via: []queue.Via{{Origin: 1, Address: "list@example.test", Notify: "SUCCESS", Rule: "alias", Path: []string{"list@example.test"}}}},
		// 3: an automatic copy.
		{Original: "arch@example.test", Effective: "arch@example.test", Via: []queue.Via{{Origin: 0, Address: "arch@example.test", Hidden: true, RuleID: "r"}}},
		// 4: added by an envelope change.
		{Original: "extra@example.test", Effective: "extra@example.test", Via: []queue.Via{{Origin: queue.NoOrigin, Address: "extra@example.test", Rule: "edit"}}},
		// 5: a single-target alias keeps SUCCESS; 6: published before
		// origins were kept.
		{Original: "one@example.test", Effective: "z@example.test", Via: []queue.Via{{Origin: 2, Address: "one@example.test", Notify: "SUCCESS,DELAY", Rule: "alias", Path: []string{"one@example.test"}}}},
		{Original: "old@example.test", Effective: "old@example.test"},
	}}

	want := [][2]string{
		{"SUCCESS,FAILURE", "rfc822;b@example.test"},
		{"NEVER", "rfc822;list@example.test"},
		{"NEVER", "rfc822;list@example.test"},
		{"NEVER", ""},
		{"", ""},
		{"SUCCESS,DELAY", "rfc822;one@example.test"},
		{"", ""},
	}

	for i, w := range want {
		if n, o := forwardDSN(env, splitOrigins(env), i); n != w[0] || o != w[1] {
			t.Errorf("%d: %q %q, want %q %q", i, n, o, w[0], w[1])
		}
	}
}

// TestForwardDSNMerged: a recipient reached by a split alias and a
// direct RCPT keeps the direct SUCCESS request in either order, and
// names no alias address.
func TestForwardDSNMerged(t *testing.T) {
	alias := queue.Via{Origin: 0, Address: "list@example.test", Notify: "SUCCESS", Rule: "alias", Path: []string{"list@example.test"}}
	direct := queue.Via{Origin: 1, Address: "x@example.test", Notify: "SUCCESS"}
	other := queue.Recipient{Original: "list@example.test", Effective: "y@example.test", Via: []queue.Via{alias}}

	for _, vias := range [][]queue.Via{{alias, direct}, {direct, alias}} {
		env := queue.Envelope{Recipients: []queue.Recipient{{Original: vias[0].Address, Effective: "x@example.test", Via: vias}, other}}
		if n, o := forwardDSN(env, splitOrigins(env), 0); n != "SUCCESS" || o != "" {
			t.Errorf("%v: %q %q", vias[0].Address, n, o)
		}
	}

	// The direct path's ORCPT goes first, in either order, so a next
	// hop never pairs the split alias with this target; the alias's own
	// ORCPT is used only when no direct one exists.
	alias.ORCPT, direct.ORCPT = "rfc822;List@example.test", "rfc822;x@example.test"
	alias2 := queue.Via{Origin: 2, Address: "team@example.test", ORCPT: "rfc822;team@example.test", Notify: "FAILURE"}
	other.Via = []queue.Via{alias, alias2}

	for _, vias := range [][]queue.Via{{alias, direct}, {direct, alias}, {alias, alias2, direct}} {
		env := queue.Envelope{Recipients: []queue.Recipient{{Original: vias[0].Address, Effective: "x@example.test", Via: vias}, other}}
		if _, o := forwardDSN(env, splitOrigins(env), 0); o != "rfc822;x@example.test" {
			t.Errorf("%v: orcpt %q", vias[0].Address, o)
		}
	}

	split := queue.Envelope{Recipients: []queue.Recipient{{Effective: "x@example.test", Via: []queue.Via{alias}}, other}}
	if _, o := forwardDSN(split, splitOrigins(split), 0); o != "rfc822;List@example.test" {
		t.Errorf("split only: orcpt %q", o)
	}

	alias.ORCPT, direct.ORCPT = "", ""
	other.Via = []queue.Via{alias}

	// An origin without NOTIFY asks for the default, FAILURE and DELAY.
	env := queue.Envelope{Recipients: []queue.Recipient{{Effective: "x@example.test", Via: []queue.Via{alias, {Origin: 1, Address: "x@example.test"}}}, other}}
	if n, _ := forwardDSN(env, splitOrigins(env), 0); n != "FAILURE,DELAY" {
		t.Errorf("default merged: %q", n)
	}
}

// TestFitFrame: a lease never grows past one control frame; the
// recipients beyond stay for a later lease.
func TestFitFrame(t *testing.T) {
	long := "rfc822;" + strings.Repeat("%", 490)

	var env queue.Envelope

	c := queue.Candidate{}

	for i := range queue.MaxBundle {
		a := fmt.Sprintf("%s%02d@x.test", strings.Repeat("\\", 200), i)
		env.Recipients = append(env.Recipients, queue.Recipient{Original: a, Effective: a, Via: []queue.Via{{Origin: i, Address: a, Notify: "SUCCESS,FAILURE,DELAY", ORCPT: long}}})
		c.Rcpts, c.Addrs = append(c.Rcpts, i), append(c.Addrs, a)
	}

	j := queue.Job{Env: env}
	fitFrame(j, &c)

	if len(c.Rcpts) == 0 || len(c.Rcpts) == queue.MaxBundle || len(c.Addrs) != len(c.Rcpts) {
		t.Fatalf("kept %d of %d", len(c.Rcpts), queue.MaxBundle)
	}

	l := wireLease(j, c, queue.Lease{Rcpts: c.Rcpts})
	if b, err := json.Marshal(l); err != nil || len(l.Recipients) != len(c.Rcpts) || len(b) > ipc.MaxControl {
		t.Errorf("lease of %d recipients, %d octets", len(l.Recipients), len(b))
	}

	// Stored identities count with their actual length (M6.1).
	bound := queue.Job{Env: env, Rcpts: make([]queue.RecipientInfo, len(env.Recipients))}
	for i := range bound.Rcpts {
		bound.Rcpts[i].Binding = strings.Repeat("b", queuewire.MaxBinding)
	}

	var bc queue.Candidate
	for i := range queue.MaxBundle {
		bc.Rcpts, bc.Addrs = append(bc.Rcpts, i), append(bc.Addrs, env.Recipients[i].Effective)
	}

	fitFrame(bound, &bc)

	if bl := wireLease(bound, bc, queue.Lease{Rcpts: bc.Rcpts}); len(bc.Rcpts) >= len(c.Rcpts) {
		t.Errorf("bound lease kept %d, unbound %d", len(bc.Rcpts), len(c.Rcpts))
	} else if b, err := json.Marshal(bl); err != nil || len(b) > ipc.MaxControl {
		t.Errorf("bound lease of %d octets", len(b))
	}

	short := queue.Candidate{Rcpts: []int{0, 1}, Addrs: c.Addrs[:2]}
	if fitFrame(j, &short); len(short.Rcpts) != 2 {
		t.Errorf("small lease trimmed to %d", len(short.Rcpts))
	}
}

// TestCopyLeaseNullSender: a lease of automatic copies carries the null
// reverse-path.
func TestCopyLeaseNullSender(t *testing.T) {
	j := queue.Job{Env: queue.Envelope{From: "a@example.test", Sender: "s@example.test", Recipients: []queue.Recipient{{Original: "arch@x.test", Effective: "arch@x.test"}}}}

	if l := wireLease(j, queue.Candidate{Hidden: true}, queue.Lease{Rcpts: []int{0}}); l.From != "" {
		t.Errorf("copy lease From %q", l.From)
	}

	if l := wireLease(j, queue.Candidate{}, queue.Lease{Rcpts: []int{0}}); l.From != "s@example.test" {
		t.Errorf("visible lease From %q", l.From)
	}
}

// TestReportEnvelope: the queue accepts a report link only on a null
// reverse-path without session facts (M3.5 WP-2).
func TestReportEnvelope(t *testing.T) {
	rep := &queuewire.ReportOf{QueueID: "abc", Recipients: []int{0}}
	ok := queuewire.Envelope{Recipients: []queuewire.Recipient{{Original: "s@x.test", Effective: "s@x.test", Route: "relay"}}, Report: rep}

	if !validEnvelope(ok) {
		t.Fatal("report refused")
	}

	for name, mod := range map[string]func(*queuewire.Envelope){
		"reverse-path": func(e *queuewire.Envelope) { e.From = "a@x.test" },
		"account":      func(e *queuewire.Envelope) { e.Account = "u" },
		"ret":          func(e *queuewire.Envelope) { e.Ret = "FULL" },
		"no recipient": func(e *queuewire.Envelope) { e.Report = &queuewire.ReportOf{QueueID: "abc"} },
		"duplicate":    func(e *queuewire.Envelope) { e.Report = &queuewire.ReportOf{QueueID: "abc", Recipients: []int{1, 1}} },
		"bad qid":      func(e *queuewire.Envelope) { e.Report = &queuewire.ReportOf{QueueID: "a b", Recipients: []int{0}} },
	} {
		e := ok
		mod(&e)

		if validEnvelope(e) {
			t.Errorf("%s: accepted", name)
		}
	}

	// UTF-8 paths only with SMTPUTF8 (M3.6 WP-3b).
	utf := queuewire.Envelope{From: "j\u00f6rg@x.test", Recipients: []queuewire.Recipient{{Original: "\u00f6@x.test", Effective: "\u00f6@x.test", Route: "relay",
		Via: []queuewire.Via{{Origin: 0, Address: "\u00f6@x.test"}}}}, SMTPUTF8: true, UTF8Header: true}
	if !validEnvelope(utf) {
		t.Error("SMTPUTF8 envelope refused")
	}

	for name, mod := range map[string]func(*queuewire.Envelope){
		"without": func(e *queuewire.Envelope) { e.SMTPUTF8 = false },
		"control": func(e *queuewire.Envelope) { e.From = "a\u0085@x.test" },
		"invalid": func(e *queuewire.Envelope) { e.From = "a\xff@x.test" },
		"via only": func(e *queuewire.Envelope) {
			e.SMTPUTF8, e.From, e.Recipients[0].Original, e.Recipients[0].Effective = false, "a@x.test", "o@x.test", "o@x.test"
		},
	} {
		e := utf
		e.Recipients = []queuewire.Recipient{utf.Recipients[0]}
		mod(&e)

		if validEnvelope(e) {
			t.Errorf("UTF-8 %s: accepted", name)
		}
	}

	if got := envelope(utf); !got.SMTPUTF8 || !got.UTF8Header {
		t.Error("SMTPUTF8 not mapped")
	}

	// The TLS-Required tag, never beside REQUIRETLS (RFC 8689 §4.1).
	tagged := ok
	tagged.TLSOptional = true

	if got := envelope(tagged); !got.TLSOptional {
		t.Error("TLS-Required tag not mapped")
	}

	tagged.RequireTLS = true
	if got := envelope(tagged); got.TLSOptional || !got.RequireTLS {
		t.Error("TLS-Required tag kept beside REQUIRETLS")
	}

	if got := envelope(ok); got.Report == nil || got.Report.QueueID != "abc" || got.Report.Recipients[0] != 0 {
		t.Errorf("mapped %+v", got.Report)
	}
}

// TestEnvelopePaths: ingest keeps every path field, the alias mark of an
// edit included (M6.1).
func TestEnvelopePaths(t *testing.T) {
	v := queuewire.Via{Origin: queuewire.NoOrigin, Address: "team@example.test", Path: []string{"crew@example.test"}, Rule: "edit", Expanded: true}
	e := envelope(queuewire.Envelope{Recipients: []queuewire.Recipient{{Original: "team@example.test", Effective: "x@remote.test", Via: []queuewire.Via{v}}}})

	got := e.Recipients[0].Via[0]
	if got.Origin != v.Origin || got.Address != v.Address || !slices.Equal(got.Path, v.Path) || got.Rule != v.Rule || !got.Expanded {
		t.Fatalf("via %+v", got)
	}
}

// TestSRSRoutes: publication names each return route its recipients
// take once, sorted, and each redirect route only alias forwards take;
// a lease carries the mode of its own route (M6.1).
func TestSRSRoutes(t *testing.T) {
	alias := []queue.Via{{Rule: "alias"}}
	e := queue.Envelope{Recipients: []queue.Recipient{{Route: "ret-b"}, {Route: "mailbox"}, {Route: "ret-a"}, {Route: "ret-b"},
		{Route: "fwd-b", Via: alias}, {Route: "fwd-a", Via: alias}, {Route: "fwd-a", Via: alias}, {Route: "direct"}}}
	modes := map[string]string{"ret-a": "return", "ret-b": "return", "fwd-a": "redirect", "fwd-b": "redirect", "direct": "redirect"}

	ret, fwd := srsRoutes(e, modes)
	if !slices.Equal(ret, []string{"ret-a", "ret-b"}) || !slices.Equal(fwd, []string{"fwd-a", "fwd-b"}) {
		t.Fatalf("%v %v", ret, fwd)
	}

	if ret, fwd := srsRoutes(e, nil); ret != nil || fwd != nil {
		t.Fatalf("%v %v", ret, fwd)
	}

	e.ReturnRoutes, e.ForwardRoutes = ret, fwd
	for route, want := range map[string]string{"ret-a": "return", "fwd-b": "redirect", "direct": "", "mailbox": ""} {
		if got := srsMode(e, route); got != want {
			t.Errorf("%s: %q", route, got)
		}
	}
}

// TestPublishReturnRoutes: ingest records the return routes of a
// publication with the job (M6.1).
func TestPublishReturnRoutes(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()
	f.srsModes = map[string]string{"relay": "return"}
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	_, qid := in.accept("x\r\n", "b@y.test")

	if j, ok := f.store.Job(queue.QueueID(qid)); !ok || !slices.Equal(j.Env.ReturnRoutes, []string{"relay"}) {
		t.Fatalf("return routes %v", j.Env.ReturnRoutes)
	}

	// Receive's view joins the queue's: a route either names stays.
	e := wireEnv("c@y.test")
	e.ReturnRoutes, e.ForwardRoutes = []string{"older"}, []string{"fwd"}
	_, qid = in.acceptEnv("x\r\n", e)

	if j, ok := f.store.Job(queue.QueueID(qid)); !ok || !slices.Equal(j.Env.ReturnRoutes, []string{"older", "relay"}) || !slices.Equal(j.Env.ForwardRoutes, []string{"fwd"}) {
		t.Fatalf("joined routes %v %v", j.Env.ReturnRoutes, j.Env.ForwardRoutes)
	}

	// Receive's binding is the provider that validated the address; it
	// stands over the queue's current one.
	f.stop()
	f.bindings = map[string]string{"relay": "route=relay srsmail=unix:/b"}
	f.start()

	in = f.dial(f.ingestP, queuewire.RoleCleanup)
	e = wireEnv("d@y.test")
	e.ReturnRoutes, e.ReturnBindings = []string{"relay"}, []string{"route=relay srsmail=unix:/a"}
	_, qid = in.acceptEnv("x\r\n", e)

	if j, ok := f.store.Job(queue.QueueID(qid)); !ok || !slices.Equal(j.Env.ReturnBindings, []string{"route=relay srsmail=unix:/a"}) {
		t.Fatalf("return bindings %v", j.Env.ReturnBindings)
	}

	// An unsorted list is refused as malformed.
	e.ReturnRoutes = []string{"b", "a"}
	acc := queuewire.NewID()

	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	in.stream(acc, "x\r\n", 3, sum("x\r\n"))

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("content: %s %s", op, code)
	}

	if op, code := in.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: e, RecipientCount: 1, Length: 3, SHA256: sum("x\r\n")}, nil); op != queuewire.OpError {
		t.Fatalf("unsorted routes: %s", code)
	}
}

// TestPublishModeConflict (M6.1): a route receive admitted as a redirect
// while the queue holds it in return mode, or the reverse, defers the
// publication with no effect until the two views agree.
func TestPublishModeConflict(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()
	f.srsModes = map[string]string{"relay": "return"}
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	e := wireEnv("c@y.test")
	e.ForwardRoutes = []string{"relay"}
	acc := queuewire.NewID()

	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	in.stream(acc, "x\r\n", 3, sum("x\r\n"))

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("content: %s %s", op, code)
	}

	if op, code := in.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: e, RecipientCount: 1, Length: 3, SHA256: sum("x\r\n")}, nil); op != queuewire.OpError || code != queuewire.CodeUnavail {
		t.Fatalf("conflict published: %s %s", op, code)
	}

	for _, c := range []struct{ ret, fwd []string }{{[]string{"a", "b"}, []string{"b"}}, {[]string{"b"}, []string{"a", "b"}}} {
		if r, ok := modeConflict(c.ret, c.fwd); !ok || r != "b" {
			t.Fatalf("conflict %v %v: %q %v", c.ret, c.fwd, r, ok)
		}
	}

	if _, ok := modeConflict([]string{"a"}, []string{"b"}); ok {
		t.Fatal("distinct routes in conflict")
	}
}

// TestForwardingEnvelope (M6.1): the queue checks the forwarding marks
// at publication as cleanup does: a redirect input names its marker and
// route and is a login, a prepared copy is neither.
func TestForwardingEnvelope(t *testing.T) {
	rcpt := []queuewire.Recipient{{Original: "x@remote.test", Effective: "x@remote.test", Route: "forward"}}
	redirect := queuewire.Envelope{From: "a@x.test", Account: "u-anna", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward", Recipients: rcpt}
	prepared := queuewire.Envelope{From: "a@x.test", Prepared: true, Recipients: rcpt}

	if !validEnvelope(redirect) || !validEnvelope(prepared) {
		t.Fatal("forwarding envelope refused")
	}

	for name, e := range map[string]queuewire.Envelope{
		"redirect without login":  func() queuewire.Envelope { e := redirect; e.Account = ""; return e }(),
		"redirect without marker": func() queuewire.Envelope { e := redirect; e.RedirectMarker = ""; return e }(),
		"marker without input":    func() queuewire.Envelope { e := redirect; e.RedirectInput = false; return e }(),
		"long marker":             func() queuewire.Envelope { e := redirect; e.RedirectMarker = strings.Repeat("x", 65); return e }(),
		"spaced route":            func() queuewire.Envelope { e := redirect; e.RedirectRoute = "a b"; return e }(),
		"prepared redirect":       func() queuewire.Envelope { e := redirect; e.Prepared = true; return e }(),
		"prepared with login":     func() queuewire.Envelope { e := prepared; e.Account = "u-anna"; return e }(),
	} {
		if validEnvelope(e) {
			t.Errorf("%s: accepted", name)
		}
	}
}
