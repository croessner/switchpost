package storetest

import (
	"cmp"
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

var body = []byte("Subject: synthetic\r\n\r\ncontract suite\r\n")

func testPrepare(f *fixture) {
	t := f.t
	acc, qid := f.prepare()

	if again, err := f.s.Prepare(f.ctx, acc, f.now().Add(time.Hour)); err != nil || again != qid {
		t.Fatalf("repeated prepare: %q %v, want %q", again, err, qid)
	}

	if _, err := f.s.Prepare(f.ctx, "not-an-id", f.now().Add(time.Hour)); err == nil {
		t.Fatal("an invalid acceptance ID was prepared")
	}

	f.write(acc, body)

	if _, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	got, err := f.s.Prepare(f.ctx, acc, f.now().Add(time.Hour))
	is(t, "prepare after release", err, queue.ErrReleased)

	if got != qid {
		t.Fatalf("prepare after release returned %q, want %q", got, qid)
	}

	aborted, _ := f.prepare()
	if err := f.s.Abort(f.ctx, aborted, f.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	_, err = f.s.Prepare(f.ctx, aborted, f.now().Add(time.Hour))
	is(t, "prepare after abort", err, queue.ErrAborted)
}

// A deadline beyond six hours is clamped: Sweep aborts the acceptance after
// six hours, not before.
func testPrepareClamp(f *fixture) {
	acc := queue.NewAcceptanceID()
	if _, err := f.s.Prepare(f.ctx, acc, f.now().Add(48*time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	f.advance(6*time.Hour - time.Minute)
	f.sweepAll()

	if st, _ := f.clarify(acc, ""); st != queue.ClarifyPrepared {
		f.t.Fatalf("before six hours: %s", st)
	}

	f.advance(2 * time.Minute)
	f.reopen()
	f.sweepAll()

	if st, _ := f.clarify(acc, ""); st != queue.ClarifyAborted {
		f.t.Fatalf("after six hours: %s", st)
	}
}

// An identical content retry is idempotent; different bytes conflict.
func testContentRetry(f *fixture) {
	t := f.t
	acc, _ := f.prepare()
	f.write(acc, body)
	f.write(acc, body)

	_, _, err := f.s.WriteContent(f.ctx, acc, bytes.NewReader([]byte("other bytes")))
	is(t, "different content", err, queue.ErrConflict)

	if _, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("publish after a refused rewrite: %v", err)
	}
}

// testPublishOrigins: the paths from received RCPTs to each recipient
// and the canonical sender survive a reopen; a recipient without them reads as one direct origin;
// a repeat with other paths is a different envelope (M3.2 WP-5).
func testPublishOrigins(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[0].Via = []queue.Via{
		{Origin: 0, Address: "team@example.test", ORCPT: "rfc822;team@example.test", Notify: "FAILURE", Path: []string{"crew@example.test"}, Rule: "alias"},
		{Origin: 1, Address: "rcpt0@example.test"},
	}
	env.Sender = "canonical@example.test"
	acc, qid := f.publish(env, body)
	_, plain := f.publish(envelope(1, "a"), body)

	f.reopen()

	if j := f.job(plain); j.Env.Sender != "" {
		t.Fatalf("sender without canonical: %q", j.Env.Sender)
	}

	j := f.job(qid)
	if j.Env.Sender != "canonical@example.test" || j.Env.From != "sender@example.test" {
		t.Fatalf("sender %q from %q", j.Env.Sender, j.Env.From)
	}

	if !reflect.DeepEqual(j.Env.Recipients, env.Recipients) {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	if o := j.Env.Recipients[1].Origins(); len(o) != 1 || o[0].Address != "rcpt1@example.test" || o[0].Rule != "" {
		t.Fatalf("default origin: %+v", o)
	}

	other := envelope(2, "a")
	other.Sender = env.Sender
	other.Recipients[0].Via = []queue.Via{{Origin: 0, Address: "team@example.test", Path: []string{"other@example.test"}, Rule: "alias"}}

	_, err := f.s.Publish(f.ctx, acc, other, int64(len(body)), sum(body), policy)
	is(t, "repeat with other paths", err, queue.ErrConflict)
}

// testCopyEnded (M4.3 WP-2): Expire reports each automatic copy whose
// lifetime it ends, also one whose lease expired first, exactly once and
// never again after a restart; visible recipients and copies a report
// ends are not reported.
func testCopyEnded(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Via = []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "archive", Hidden: true}}
	_, idle := f.publish(env, body)
	_, leased := f.publish(env, body)
	_, reported := f.publish(env, body)

	for _, qid := range []queue.QueueID{leased, reported} {
		l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{1}, Hidden: true})
		if err != nil {
			t.Fatalf("copy lease: %v", err)
		}

		if qid == reported {
			if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 1, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "rcpt.refused"}}); err != nil {
				t.Fatalf("report: %v", err)
			}
		}
	}

	// An expired lease within the lifetime only defers the copy.
	f.advance(queue.LeaseDuration + time.Second)
	f.expireAll()

	if got := f.endedCopies(); len(got) != 0 {
		t.Fatalf("reported before expiry: %+v", got)
	}

	f.advance(policy.MaxInterval)

	if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: leased, Route: "a", Rcpts: []int{1}, Hidden: true}); err != nil {
		t.Fatalf("second copy lease: %v", err)
	}

	f.advance(policy.MaxAge + time.Hour)
	f.expireAll()

	checkEnded(t, f.endedCopies(), []queue.QueueID{idle, leased})

	f.reopen()
	f.expireAll()

	if again := f.endedCopies(); len(again) != 0 {
		t.Fatalf("reported again after a restart: %+v", again)
	}
}

// checkEnded wants exactly one ended copy, recipient 1 on route a, for
// each of want and none for any other job.
func checkEnded(t *testing.T, ended []queue.EndedCopy, want []queue.QueueID) {
	t.Helper()

	got := map[queue.QueueID]queue.EndedCopy{}
	for _, c := range ended {
		if _, dup := got[queue.QueueID(c.QID)]; dup {
			t.Fatalf("reported twice: %+v", c)
		}

		got[queue.QueueID(c.QID)] = c
	}

	for _, qid := range want {
		if c, ok := got[qid]; !ok || c.Recipient != 1 || c.Route != "a" || c.Reason == "" {
			t.Errorf("%s: %+v", qid, c)
		}
	}

	if len(got) != len(want) {
		t.Errorf("a report's copy or a visible recipient was reported: %+v", got)
	}
}

// reportOne leases one recipient of qid on route a and reports res.
func (f *fixture) reportOne(qid queue.QueueID, rcpt int, hidden bool, res queue.Result) {
	f.t.Helper()

	l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{rcpt}, Hidden: hidden})
	if err != nil {
		f.t.Fatalf("lease %d: %v", rcpt, err)
	}

	res.Recipient = rcpt
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{res}); err != nil {
		f.t.Fatalf("report %d: %v", rcpt, err)
	}
}

// testArchiveAfterMailbox (M4.3 WP-2, ARCHITECTURE "Archive copies and
// role-specific controls"): the mailbox recipient is delivered, the
// archive copy is deferred, survives a restart, is retried alone and
// then fails permanently. Nothing is owed to the sender, the delivered
// recipient stays delivered, and the content is released.
func testArchiveAfterMailbox(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Via = []queue.Via{{Origin: 0, Rule: "bcc", RuleID: "archive", Hidden: true}}
	_, qid := f.publish(env, body)

	f.reportOne(qid, 0, false, queue.Result{Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"})
	f.reportOne(qid, 1, true, queue.Result{Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.3.0", Reason: "archive.unavailable"})

	f.reopen()

	if j := f.job(qid); j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateDeferred || j.ContentReleased {
		t.Fatalf("after restart: %+v released %v", j.Rcpts, j.ContentReleased)
	}

	f.advance(policy.MaxInterval)

	cs := f.selectAll()
	if len(cs) != 1 || !cs[0].Hidden || len(cs[0].Rcpts) != 1 || cs[0].Rcpts[0] != 1 {
		t.Fatalf("retry candidates: %+v", cs)
	}

	f.reportOne(qid, 1, true, queue.Result{Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "archive.refused"})

	j := f.job(qid)
	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateFailed || j.Rcpts[0].ReportPending || j.Rcpts[1].ReportPending || !j.ContentReleased {
		t.Fatalf("after the failed archive: %+v released %v", j.Rcpts, j.ContentReleased)
	}

	if got := f.endedCopies(); len(got) != 0 {
		t.Fatalf("a reported failure reached CopyEnded: %+v", got)
	}
}

// testHiddenApart: on one route, the automatic copies of a job and its
// visible recipients are separate candidates, and a lease that mixes
// them is refused (M3.2 WP-6).
func testHiddenApart(f *fixture) {
	t := f.t
	env := envelope(3, "a")
	env.Recipients[1].Via = []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "audit", Hidden: true}}
	_, qid := f.publish(env, body)

	f.reopen()

	cs := f.selectAll()
	if len(cs) != 2 {
		t.Fatalf("candidates: %+v", cs)
	}

	for _, c := range cs {
		if c.QID != qid || c.Route != "a" || (c.Hidden != (len(c.Rcpts) == 1 && c.Rcpts[0] == 1)) || (!c.Hidden && len(c.Rcpts) != 2) {
			t.Fatalf("candidate %+v", c)
		}
	}

	_, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0, 1}})
	is(t, "mixed lease", err, queue.ErrNotDue)

	_, err = f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{1}})
	is(t, "copy as visible", err, queue.ErrNotDue)

	if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{1}, Hidden: true}); err != nil {
		t.Fatalf("copy lease: %v", err)
	}
}

// testHiddenNoReport: a permanently failed or expired automatic copy has
// no pending report; a visible recipient of the same job keeps its
// obligation.
func testHiddenNoReport(f *fixture) {
	t := f.t
	env := envelope(3, "a")
	env.Recipients[1].Via = []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "audit", Hidden: true}}
	env.Recipients[2].Via = []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "audit2", Hidden: true}}
	_, qid := f.publish(env, body)

	for _, c := range f.selectAll() {
		l, err := f.s.Lease(f.ctx, c)
		if err != nil {
			t.Fatalf("lease: %v", err)
		}

		var res []queue.Result

		for _, r := range l.Rcpts {
			if r == 2 {
				continue // left to expire
			}

			res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "peer.rejected"})
		}

		if err := f.s.Report(f.ctx, queue.Token(l.Token), res); err != nil {
			t.Fatalf("report: %v", err)
		}
	}

	f.advance(j0Life(f, qid))
	f.expireAll()
	f.reopen()

	j := f.job(qid)
	if !j.Rcpts[0].ReportPending || j.Rcpts[1].ReportPending || j.Rcpts[2].ReportPending ||
		j.Rcpts[1].State != queue.StateFailed || j.Rcpts[2].State != queue.StateFailed {
		t.Fatalf("report obligations: %+v", j.Rcpts)
	}
}

// j0Life is how long to advance until every recipient of qid expired.
func j0Life(f *fixture, qid queue.QueueID) time.Duration {
	return f.job(qid).Rcpts[2].Expires.Sub(f.now()) + time.Second
}

// testPublishAccount: the account of an authenticated submission survives
// a reopen; a message without a login has none, and a repeat with another
// account is a different envelope (M3.1).
// bareEnvelope reports an envelope without the optional parameters and
// marks.
func bareEnvelope(e queue.Envelope) bool {
	return cmp.Or(e.Account, e.Ret, e.EnvID, e.RedirectMarker, e.RedirectRoute, e.Provenance) == "" && !e.RequireTLS && !e.SMTPUTF8 && !e.UTF8Header && !e.TLSOptional && !e.RedirectInput && len(e.ReturnRoutes) == 0 && len(e.ForwardRoutes) == 0 && len(e.ReturnBindings) == 0 && !e.Prepared && !e.DKIM2
}

// forwardingMarks reports the srsmail marks testPublishAccount stores
// (M6.1).
func forwardingMarks(e queue.Envelope) bool {
	return e.RedirectInput && e.Prepared && e.RedirectMarker == "X-Sieve-Redirected-From" && e.RedirectRoute == "forward" &&
		slices.Equal(e.ReturnRoutes, []string{"returns"}) && slices.Equal(e.ForwardRoutes, []string{"forward"}) && slices.Equal(e.ReturnBindings, []string{"route=returns srsmail=unix:/s"}) && e.DKIM2 && e.Provenance == `{"forwarded":{"ident":"Q1"}}`
}

func testPublishAccount(f *fixture) {
	t := f.t
	env := envelope(1, "a")
	env.Account = "u-anna"
	env.RequireTLS = true
	env.Ret, env.EnvID = "HDRS", "QQ+2B1"
	env.SMTPUTF8, env.UTF8Header, env.TLSOptional, env.RedirectInput, env.Prepared = true, true, true, true, true
	env.RedirectMarker, env.RedirectRoute, env.ReturnRoutes, env.ForwardRoutes = "X-Sieve-Redirected-From", "forward", []string{"returns"}, []string{"forward"}
	env.ReturnBindings, env.DKIM2 = []string{"route=returns srsmail=unix:/s"}, true
	env.Provenance = `{"forwarded":{"ident":"Q1"}}`
	env.From = "j\u00f6rg@example.test"
	acc, qid := f.publish(env, body)
	_, plain := f.publish(envelope(1, "a"), body)

	f.reopen()

	// REQUIRETLS survives a restart with the job (M3.4 WP-5).
	// So do RET and ENVID (M3.5 WP-1).
	// So do SMTPUTF8, the header mark and a UTF-8 path (M3.6 WP-3b).
	if j := f.job(qid); j.Env.Account != "u-anna" || !j.Env.RequireTLS || j.Env.Ret != "HDRS" || j.Env.EnvID != "QQ+2B1" ||
		!j.Env.SMTPUTF8 || !j.Env.UTF8Header || !j.Env.TLSOptional || !forwardingMarks(j.Env) || j.Env.From != "j\u00f6rg@example.test" {
		t.Fatalf("account: %q require_tls %v ret %q envid %q", j.Env.Account, j.Env.RequireTLS, j.Env.Ret, j.Env.EnvID)
	}

	if j := f.job(plain); !bareEnvelope(j.Env) {
		t.Fatalf("account without a login: %q require_tls %v", j.Env.Account, j.Env.RequireTLS)
	}

	other := env
	other.Account = "u-ben"
	_, err := f.s.Publish(f.ctx, acc, other, int64(len(body)), sum(body), policy)
	is(t, "repeat with another account", err, queue.ErrConflict)
}

func testPublish(f *fixture) {
	t := f.t
	acc, qid := f.prepare()
	f.write(acc, body)

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("prepared work is selectable: %v", cs)
	}

	env := envelope(2, "a")
	if got, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), policy); err != nil || got != qid {
		t.Fatalf("publish: %q %v", got, err)
	}

	f.reopen()

	if got, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), policy); err != nil || got != qid {
		t.Fatalf("identical repeat: %q %v", got, err)
	}

	_, err := f.s.Publish(f.ctx, acc, envelope(3, "a"), int64(len(body)), sum(body), policy)
	is(t, "different envelope", err, queue.ErrConflict)

	_, err = f.s.Publish(f.ctx, acc, env, int64(len(body)), sum([]byte("x")), policy)
	is(t, "different checksum", err, queue.ErrConflict)

	j := f.job(qid)
	if j.Len != int64(len(body)) || j.Sum != sum(body) || len(j.Rcpts) != 2 || j.Env.From != env.From || !j.AcceptedAt.Equal(Start) || !j.Expires.Equal(Start.Add(policy.MaxAge)) {
		t.Fatalf("job: %+v", j)
	}

	for i, r := range j.Rcpts {
		if r.State != queue.StateReady || !reflect.DeepEqual(j.Env.Recipients[i], env.Recipients[i]) {
			t.Fatalf("recipient %d: %+v %+v", i, r, j.Env.Recipients[i])
		}
	}
}

func testPublishRefusals(f *fixture) {
	t := f.t

	_, err := f.s.Publish(f.ctx, queue.NewAcceptanceID(), envelope(1, "a"), int64(len(body)), sum(body), policy)
	is(t, "unknown acceptance", err, queue.ErrUnknownAcceptance)

	acc, _ := f.prepare()

	if _, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy); err == nil {
		t.Fatal("published without content")
	}

	f.write(acc, body)

	_, err = f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body))+1, sum(body), policy)
	is(t, "wrong length", err, queue.ErrConflict)

	_, err = f.s.Publish(f.ctx, acc, envelope(0, "a"), int64(len(body)), sum(body), policy)
	is(t, "no recipients", err, queue.ErrConflict)

	if st, _ := f.clarify(acc, ""); st != queue.ClarifyPrepared {
		t.Fatalf("refused publish changed the state: %s", st)
	}

	if _, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("corrected publish: %v", err)
	}
}

func testAbort(f *fixture) {
	t := f.t
	acc, _ := f.prepare()
	f.write(acc, body)

	for range 2 {
		if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
			t.Fatalf("abort: %v", err)
		}
	}

	f.reopen()

	_, _, err := f.s.WriteContent(f.ctx, acc, bytes.NewReader(body))
	is(t, "write after abort", err, queue.ErrAborted)

	_, err = f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy)
	is(t, "publish after abort", err, queue.ErrAborted)

	released, _ := f.publish(envelope(1, "a"), body)
	is(t, "abort after release", f.s.Abort(f.ctx, released, f.now().Add(time.Hour)), queue.ErrReleased)
}

func testAbortLock(f *fixture) {
	t := f.t
	acc := queue.NewAcceptanceID()

	if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	_, err := f.s.Prepare(f.ctx, acc, f.now().Add(time.Hour))
	is(t, "prepare after a blind abort", err, queue.ErrAborted)

	_, err = f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy)
	is(t, "publish after a blind abort", err, queue.ErrAborted)
}

func testClarify(f *fixture) {
	t := f.t

	if st, qid := f.clarify(queue.NewAcceptanceID(), ""); st != queue.ClarifyUnknown || qid != "" {
		t.Fatalf("unknown: %s %q", st, qid)
	}

	prepared, pqid := f.prepare()
	released, rqid := f.publish(envelope(1, "a"), body)
	aborted, _ := f.prepare()

	if err := f.s.Abort(f.ctx, aborted, f.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if st, qid := f.clarify(prepared, ""); st != queue.ClarifyPrepared || qid != pqid {
		t.Fatalf("prepared: %s %q", st, qid)
	}

	for _, s := range []string{"", sum(body)} {
		if st, qid := f.clarify(released, s); st != queue.ClarifyReleased || qid != rqid {
			t.Fatalf("released (%q): %s %q", s, st, qid)
		}
	}

	_, _, err := f.s.Clarify(f.ctx, released, sum([]byte("other")))
	is(t, "released with another checksum", err, queue.ErrConflict)

	if st, _ := f.clarify(aborted, ""); st != queue.ClarifyAborted {
		t.Fatalf("aborted: %s", st)
	}
}

func testLease(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Route = "b"
	_, qid := f.publish(env, body)

	c, l := f.lease()
	if c.QID != qid || l.QID != string(qid) || l.Token == "" || l.Attempt <= 0 || len(l.Rcpts) != 1 {
		t.Fatalf("lease: %+v of %+v", l, c)
	}

	if !l.FixedEnd.Equal(Start.Add(queue.LeaseMaxAttempt)) || !l.Deadline.Equal(Start.Add(queue.LeaseDuration)) {
		t.Fatalf("lease times: deadline %v, fixed end %v", l.Deadline, l.FixedEnd)
	}

	_, err := f.s.Lease(f.ctx, c)
	is(t, "second lease", err, queue.ErrNotDue)

	other := 1 - c.Rcpts[0]
	_, err = f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: c.Route, Rcpts: []int{other}, Addrs: []string{env.Recipients[other].Effective}})
	is(t, "recipient of another route", err, queue.ErrNotDue)

	f.reopen()
	leased(f, qid, c, l)

	// A held job offers no further work.
	if got, err := f.s.Hold(f.ctx, queue.Token(l.Token)); err != nil || got != qid {
		t.Fatalf("hold: %q %v", got, err)
	}

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("held job selectable: %+v", cs)
	}
}

// leased checks the state a lease leaves behind.
func leased(f *fixture, qid queue.QueueID, c queue.Candidate, l queue.Lease) {
	t := f.t

	r := f.job(qid).Rcpts[c.Rcpts[0]]
	if r.State != queue.StateActive || r.Token != l.Token || r.Attempts != 1 {
		t.Fatalf("leased recipient after reopen: %+v", r)
	}

	if info, ok, err := f.s.LeaseInfo(f.ctx, queue.Token(l.Token)); err != nil || !ok || info.QID != qid || info.Route != c.Route || len(info.Domains) != 1 || info.Domains[0] != "example.test" {
		t.Fatalf("lease info: %+v %v %v", info, ok, err)
	}
}

func testRenew(f *fixture) {
	t := f.t
	f.publish(envelope(1, "a"), body)
	_, l := f.lease()

	for range 40 {
		f.advance(55 * time.Second)

		d, err := f.s.Renew(f.ctx, queue.Token(l.Token))
		if err != nil {
			t.Fatalf("renew at %v: %v", f.now().Sub(Start), err)
		}

		if d.After(l.FixedEnd) {
			t.Fatalf("renewed past the fixed end: %v > %v", d, l.FixedEnd)
		}

		if !d.Before(l.FixedEnd) {
			break
		}
	}

	f.advance(l.FixedEnd.Sub(f.now()) + time.Second)
	f.reopen()

	_, err := f.s.Renew(f.ctx, queue.Token(l.Token))
	is(t, "renew after the fixed end", err, queue.ErrStaleToken)
}

func testStale(f *fixture) {
	t := f.t
	f.publish(envelope(1, "a"), body)
	f.lease()

	tok := queue.Token(queue.NewAcceptanceID())

	_, err := f.s.Renew(f.ctx, tok)
	is(t, "renew", err, queue.ErrStaleToken)
	is(t, "mark risk", f.s.MarkRisk(f.ctx, tok, []int{0}), queue.ErrStaleToken)
	is(t, "report", f.s.Report(f.ctx, tok, []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}), queue.ErrStaleToken)

	_, _, _, err = f.s.OpenContent(f.ctx, tok)
	is(t, "open content", err, queue.ErrStaleToken)

	_, err = f.s.Hold(f.ctx, tok)
	is(t, "hold", err, queue.ErrStaleToken)

	if _, ok, err := f.s.LeaseInfo(f.ctx, tok); ok || err != nil {
		t.Fatalf("lease info: %v %v", ok, err)
	}
}

func testReport(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Route = "b"
	_, qid := f.publish(env, body)
	c, l := f.lease()
	tok := queue.Token(l.Token)
	other := 1 - c.Rcpts[0]

	is(t, "report for an unleased recipient", f.s.Report(f.ctx, tok, []queue.Result{{Recipient: other, Outcome: queue.OutcomeDelivered}}), queue.ErrStaleToken)
	is(t, "risk for an unleased recipient", f.s.MarkRisk(f.ctx, tok, []int{other}), queue.ErrStaleToken)

	if err := f.s.Report(f.ctx, tok, []queue.Result{{Recipient: c.Rcpts[0], Outcome: queue.OutcomeRelayed, Code: 250, Enhanced: "2.0.0"}}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	j := f.job(qid)
	if r := j.Rcpts[c.Rcpts[0]]; r.State != queue.StateRelayed || r.Code != 250 || r.Enhanced != "2.0.0" {
		t.Fatalf("reported recipient: %+v", r)
	}

	if r := j.Rcpts[other]; r.State != queue.StateReady || r.Attempts != 0 {
		t.Fatalf("other recipient changed: %+v", r)
	}
}

func testExpire(f *fixture) {
	t := f.t
	_, risky := f.publish(envelope(1, "a"), body)
	_, plain := f.publish(envelope(1, "a"), body)

	_, l1 := f.lease()
	_, l2 := f.lease()

	tok := queue.Token(l1.Token)
	if l1.QID != string(risky) {
		tok = queue.Token(l2.Token)
	}

	if err := f.s.MarkRisk(f.ctx, tok, []int{0}); err != nil {
		t.Fatal(err)
	}

	f.advance(queue.LeaseDuration + time.Second)
	f.expireAll()
	f.reopen()

	if r := f.job(risky).Rcpts[0]; r.State != queue.StateUncertain || !r.Due.After(f.now()) {
		t.Fatalf("lease with a risk marker: %+v", r)
	}

	if r := f.job(plain).Rcpts[0]; r.State != queue.StateDeferred || !r.Due.After(f.now()) {
		t.Fatalf("lease without a risk marker: %+v", r)
	}

	if active, err := f.s.Active(f.ctx); err != nil || len(active) != 0 {
		t.Fatalf("active after expiry: %v %v", active, err)
	}
}

func testSelectOrder(f *fixture) {
	_, first := f.publish(envelope(1, "a"), body)
	f.advance(time.Second)
	_, second := f.publish(envelope(1, "a"), body)
	f.reopen()

	cs := f.selectAll()
	if len(cs) != 2 || cs[0].QID != first || cs[1].QID != second || cs[0].Due.After(cs[1].Due) {
		f.t.Fatalf("due order: %+v", cs)
	}
}

// Select pages through due work it rejects until it has kept limit
// candidates.
func testSelectKept(f *fixture) {
	for range 260 {
		f.publish(envelope(1, "busy"), body)
	}

	f.advance(time.Second)
	_, want := f.publish(envelope(1, "free"), body)

	cs, err := f.s.Select(f.ctx, 1, func(c *queue.Candidate) bool { return c.Route == "free" })
	if err != nil || len(cs) != 1 || cs[0].QID != want {
		f.t.Fatalf("select: %+v %v", cs, err)
	}
}

// The jitter comes from the injected source and is drawn once: the stored
// due time survives a reopen.
func testRetryTime(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)
	_, l := f.lease()
	f.advance(10 * time.Second)

	reported := f.now()
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451}}); err != nil {
		t.Fatal(err)
	}

	delay, _ := policy.Delay(1, f.env.Rand)
	f.reopen()

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateDeferred || !r.Due.Equal(reported.Add(delay)) || r.Failures != 1 {
		t.Fatalf("deferred recipient: %+v, want due %v", r, reported.Add(delay))
	}

	if cs := f.selectAll(); len(cs) != 0 {
		t.Fatalf("selectable before its due time: %+v", cs)
	}

	f.advance(delay)

	if cs := f.selectAll(); len(cs) != 1 || !cs[0].Retry {
		t.Fatalf("at its due time: %+v", cs)
	}
}

func testContent(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)
	_, l := f.lease()
	tok := queue.Token(l.Token)

	rc, n, s, err := f.s.OpenContent(f.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}

	if got := readAll(t, rc); !bytes.Equal(got, body) || n != int64(len(body)) || s != sum(body) {
		t.Fatalf("content: %q %d %q", got, n, s)
	}

	if err := f.s.Report(f.ctx, tok, []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}); err != nil {
		t.Fatal(err)
	}

	if f.job(qid).ContentReleased {
		t.Fatal("content released with a recipient open")
	}

	if err := f.s.Report(f.ctx, tok, []queue.Result{{Recipient: 1, Outcome: queue.OutcomeDelivered}}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if !f.job(qid).ContentReleased {
		t.Fatal("content kept after every recipient was final")
	}
}

func testSweep(f *fixture) {
	t := f.t
	stale, _ := f.prepare()
	released, qid := f.publish(envelope(1, "a"), body)

	f.advance(time.Hour + time.Second)
	f.sweepAll()

	if st, _ := f.clarify(stale, ""); st != queue.ClarifyAborted {
		t.Fatalf("expired preparation: %s", st)
	}

	f.advance(queue.OrphanGrace + time.Minute)
	f.sweepAll()
	f.reopen()

	if st, got := f.clarify(released, ""); st != queue.ClarifyReleased || got != qid {
		t.Fatalf("released acceptance of a living job: %s %q", st, got)
	}

	is(t, "late abort", f.s.Abort(f.ctx, released, f.now().Add(time.Hour)), queue.ErrReleased)
}

// Rows that maintenance must keep never hide the rows behind them: more
// than any batch of finished-but-reporting jobs, past their lifetime and
// the orphan grace, then an expired preparation and an expired job with a
// deferred recipient (B3).
func testMaintenanceProgress(f *fixture) {
	t := f.t

	for range 150 {
		_, qid := f.publish(envelope(1, "a"), body)

		l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}})
		if err != nil {
			t.Fatal(err)
		}

		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "peer.rejected"}}); err != nil {
			t.Fatal(err)
		}
	}

	_, deferred := f.publish(envelope(1, "a"), body)

	l, err := f.s.Lease(f.ctx, queue.Candidate{QID: deferred, Route: "a", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "peer.deferred"}}); err != nil {
		t.Fatal(err)
	}

	f.advance(policy.MaxAge + queue.OrphanGrace)

	stale, _ := f.prepare()

	f.advance(time.Hour + time.Second)
	f.sweepAll()
	f.expireAll()

	if st, _ := f.clarify(stale, ""); st != queue.ClarifyAborted {
		t.Fatalf("expired preparation behind kept rows: %s", st)
	}

	if j := f.job(deferred); j.Rcpts[0].State != queue.StateFailed {
		t.Fatalf("expired job behind kept rows: %s", j.Rcpts[0].State)
	}
}

// A full store refuses before release, at Prepare, WriteContent or
// Publish, never after; finished work frees the capacity. Run opens this
// case's store with MaxMessages 1.
func testCapacity(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "a"), body)

	if !refusedFull(f) {
		t.Fatal("a second message was accepted beyond MaxMessages 1")
	}

	_, l := f.lease()
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}); err != nil {
		t.Fatal(err)
	}

	if !f.job(qid).ContentReleased {
		t.Fatal("content kept")
	}

	f.publish(envelope(1, "a"), body)
}

// refusedFull tries one more message and reports whether a step refused
// it with queue.ErrFull before release.
func refusedFull(f *fixture) bool {
	t := f.t
	acc := queue.NewAcceptanceID()

	if _, err := f.s.Prepare(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		is(t, "prepare", err, queue.ErrFull)

		return true
	}

	if _, _, err := f.s.WriteContent(f.ctx, acc, bytes.NewReader(body)); err != nil {
		is(t, "write content", err, queue.ErrFull)

		return true
	}

	_, err := f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy)
	if err == nil {
		return false
	}

	is(t, "publish", err, queue.ErrFull)

	if st, _ := f.clarify(acc, ""); st == queue.ClarifyReleased {
		t.Fatal("refused, yet released")
	}

	return true
}

// testHookOutcomes: a discarded recipient ends without a report and is
// never a delivery; a deferral with NotBefore is due then, bounded by the
// lifetime and at least the initial interval away (MTA Hooks -03 §6.5, M3.3 WP-7).
func testHookOutcomes(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(4, "a"), body)
	_, l := f.lease()
	f.advance(10 * time.Second)

	at := f.now().Add(42 * time.Minute)
	late := f.now().Add(10000 * time.Hour)

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeDiscarded, Reason: "hook_discarded"},
		{Recipient: 1, Outcome: queue.OutcomeDeferred, Code: 451, NotBefore: at},
		{Recipient: 2, Outcome: queue.OutcomeDeferred, Code: 451, NotBefore: late},
		{Recipient: 3, Outcome: queue.OutcomeDeferred, Code: 451, NotBefore: f.now()},
	}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	j := f.job(qid)
	if r := j.Rcpts[0]; r.State != queue.StateFailed || r.ReportPending || r.Reason != "hook_discarded" {
		t.Fatalf("discarded recipient: %+v", r)
	}

	if r := j.Rcpts[1]; r.State != queue.StateDeferred || !r.Due.Equal(at) || r.Failures != 1 {
		t.Fatalf("scheduled recipient: %+v, want due %v", r, at)
	}

	if r := j.Rcpts[2]; r.State != queue.StateDeferred || r.Due.After(r.Expires) {
		t.Fatalf("a next attempt past the lifetime: %+v", r)
	}

	if r := j.Rcpts[3]; r.State != queue.StateDeferred || r.Due.Before(f.now().Add(policy.InitialInterval)) {
		t.Fatalf("a next attempt sooner than the initial interval: %+v", r)
	}
}

// testHookSkipped: a transaction a tempfail hook skipped is no attempt:
// with a cap of three, one real attempt and three skips leave the
// recipient open with the real attempt's reply (MTA Hooks -03 §7.3).
func testHookSkipped(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "b"), body)

	for i := range 4 {
		var l queue.Lease

		for _, c := range f.selectAll() {
			if c.QID == qid {
				l = f.leaseOf(qid, c.Route, 0)
			}
		}

		if l.Token == "" {
			t.Fatal("skipped recipient not selectable")
		}

		res := queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonHookSkipped}
		if i == 0 {
			res = queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.4.1", Reason: "peer.deferred"}
		}

		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{res}); err != nil {
			t.Fatal(err)
		}

		f.advance(6 * time.Hour)
	}

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateDeferred || r.Attempts != 1 || r.Failures != 4 || r.Code != 451 || r.Enhanced != "4.4.1" {
		t.Fatalf("skipped transactions counted: %+v", r)
	}
}

// testLeaseBinding (M3.4 WP-6b): the first lease stores the candidate's
// egress identity with each recipient; a result and a reopen keep it,
// and a later lease with another identity does not replace it.
func testLeaseBinding(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "a"), body)

	cs := f.selectAll()
	if len(cs) != 1 {
		t.Fatalf("candidates: %+v", cs)
	}

	c := cs[0]
	c.Binding = "ehlo=west.example.test v4=192.0.2.10 v6=disabled"

	l, err := f.s.Lease(f.ctx, c)
	if err != nil {
		t.Fatal(err)
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: c.Rcpts[0], Outcome: queue.OutcomeDeferred, Code: 451}}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	for _, i := range c.Rcpts {
		if r := f.job(qid).Rcpts[i]; r.Binding != c.Binding {
			t.Fatalf("recipient %d binding after a result and a reopen: %q", i, r.Binding)
		}
	}

	f.advance(time.Hour)

	cs = f.selectAll()
	if len(cs) != 1 {
		t.Fatalf("candidates after the retry time: %+v", cs)
	}

	cs[0].Binding = "ehlo=west.example.test v4=192.0.2.11 v6=disabled"
	if _, err := f.s.Lease(f.ctx, cs[0]); err != nil {
		t.Fatal(err)
	}

	if r := f.job(qid).Rcpts[c.Rcpts[0]]; r.Binding != c.Binding {
		t.Fatalf("a later lease replaced the binding: %q", r.Binding)
	}

	if cs[0].Bound[0] != c.Binding {
		t.Fatalf("selection without the stored binding: %+v", cs[0])
	}
}

// testNoAttempt: a deferral for a local egress
// condition does not count against the attempt cap.
func testNoAttempt(f *fixture) {
	t := f.t

	for i, reason := range []string{"connect.bind", "connect.family_disabled", "route.binding_changed", "srsmail.route_changed", "srsmail.marker_changed", "srsmail.busy", "srsmail.skipped"} {
		_, qid := f.publish(envelope(1, "a"+strconv.Itoa(i)), body)

		_, l := f.lease()
		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Reason: reason}}); err != nil {
			t.Fatal(err)
		}

		if r := f.job(qid).Rcpts[0]; r.Attempts != 0 || r.State != queue.StateDeferred || r.Reason != reason {
			t.Fatalf("%s: %+v", reason, r)
		}
	}
}

// testLimited (M3.6 WP-3a): a recipient the peer's LIMITS left out is
// due again at once, with no attempt, no failure and the last reply kept.
func testLimited(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "l"), body)

	for range 3 {
		_, l := f.lease()
		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 452, Enhanced: "4.5.3", Reason: queue.ReasonLimited}}); err != nil {
			t.Fatal(err)
		}

		r := f.job(qid).Rcpts[0]
		if r.State != queue.StateDeferred || r.Attempts != 0 || r.Failures != 0 || r.Due.After(f.now()) {
			t.Fatalf("limited recipient: %+v at %v", r, f.now())
		}
	}
	// Without progress it waits at least the initial interval, still
	// without an attempt or a failure.
	_, l := f.lease()
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 452, Reason: queue.ReasonLimited, NotBefore: f.now()}}); err != nil {
		t.Fatal(err)
	}

	if r := f.job(qid).Rcpts[0]; r.State != queue.StateDeferred || r.Attempts != 0 || r.Failures != 0 || r.Due.Before(f.now().Add(policy.InitialInterval)) {
		t.Fatalf("limited recipient without progress: %+v at %v", r, f.now())
	}
}

// testBudgetWait: a recipient waiting for the egress budget spends no
// attempt and no failure, so a later real deferral backs off from where
// it was, and it is due when the budget has room (M3.4 WP-8).
func testBudgetWait(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "w"), body)

	for range 3 {
		var l queue.Lease

		for _, c := range f.selectAll() {
			if c.QID == qid {
				l = f.leaseOf(qid, c.Route, 0)
			}
		}

		if l.Token == "" {
			t.Fatal("waiting recipient not selectable")
		}

		at := f.now().Add(2 * policy.InitialInterval)
		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: "budget.wait", NotBefore: at}}); err != nil {
			t.Fatal(err)
		}

		r := f.job(qid).Rcpts[0]
		if r.State != queue.StateDeferred || r.Attempts != 0 || r.Failures != 0 || !r.Due.Equal(at) {
			t.Fatalf("waiting recipient: %+v, want due %v", r, at)
		}

		f.advance(3 * policy.InitialInterval)
	}
}

// testQuota (ARCHITECTURE "Acceptance tests for inbound quotas"): with
// a simulated clock the second message of a client within a minute is
// admitted and the third refused with nothing charged; the refused
// acceptance can still be aborted; a repeated Publish of a released
// acceptance charges nothing; the charges survive a restart; after the
// minute the hourly accepted-RCPT limit still applies, and the account
// counts final recipients independently of the client address.
func testQuota(f *fixture) {
	t := f.t
	env := func(client, account string, n int) queue.Envelope {
		e := envelope(n, "q")
		e.Client, e.Account = client, account

		return e
	}

	try := func(e queue.Envelope) (queue.AcceptanceID, error) {
		acc, _ := f.prepare()
		f.write(acc, body)

		_, err := f.s.Publish(f.ctx, acc, e, int64(len(body)), sum(body), policy)

		return acc, err
	}

	acc, _ := f.publish(env("192.0.2.7", "", 1), body)
	f.publish(env("192.0.2.7", "", 1), body)

	// Repeating a release is idempotent and charges nothing.
	if _, err := f.s.Publish(f.ctx, acc, env("192.0.2.7", "", 1), int64(len(body)), sum(body), policy); err != nil {
		t.Fatal(err)
	}

	refused, err := try(env("192.0.2.7", "", 1))
	if !errors.Is(err, queue.ErrRateLimited) {
		t.Fatalf("third message in a minute: %v", err)
	}

	if err := f.s.Abort(f.ctx, refused, f.now().Add(time.Hour)); err != nil {
		t.Fatalf("abort after the refusal: %v", err)
	}

	// Another client has its own counters.
	f.publish(env("2001:db8::7", "", 1), body)

	f.reopen()

	if _, err := try(env("192.0.2.7", "", 1)); !errors.Is(err, queue.ErrRateLimited) {
		t.Fatalf("after a restart: %v", err)
	}

	f.advance(61 * time.Second)

	// Two accepted RCPTs so far in the hour; four more exceed five.
	if _, err := try(env("192.0.2.7", "", 4)); !errors.Is(err, queue.ErrRateLimited) {
		t.Fatalf("hourly accepted recipients: %v", err)
	}

	f.publish(env("192.0.2.7", "", 3), body)

	// The account: four final recipients an hour, whatever the client.
	f.publish(env("", "u1", 3), body)

	if _, err := try(env("2001:db8::8", "u1", 2)); !errors.Is(err, queue.ErrRateLimited) {
		t.Fatalf("account final recipients: %v", err)
	}

	f.publish(env("", "u1", 1), body)

	// More than a limit allows at all: no wait admits it,
	// even while the client's own key only has to wait.
	if _, err := try(env("192.0.2.7", "u2", 5)); !errors.Is(err, queue.ErrRateLimitExceeded) {
		t.Fatalf("over the limit: %v", err)
	}
}

// testServiceQuota (M8.1): the bytes of a service's messages add up over
// its releases and a restart, whichever client or account brought them;
// another service and mail without one have room.
func testServiceQuota(f *fixture) {
	t := f.t
	env := func(service, account string) queue.Envelope {
		e := envelope(1, "q")
		e.Service, e.Account, e.Client = service, account, "192.0.2.7"

		if service != "" {
			e.ServiceBytes = int64(len(body))
		}

		return e
	}

	f.publish(env("west", ""), body)
	f.publish(env("west", "u1"), body)
	f.reopen()

	acc, _ := f.prepare()
	f.write(acc, body)

	if _, err := f.s.Publish(f.ctx, acc, env("west", ""), int64(len(body)), sum(body), policy); !errors.Is(err, queue.ErrRateLimited) {
		t.Fatalf("beyond the bytes: %v", err)
	}

	f.publish(env("east", ""), body)
	f.publish(env("", "u1"), body)
	f.advance(61 * time.Second)

	if _, err := f.s.Publish(f.ctx, acc, env("west", ""), int64(len(body)), sum(body), policy); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// testQuotaRace (ARCHITECTURE "Acceptance tests for inbound quotas", third test): publications competing for the last slot of a
// key admit exactly one.
func testQuotaRace(f *fixture) {
	t := f.t

	const n = 8

	accs := make([]queue.AcceptanceID, n)
	for i := range accs {
		accs[i], _ = f.prepare()
		f.write(accs[i], body)
	}

	e := envelope(1, "q")
	e.Client = "192.0.2.9"

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		won  int
		errs []error
	)

	for _, acc := range accs {
		wg.Go(func() {
			_, err := f.s.Publish(f.ctx, acc, e, int64(len(body)), sum(body), policy)

			mu.Lock()
			defer mu.Unlock()

			switch {
			case err == nil:
				won++
			case !errors.Is(err, queue.ErrRateLimited):
				errs = append(errs, err)
			}
		})
	}

	wg.Wait()

	if won != 1 || len(errs) > 0 {
		t.Fatalf("%d publications won the last slot, errors %v", won, errs)
	}
}

// testRouteSelected (M3.4 WP-9a): a result with another route binds the
// recipient to it and makes it due there at once, without an attempt, a
// failure or its egress identity; a later route is ignored, so a bound
// recipient keeps its route across retries and restarts.
func testRouteSelected(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "base"), body)

	l := f.leaseBound(qid, "base", "id-1", 0, 1)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "hub"},
		{Recipient: 1, Outcome: queue.OutcomeDeferred, Reason: "connect.refused", Route: "base"},
	}); err != nil {
		t.Fatal(err)
	}

	checkRerouted(f, qid)

	l = f.leaseOf(qid, "hub", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "other"}}); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if j := f.job(qid); j.RouteOf(0) != "hub" || !j.Rcpts[0].Selected {
		t.Fatalf("a bound route was replaced: %q %+v", j.RouteOf(0), j.Rcpts[0])
	}
}

// testRouteAttempted: a recipient its
// first result bound keeps its route and egress identity: a later
// choice is ignored.
func testRouteAttempted(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "base"), body)

	l := f.leaseBound(qid, "base", "id-1", 0)
	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: "connect.refused", Route: "base"}}); err != nil {
		t.Fatal(err)
	}

	f.advance(24 * time.Hour)
	f.rerouteTo(qid, "hub", 0)
	f.reopen()

	if j := f.job(qid); j.RouteOf(0) != "base" || j.Rcpts[0].Binding != "id-1" || !j.Rcpts[0].Selected {
		t.Fatalf("an attempted recipient was rerouted: %q %+v", j.RouteOf(0), j.Rcpts[0])
	}
}

// testRouteLostLease: a lease lost before any result
// or risk marker leaves the recipient unbound, so selection may still
// move it, and its egress identity goes with the old route.
func testRouteLostLease(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(1, "base"), body)

	f.leaseBound(qid, "base", "id-1", 0)
	f.advance(time.Hour)
	f.expireAll()
	f.advance(24 * time.Hour)
	f.rerouteTo(qid, "hub", 0)
	f.reopen()

	if j := f.job(qid); j.RouteOf(0) != "hub" || j.Rcpts[0].Binding != "" || !j.Rcpts[0].Selected {
		t.Fatalf("a recipient of a lost lease stayed bound: %q %+v", j.RouteOf(0), j.Rcpts[0])
	}
}

// testRouteRisk: a risk marker binds the route
// before the possible handoff, so a lost report never reopens it; a
// route with another outcome than a deferral never moves a recipient.
func testRouteRisk(f *fixture) {
	t := f.t
	_, qid := f.publish(envelope(2, "base"), body)

	l := f.leaseBound(qid, "base", "id-1", 0, 1)
	if err := f.s.MarkRisk(f.ctx, queue.Token(l.Token), []int{0}); err != nil {
		t.Fatal(err)
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 1, Outcome: queue.OutcomeUncertain, Reason: "handoff_unconfirmed", Route: "hub"}}); err != nil {
		t.Fatal(err)
	}

	f.advance(time.Hour)
	f.expireAll()
	f.reopen()

	j := f.job(qid)
	for i := range 2 {
		if j.RouteOf(i) != "base" || j.Rcpts[i].Binding != "id-1" || !j.Rcpts[i].Selected {
			t.Fatalf("recipient %d of a possible handoff moved: %q %+v", i, j.RouteOf(i), j.Rcpts[i])
		}
	}
}

// rerouteTo leases recipients on their route and reports that
// selection chose another.
func (f *fixture) rerouteTo(qid queue.QueueID, to string, rcpts ...int) {
	f.t.Helper()

	j := f.job(qid)

	l := f.leaseOf(qid, j.RouteOf(rcpts[0]), rcpts...)

	res := make([]queue.Result, len(rcpts))
	for i, r := range rcpts {
		res[i] = queue.Result{Recipient: r, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: to}
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), res); err != nil {
		f.t.Fatal(err)
	}
}

// leaseBound leases recipients with the route's egress identity.
func (f *fixture) leaseBound(qid queue.QueueID, route, binding string, rcpts ...int) queue.Lease {
	f.t.Helper()

	l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: route, Rcpts: rcpts, Binding: binding})
	if err != nil {
		f.t.Fatalf("lease %v: %v", rcpts, err)
	}

	return l
}

// checkRerouted checks the state after the first report of
// testRouteSelected.
func checkRerouted(f *fixture, qid queue.QueueID) {
	t := f.t

	j := f.job(qid)
	if r := j.Rcpts[0]; j.RouteOf(0) != "hub" || !r.Selected || r.Attempts != 0 || r.Failures != 0 || r.Due.After(f.now()) || r.Binding != "" {
		t.Fatalf("rerouted recipient: %q %+v", j.RouteOf(0), r)
	}

	if r := j.Rcpts[1]; j.RouteOf(1) != "base" || !r.Selected || r.Attempts != 1 {
		t.Fatalf("bound recipient: %q %+v", j.RouteOf(1), r)
	}

	on := ""

	for _, c := range f.selectAll() {
		if c.QID == qid && slices.Equal(c.Rcpts, []int{0}) {
			on = c.Route
		}
	}

	if on != "hub" {
		t.Fatalf("rerouted recipient selected on %q", on)
	}
}
