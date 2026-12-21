package storetest

import (
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testCopyFailures (M4.5f): every automatic copy that ends failed, by a
// report, by its lifetime or after an expired lease, leaves one durable
// record with the same transaction; a visible recipient leaves none.
// The records survive a restart and the end of the job; escalation marks
// them, idempotently, and a restart keeps the marks.
func testCopyFailures(f *fixture) {
	t := f.t
	env := envelope(2, "a")
	env.Recipients[1].Via = []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "archive", Hidden: true}}
	_, reported := f.publish(env, body)
	_, idle := f.publish(env, body)
	_, leased := f.publish(env, body)

	f.reportOne(reported, 1, true, queue.Result{Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "rcpt.refused"})
	f.reportOne(reported, 0, false, queue.Result{Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "rcpt.refused"})

	if _, err := f.s.Lease(f.ctx, queue.Candidate{QID: leased, Route: "a", Rcpts: []int{1}, Hidden: true}); err != nil {
		t.Fatalf("copy lease: %v", err)
	}

	got := f.copyFailures(true)
	if len(got) != 1 || !reportedRecord(got[0], reported) {
		t.Fatalf("after the report: %+v", got)
	}

	f.advance(policy.MaxAge + time.Hour)
	f.expireAll()
	f.reopen()

	got = f.copyFailures(true)
	checkCopyFailures(t, got, []queue.QueueID{reported, idle, leased})
	f.checkEscalation(got)
}

// checkEscalation escalates the middle record of got alone, as a store
// must when a lower number commits after a higher one was listed, then
// all of them twice, across restarts and the end of the jobs.
func (f *fixture) checkEscalation(got []queue.CopyFailure) {
	t := f.t

	if err := f.s.EscalateCopyFailures(f.ctx, []int64{got[1].Seq}); err != nil {
		t.Fatalf("escalate: %v", err)
	}

	f.reopen()
	f.sweepAll()

	if pending := f.copyFailures(true); len(pending) != 2 || pending[0].Seq != got[0].Seq || pending[1].Seq != got[2].Seq {
		t.Fatalf("pending after escalating the middle one: %+v", pending)
	}

	if all := f.copyFailures(false); len(all) != 3 || all[0].Escalated || !all[1].Escalated || all[2].Escalated {
		t.Fatalf("all after escalating the middle one: %+v", all)
	}

	f.checkAfter(got)

	for range 2 {
		if err := f.s.EscalateCopyFailures(f.ctx, []int64{got[0].Seq, got[1].Seq, got[2].Seq}); err != nil {
			t.Fatalf("escalate all: %v", err)
		}
	}

	f.reopen()

	if pending := f.copyFailures(true); len(pending) != 0 {
		t.Fatalf("pending after escalating all: %+v", pending)
	}

	if all := f.copyFailures(false); len(all) != 3 || !all[0].Escalated || !all[2].Escalated {
		t.Fatalf("all after escalating all: %+v", all)
	}
}

// reportedRecord reports whether c is the pending record of the copy
// of qid that a 550 5.1.1 report failed.
func reportedRecord(c queue.CopyFailure, qid queue.QueueID) bool {
	return c.QID == string(qid) && c.Recipient == 1 && c.Route == "a" && c.Code == 550 && c.Enhanced == "5.1.1" &&
		c.Reason == "rcpt.refused" && !c.At.IsZero() && !c.Escalated
}

// checkAfter lists from the middle record of got on.
func (f *fixture) checkAfter(got []queue.CopyFailure) {
	if after, err := f.s.CopyFailures(f.ctx, got[1].Seq, 10, false); err != nil || len(after) != 1 || after[0].Seq != got[2].Seq {
		f.t.Fatalf("after %d: %+v, %v", got[1].Seq, after, err)
	}
}

func (f *fixture) copyFailures(pending bool) []queue.CopyFailure {
	f.t.Helper()

	got, err := f.s.CopyFailures(f.ctx, 0, 100, pending)
	if err != nil {
		f.t.Fatalf("copy failures: %v", err)
	}

	return got
}

// checkCopyFailures wants one record of recipient 1 on route a for each
// of want, in ascending sequence, and no other.
func checkCopyFailures(t *testing.T, got []queue.CopyFailure, want []queue.QueueID) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("records: %+v, want %v", got, want)
	}

	seen := map[string]bool{}

	for i, c := range got {
		if seen[c.QID] || c.Recipient != 1 || c.Route != "a" || c.Reason == "" || (i > 0 && c.Seq <= got[i-1].Seq) {
			t.Fatalf("record %d: %+v", i, c)
		}

		seen[c.QID] = true
	}

	for _, qid := range want {
		if !seen[string(qid)] {
			t.Fatalf("no record for %s: %+v", qid, got)
		}
	}
}
