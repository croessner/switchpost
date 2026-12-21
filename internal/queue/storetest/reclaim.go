package storetest

import (
	"bytes"
	"io"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

func (f *fixture) reclaimAll() {
	f.t.Helper()

	for round := 0; ; round++ {
		if round == maxRounds {
			f.t.Fatalf("reclaim: still more after %d calls", maxRounds)
		}

		more, err := f.s.Reclaim(f.ctx)
		if err != nil {
			f.t.Fatalf("reclaim: %v", err)
		}

		if !more {
			return
		}
	}
}

func (f *fixture) deletion() (int64, time.Time) {
	f.t.Helper()

	b, at, err := f.s.Deletion(f.ctx)
	if err != nil {
		f.t.Fatalf("deletion: %v", err)
	}

	return b, at
}

// deliverAll leases qid's only candidate and delivers every recipient.
func (f *fixture) deliverAll(n int) {
	f.t.Helper()

	_, l := f.lease()

	results := make([]queue.Result, n)
	for i := range results {
		results[i] = queue.Result{Recipient: i, Outcome: queue.OutcomeDelivered}
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), results); err != nil {
		f.t.Fatalf("report: %v", err)
	}
}

// testReclaim: completion marks the content; the marked bytes and the
// oldest mark survive a restart; the job, and its acceptance's answer,
// stay until Reclaim deleted the content; then Sweep forgets them.
func testReclaim(f *fixture) {
	t := f.t

	if b, at := f.deletion(); b != 0 || !at.IsZero() {
		t.Fatalf("empty backlog: %d %v", b, at)
	}

	acc, qid := f.publish(envelope(1, "a"), body)
	marked := f.now()

	f.deliverAll(1)
	f.advance(time.Minute)
	f.reopen()

	if b, at := f.deletion(); b != int64(len(body)) || !at.Equal(marked) {
		t.Fatalf("backlog after completion: %d %v, want %d %v", b, at, len(body), marked)
	}

	f.advance(2*time.Hour + queue.OrphanGrace)
	f.sweepAll()

	if st, got := f.clarify(acc, ""); st != queue.ClarifyReleased || got != qid {
		t.Fatalf("clarify while marked: %s %s", st, got)
	}

	if _, ok, _ := f.s.Job(f.ctx, qid); !ok {
		t.Fatal("job forgotten before its content was deleted")
	}

	f.reclaimAll()

	if b, at := f.deletion(); b != 0 || !at.IsZero() {
		t.Fatalf("backlog after reclaim: %d %v", b, at)
	}

	if st, got := f.clarify(acc, ""); st != queue.ClarifyReleased || got != qid {
		t.Fatalf("clarify after deletion: %s %s", st, got)
	}

	f.sweepAll()

	if _, ok, _ := f.s.Job(f.ctx, qid); ok {
		t.Fatal("finished job kept after deletion")
	}
}

// testReclaimCapacity: a completed message leaves the message count at
// once, so the next one is accepted while its content is still marked.
func testReclaimCapacity(f *fixture) {
	f.publish(envelope(1, "a"), body)
	f.deliverAll(1)

	f.publish(envelope(1, "a"), body)

	if !refusedFull(f) {
		f.t.Fatal("a second open message was accepted beyond MaxMessages 1")
	}

	f.reclaimAll()

	if !refusedFull(f) {
		f.t.Fatal("reclaim freed a message slot twice")
	}
}

// testReclaimAbort: an aborted preparation's content goes through the
// same bounded deletion; nothing stays marked afterwards.
func testReclaimAbort(f *fixture) {
	acc, _ := f.prepare()
	f.write(acc, body)

	if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	f.reclaimAll()

	if b, at := f.deletion(); b != 0 || !at.IsZero() {
		f.t.Fatalf("backlog after an aborted preparation: %d %v", b, at)
	}
}

// testStaleReader: a reader opened before completion either reads the
// whole content or ends with an error once the content is deleted; never
// other bytes.
func testStaleReader(f *fixture) {
	t := f.t

	f.publish(envelope(1, "a"), body)
	_, l := f.lease()

	rc, _, _, err := f.s.OpenContent(f.ctx, queue.Token(l.Token))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}); err != nil {
		t.Fatal(err)
	}

	f.reclaimAll()

	got, err := io.ReadAll(rc)
	if err == nil && !bytes.Equal(got, body) {
		t.Fatalf("stale reader read other bytes: %q", got)
	}
}

// testReclaimReportPending: a failed message with a report pending keeps
// its content unmarked, while a completed one is marked; an interrupted
// cleanup resumes after a restart and touches only the marked content.
func testReclaimReportPending(f *fixture) {
	t := f.t

	_, a := f.publish(envelope(1, "a"), body)
	_, la := f.lease()

	if err := f.s.Report(f.ctx, queue.Token(la.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550}}); err != nil {
		t.Fatal(err)
	}

	other := append([]byte("second "), body...)
	_, b := f.publish(envelope(1, "b"), other)
	f.deliverAll(1)
	f.reopen() // cleanup interrupted before any batch

	if n, _ := f.deletion(); n != int64(len(other)) {
		t.Fatalf("backlog %d, want only the completed message's %d", n, len(other))
	}

	f.reclaimAll()

	ja := f.job(a)
	if ja.ContentReleased || !ja.Rcpts[0].ReportPending {
		t.Fatalf("failed message with a report pending: %+v", ja)
	}

	if !f.job(b).ContentReleased {
		t.Fatal("completed message not released")
	}

	if n, at := f.deletion(); n != 0 || !at.IsZero() {
		t.Fatalf("backlog after reclaim: %d %v", n, at)
	}
}
