package storetest

import (
	"bytes"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testReportHeadroom (M3.5 WP-4b): in a queue full of failed mail, a
// generated report may still be prepared and written within the report
// headroom (queue.ReportHeadroom: one message and 50 bytes here), the
// mark survives a restart, and its publication releases the original's
// content. Ordinary mail and a report beyond the headroom are refused.
func testReportHeadroom(f *fixture) {
	t := f.t

	// Ordinary mail has no byte headroom.
	plain, _ := f.prepare()

	_, _, err := f.s.WriteContent(f.ctx, plain, bytes.NewReader(make([]byte, 1010)))
	is(t, "ordinary mail beyond the byte limit", err, queue.ErrFull)

	if err := f.s.Abort(f.ctx, plain, f.now()); err != nil {
		t.Fatalf("abort: %v", err)
	}

	orig := envelope(1, "a")
	orig.From = "sender@example.org"
	_, oq := f.publish(orig, []byte(strings.Repeat("x", 980)))
	f.report(f.leaseOf(oq, "a", 0), 0, queue.OutcomeFailed)

	_, err = f.s.Prepare(f.ctx, queue.NewAcceptanceID(), f.now().Add(time.Hour))
	is(t, "ordinary mail in a full queue", err, queue.ErrFull)

	// Beyond the byte headroom.
	big := queue.NewAcceptanceID()
	if _, err := f.s.PrepareReport(f.ctx, big, f.now().Add(time.Hour)); err != nil {
		t.Fatalf("prepare report: %v", err)
	}

	_, _, err = f.s.WriteContent(f.ctx, big, bytes.NewReader(make([]byte, 100)))
	is(t, "a report beyond the byte headroom", err, queue.ErrFull)

	_, err = f.s.PrepareReport(f.ctx, queue.NewAcceptanceID(), f.now().Add(time.Hour))
	is(t, "a report beyond the message headroom", err, queue.ErrFull)

	if err := f.s.Abort(f.ctx, big, f.now()); err != nil {
		t.Fatalf("abort: %v", err)
	}

	acc := queue.NewAcceptanceID()
	if _, err := f.s.PrepareReport(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		t.Fatalf("prepare report: %v", err)
	}

	f.reopen()

	content := []byte(strings.Repeat("r", 40))
	f.write(acc, content)

	// The headroom serves reports only.
	ordinary := envelope(1, "a")
	_, err = f.s.Publish(f.ctx, acc, ordinary, int64(len(content)), sum(content), policy)
	is(t, "ordinary mail from a report acceptance", err, queue.ErrConflict)

	rep := envelope(1, "a")
	rep.From = ""
	rep.Report = &queue.ReportOf{QueueID: oq, Recipients: []int{0}}

	if _, err := f.s.Publish(f.ctx, acc, rep, int64(len(content)), sum(content), policy); err != nil {
		t.Fatalf("publish report: %v", err)
	}

	if !f.job(oq).ContentReleased {
		t.Fatal("the report did not release the original")
	}
}
