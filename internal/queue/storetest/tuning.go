package storetest

import (
	"bytes"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testTuning (M15.1): the store counts what it holds, keeps unpublished content
// within its own limit, leases for the configured terms, and forgets a done
// job after the configured grace.
func testTuning(f *fixture) {
	t := f.t

	want := func(what string, messages, content, staged int64) {
		t.Helper()

		if u, err := f.s.Occupancy(f.ctx); err != nil || u != (queue.Occupancy{Messages: messages, Bytes: content, Staged: staged}) {
			t.Errorf("%s: %+v %v", what, u, err)
		}
	}

	want("empty", 0, 0, 0)

	_, qid := f.publish(envelope(1, "a"), make([]byte, 90))

	want("published", 1, 90, 0)

	acc, _ := f.prepare()
	f.write(acc, make([]byte, 60))
	want("one staged", 2, 150, 60)

	other, _ := f.prepare()
	_, _, err := f.s.WriteContent(f.ctx, other, bytes.NewReader(make([]byte, 50)))
	is(t, "more staged than allowed", err, queue.ErrFull)

	if err := f.s.Abort(f.ctx, other, f.now()); err != nil {
		t.Fatal(err)
	}

	start := f.now()
	l := f.leaseOf(qid, "a", 0)

	if !l.Deadline.Equal(start.Add(30*time.Second)) || !l.FixedEnd.Equal(start.Add(time.Minute)) {
		t.Errorf("leased until %v, at most %v from %v", l.Deadline, l.FixedEnd, start)
	}

	f.advance(20 * time.Second)

	if d, err := f.s.Renew(f.ctx, queue.Token(l.Token)); err != nil || !d.Equal(start.Add(50*time.Second)) {
		t.Errorf("renewed until %v: %v", d, err)
	}

	if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeRelayed, Code: 250}}); err != nil {
		t.Fatal(err)
	}

	f.reclaimAll()
	f.advance(time.Hour + 3*time.Minute) // past the acceptance's deadline and the grace
	f.sweepAll()

	if _, ok, err := f.s.Job(f.ctx, qid); ok || err != nil {
		t.Errorf("still kept after the grace: %t %v", ok, err)
	}
}
