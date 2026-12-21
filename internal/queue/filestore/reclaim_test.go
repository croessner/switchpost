package filestore

import (
	"fmt"
	"os"
	"testing"

	"github.com/croessner/switchpost/internal/queue"
)

// deliver leases qid's recipient and delivers it, so the content is marked.
func (f *fixture) deliver(qid queue.QueueID) {
	f.t.Helper()

	l, err := f.s.Lease(queue.Candidate{QID: qid, Route: "mailbox", Rcpts: []int{0}})
	if err != nil {
		f.t.Fatal(err)
	}

	if err := f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}}); err != nil {
		f.t.Fatal(err)
	}
}

// A crash after the unlink but before the deletion record leaves the mark;
// Open keeps it and the next Reclaim records the deletion.
func TestReclaimCrashBeforeRecord(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("synthetic\r\n", 1)
	f.deliver(qid)

	if err := os.Remove(f.s.contentPath(string(qid))); err != nil {
		t.Fatal(err)
	}

	f.reopen()

	if b, _ := f.s.Deletion(); b != int64(len("synthetic\r\n")) || f.s.st.Bytes != b {
		t.Fatalf("after the crash: pending %d bytes %d", b, f.s.st.Bytes)
	}

	if more, err := f.s.Reclaim(); err != nil || more {
		t.Fatalf("reclaim: %v %v", more, err)
	}

	f.reopen()

	if b, _ := f.s.Deletion(); b != 0 || f.s.st.Bytes != 0 {
		t.Fatalf("after reclaim: pending %d bytes %d", b, f.s.st.Bytes)
	}
}

// Open keeps a marked file in place for the reclaimer.
func TestOpenKeepsMarkedContent(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("synthetic\r\n", 1)
	f.deliver(qid)
	f.reopen()

	if _, err := os.Stat(f.s.contentPath(string(qid))); err != nil {
		t.Fatalf("marked content removed outside Reclaim: %v", err)
	}
}

// One Reclaim removes at most reclaimFiles files.
func TestReclaimBounded(t *testing.T) {
	f := newFixture(t)

	for i := range reclaimFiles + 3 {
		_, qid := f.accept(fmt.Sprintf("synthetic %d\r\n", i), 1)
		f.deliver(qid)
	}

	if more, err := f.s.Reclaim(); err != nil || !more || len(f.s.st.Pending) != 3 {
		t.Fatalf("first batch: %v %v, %d left", more, err, len(f.s.st.Pending))
	}

	if more, err := f.s.Reclaim(); err != nil || more || len(f.s.st.Pending) != 0 || f.s.st.Bytes != 0 {
		t.Fatalf("second batch: %v %v, %d left, %d bytes", more, err, len(f.s.st.Pending), f.s.st.Bytes)
	}
}

// A content record from before M2.5 has no time: its file went in the
// same step, so it means already deleted.
func TestLegacyContentRecord(t *testing.T) {
	st := newState()
	st.Jobs["q"] = &Job{QID: "q", Len: 9}
	st.Bytes = 9

	if err := st.apply(&record{T: recContent, QID: "q"}); err != nil {
		t.Fatal(err)
	}

	if st.Bytes != 0 || len(st.Pending) != 0 || !st.Jobs["q"].ContentReleased {
		t.Fatalf("legacy record: bytes %d pending %d", st.Bytes, len(st.Pending))
	}

	// A checkpoint from before M2.5 has no pending map.
	old := &state{Jobs: map[string]*Job{}}
	old.upgrade()

	if old.Pending == nil {
		t.Fatal("pending map missing after upgrade")
	}
}
