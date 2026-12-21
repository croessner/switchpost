package filestore

import (
	"testing"

	"github.com/croessner/switchpost/internal/queue"
)

// TestEscalateRetention (M4.5f): escalation keeps the newest
// queue.MaxCopyFailures escalated records and every pending one, and an
// unknown number marks nothing.
func TestEscalateRetention(t *testing.T) {
	s := &state{}

	n := queue.MaxCopyFailures + 50
	for i := 1; i <= n; i++ {
		s.Copies = append(s.Copies, queue.CopyFailure{Seq: int64(i)})
	}

	seqs := make([]int64, 0, n)
	for i := 1; i <= n-10; i++ {
		seqs = append(seqs, int64(i))
	}

	s.escalate(append(seqs, int64(n+7)))

	if len(s.Copies) != queue.MaxCopyFailures+10 || s.Copies[0].Seq != 41 || !s.Copies[0].Escalated {
		t.Fatalf("kept %d, first %+v", len(s.Copies), s.Copies[0])
	}

	for _, c := range s.Copies[queue.MaxCopyFailures:] {
		if c.Escalated {
			t.Fatalf("pending record marked: %+v", c)
		}
	}

	// A pending record before them does not stop the drop.
	g := &state{}
	for i := 1; i <= n; i++ {
		g.Copies = append(g.Copies, queue.CopyFailure{Seq: int64(i)})
	}

	g.escalate(seqs[1:])

	if len(g.Copies) != queue.MaxCopyFailures+11 || g.Copies[0].Seq != 1 || g.Copies[0].Escalated || g.Copies[1].Seq != 41 {
		t.Fatalf("with a pending first record: kept %d, %+v %+v", len(g.Copies), g.Copies[0], g.Copies[1])
	}
}
