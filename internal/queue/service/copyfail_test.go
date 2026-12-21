package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// copyStore holds copy failure records; escalate fails while fail is set.
type copyStore struct {
	queue.Store
	recs []queue.CopyFailure
	fail bool
}

func (c *copyStore) CopyFailures(_ context.Context, after int64, limit int, pending bool) ([]queue.CopyFailure, error) {
	var out []queue.CopyFailure

	for _, r := range c.recs {
		if r.Seq > after && (!pending || !r.Escalated) && len(out) < limit {
			out = append(out, r)
		}
	}

	return out, nil
}

func (c *copyStore) EscalateCopyFailures(_ context.Context, seqs []int64) error {
	if c.fail {
		return errors.New("store unavailable")
	}

	for i := range c.recs {
		if slices.Contains(seqs, c.recs[i].Seq) {
			c.recs[i].Escalated = true
		}
	}

	return nil
}

// TestEscalateCopies (M4.5f): each maintenance step hands the pending
// records to OnCopyFailure and marks them; a record whose mark failed is
// handed over again on the next step, so none is lost.
func TestEscalateCopies(t *testing.T) {
	st := &copyStore{recs: []queue.CopyFailure{{Seq: 3, QID: "Q1"}, {Seq: 7, QID: "Q2"}}, fail: true}

	var got []int64

	s := &Service{cfg: Config{Store: st, RequestTimeout: time.Second, OnError: func(string, error) {}, OnFailed: func(error) {},
		OnCopyFailure: func(c queue.CopyFailure) { got = append(got, c.Seq) }}}

	s.escalateCopies()

	st.fail = false

	s.escalateCopies()
	s.escalateCopies()

	if len(got) != 4 || got[2] != 3 || got[3] != 7 {
		t.Fatalf("escalated %v, want [3 7 3 7]", got)
	}

	if pending, _ := st.CopyFailures(context.Background(), 0, 10, true); len(pending) != 0 {
		t.Fatalf("still pending: %+v", pending)
	}

	st.recs = append(st.recs, queue.CopyFailure{Seq: 9})
	s.cfg.OnCopyFailure = nil
	s.escalateCopies()

	if pending, _ := st.CopyFailures(context.Background(), 0, 10, true); len(pending) != 1 {
		t.Fatalf("without a consumer a record was marked: %+v", pending)
	}
}

// TestEscalateBacklog: one tick drains several full batches.
func TestEscalateBacklog(t *testing.T) {
	st := &copyStore{}
	for i := range 3*escalateLimit + 1 {
		st.recs = append(st.recs, queue.CopyFailure{Seq: int64(i + 1)})
	}

	n := 0
	s := &Service{cfg: Config{Store: st, RequestTimeout: time.Second, OnError: func(string, error) {}, OnFailed: func(error) {},
		OnCopyFailure: func(queue.CopyFailure) { n++ }}}

	s.escalateCopies()

	if n != 3*escalateLimit+1 {
		t.Fatalf("escalated %d in one tick", n)
	}
}
