package queue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Moving a queue to another store (M15.5). Nothing serves either store
// meanwhile. The target is filled and read back in full before the source is
// closed for good, and only then opens, so at every moment at most one of them
// can be served, and a move that was cut short starts again or ends itself.

// Move phases of a store. An ordinary store has none.
const (
	PhaseImporting = "importing" // a target being filled: worthless by itself
	PhaseComplete  = "complete"  // a target that holds everything, not yet open
	PhaseMoved     = "moved"     // a source whose queue lives elsewhere now
)

// MovePhase is a store's part in a move. ID names the move at both ends, so that a
// target left complete by one that was given up is never taken for the end of
// another; From names a complete target's source.
type MovePhase struct{ Phase, ID, From string }

// String is the form a store keeps.
func (p MovePhase) String() string { return strings.TrimSpace(p.Phase + " " + p.ID + " " + p.From) }

// ParseMovePhase reads what String wrote.
func ParseMovePhase(s string) MovePhase {
	var p MovePhase

	p.Phase, s, _ = strings.Cut(strings.TrimSpace(s), " ")
	p.ID, p.From, _ = strings.Cut(s, " ")

	return p
}

// Fillable is why a target in phase p must not be emptied for a move from from.
// An unfinished import is worthless, and a queue that moved away is not here. A
// complete copy may be the only one left: it is given up only for a new attempt
// from the source it came from, which then still holds the queue, or when the
// operator names it in discard.
func (p MovePhase) Fillable(from, discard string) error {
	if p.Phase != PhaseComplete || p.From == from || p.ID == discard {
		return nil
	}

	return fmt.Errorf("it holds the queue of %s, complete from move %s: finish that move, or discard it by its ID if it was given up", p.From, p.ID)
}

// ErrMoved says that the store is part of a move and serves nothing.
var ErrMoved = fmt.Errorf("%w: the store is part of a move", ErrFailed)

// MovedJob is one job with everything a store keeps for it.
type MovedJob struct {
	Job      Job
	Deadline time.Time // of its acceptance
	Events   []Event
}

// Ledger is what a store keeps beside its jobs.
type Ledger struct {
	Cursor, Attempt int64
	// Aborted are the acceptances that must never be published.
	Aborted  []MovedAbort
	Copies   []CopyFailure
	Receipts []MovedReceipt
	Charges  []MovedCharge
	// Submissions are the records of native submissions with all statuses.
	Submissions []SubmissionRecord
}

// MovedAbort is an aborted acceptance.
type MovedAbort struct {
	Acc      string
	Deadline time.Time
}

// MovedReceipt is a prepared copy's receipt.
type MovedReceipt struct {
	ID, Binding, QID string
	Expires          time.Time
}

// MovedCharge is an admission charge.
type MovedCharge struct {
	Key   string
	Event QuotaEvent
}

// Movable is a store that can be the source of a move.
type Movable interface {
	Store
	// MovedJobs lists up to limit jobs after after, finished ones included.
	MovedJobs(ctx context.Context, after QueueID, limit int) ([]MovedJob, error)
	// MovedContent opens a job's content.
	MovedContent(ctx context.Context, qid QueueID) (io.ReadCloser, error)
	Ledger(ctx context.Context) (Ledger, error)
	// Retire closes the store for good after move id.
	Retire(ctx context.Context, id string) error
}

// MoveTarget is a store being filled.
type MoveTarget interface {
	Movable
	// TakeJob stores a job; content is nil when it was released.
	TakeJob(ctx context.Context, j MovedJob, content io.Reader) error
	// Complete stores the ledger and marks the target complete by done.
	Complete(ctx context.Context, l Ledger, done MovePhase) error
}

// MoveCount accounts for a move.
type MoveCount struct {
	Jobs, Finished, Recipients, Open, Held int
	Bytes                                  int64
	// Damaged jobs had content that did not match its checksum before the move
	// and has moved as it is.
	Damaged int
}

func (c *MoveCount) add(j Job) {
	c.Jobs++

	if j.ContentReleased {
		c.Finished++
	} else {
		c.Bytes += j.Len
	}

	for _, r := range j.Rcpts {
		c.Recipients++

		if !r.State.Final() {
			c.Open++
		}

		if r.Held() {
			c.Held++
		}
	}
}

// movePage is how many jobs are listed at once.
const movePage = 100

// Move copies every job of src to dst and checks each one there, its content
// included. It returns what it moved; src is unchanged, and dst complete by move
// id from from.
func Move(ctx context.Context, src Movable, dst MoveTarget, id, from string) (MoveCount, error) {
	var (
		count MoveCount
		sums  = map[string]string{}
	)

	if err := settleForMove(ctx, src); err != nil {
		return count, err
	}

	err := eachJob(ctx, src, func(j MovedJob) error {
		if slices.ContainsFunc(j.Job.Rcpts, func(r RecipientInfo) bool { return r.State == StateActive || r.Token != "" }) {
			return fmt.Errorf("%s: a delivery is under way", j.Job.QID)
		}

		count.add(j.Job)

		sum, err := takeJob(ctx, src, dst, j)
		if sums[j.Job.QID] = sum; err == nil && sum != j.Job.Sum && sum != "" {
			count.Damaged++
		}

		return err
	})
	if err != nil {
		return count, err
	}

	l, err := src.Ledger(ctx)
	if err != nil {
		return count, err
	}

	if err := verifyMove(ctx, src, dst, sums); err != nil {
		return count, err
	}

	return count, dst.Complete(ctx, l, MovePhase{Phase: PhaseComplete, ID: id, From: from})
}

// settleForMove ends what only a running store could: leases of workers that are
// gone, and the deletion of released content.
func settleForMove(ctx context.Context, src Movable) error {
	for {
		if err := drainSteps(ctx, src.Expire, src.Reclaim, src.Sweep); err != nil {
			return err
		}

		active, err := src.Active(ctx)
		if err != nil || len(active) == 0 {
			return err
		}

		// They end by themselves, at the latest at the lease's fixed end.
		select {
		case <-ctx.Done():
			return fmt.Errorf("%d deliveries still hold a lease: %w", len(active), ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func drainSteps(ctx context.Context, steps ...func(context.Context) (bool, error)) error {
	for _, step := range steps {
		for more := true; more; {
			var err error
			if more, err = step(ctx); err != nil {
				return err
			}
		}
	}

	return nil
}

func eachJob(ctx context.Context, s Movable, do func(MovedJob) error) error {
	for after := QueueID(""); ; {
		page, err := s.MovedJobs(ctx, after, movePage)
		if err != nil {
			return err
		}

		for _, j := range page {
			if err := do(j); err != nil {
				return err
			}

			after = QueueID(j.Job.QID)
		}

		if len(page) < movePage {
			return nil
		}
	}
}

// takeJob copies one job and returns the checksum of the content it read.
func takeJob(ctx context.Context, src Movable, dst MoveTarget, j MovedJob) (string, error) {
	if j.Job.ContentReleased {
		return "", dst.TakeJob(ctx, j, nil)
	}

	rc, err := src.MovedContent(ctx, QueueID(j.Job.QID))
	if err != nil {
		return "", err
	}

	defer func() { _ = rc.Close() }()

	h := sha256.New()
	err = dst.TakeJob(ctx, j, io.TeeReader(rc, h))

	return hex.EncodeToString(h.Sum(nil)), err
}

// verifyMove reads both stores again and compares every job and every content.
func verifyMove(ctx context.Context, src, dst Movable, sums map[string]string) error {
	n := 0

	err := eachJob(ctx, dst, func(got MovedJob) error {
		n++

		want, err := src.MovedJobs(ctx, before(got.Job.QID), 1)
		if err != nil {
			return err
		}

		if len(want) != 1 || want[0].digest() != got.digest() {
			return fmt.Errorf("%s arrived changed", got.Job.QID)
		}

		return checkContent(ctx, dst, got.Job, sums[got.Job.QID])
	})
	if err == nil && n != len(sums) {
		return fmt.Errorf("%d of %d jobs arrived", n, len(sums))
	}

	return err
}

// before is the largest ID that sorts before qid: IDs are lower-case hexadecimal.
func before(qid string) QueueID {
	b := []byte(qid)
	b[len(b)-1]-- // '0' - 1 is '/', 'a' - 1 is '`': no ID ends in either

	return QueueID(b) + "~"
}

func checkContent(ctx context.Context, s Movable, j Job, sum string) error {
	if j.ContentReleased {
		return nil
	}

	rc, err := s.MovedContent(ctx, QueueID(j.QID))
	if err != nil {
		return err
	}

	defer func() { _ = rc.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return err
	}

	if hex.EncodeToString(h.Sum(nil)) != sum {
		return fmt.Errorf("%s: the content arrived changed", j.QID)
	}

	return nil
}

// digest is the same for two stores' forms of one job: the route a recipient is
// bound to, whether it stands with the envelope or beside it, times to the
// microsecond, and a removal by its recorded end.
func (m MovedJob) digest() string {
	j := m.Job
	j.Env.Recipients, j.Rcpts = slices.Clone(j.Env.Recipients), slices.Clone(j.Rcpts)
	j.AcceptedAt, j.Expires = stamp(j.AcceptedAt), stamp(j.Expires)

	for i := range j.Rcpts {
		r := &j.Rcpts[i]
		j.Env.Recipients[i].Route, r.Route = m.Job.RouteOf(i), ""
		r.Due, r.DelayAt, r.Expires, r.PausedAt = stamp(r.Due), stamp(r.DelayAt), stamp(r.Expires), stamp(r.PausedAt)

		if len(r.Locks) == 0 {
			r.Locks = nil
		}

		if j.Env.Recipients[i].Removed != nil {
			j.Env.Recipients[i].Removed = &Removal{}
		}
	}

	events := slices.Clone(m.Events)
	for i := range events {
		events[i].At = stamp(events[i].At)
	}

	j.Held = false                                            // derived
	b, _ := json.Marshal([]any{j, stamp(m.Deadline), events}) //nolint:errchkjson // plain values only
	h := sha256.Sum256(b)

	return hex.EncodeToString(h[:])
}

func stamp(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}

	return t.UTC().Truncate(time.Microsecond)
}
