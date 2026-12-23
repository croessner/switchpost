package filestore

import (
	"context"
	"io"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Contract returns the store behind the store-neutral queue.Store
// interface. The file store works in memory under its own lock and syncs
// before it returns, so the contexts only bound the caller's wait, which is
// never longer than one local fsync; they are not consulted.
func (s *Store) Contract() queue.Store { return contract{s} }

type contract struct{ s *Store }

var _ queue.Store = contract{}

func (c contract) Prepare(_ context.Context, acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return c.s.Prepare(acc, deadline)
}

func (c contract) PrepareAs(_ context.Context, acc queue.AcceptanceID, qid queue.QueueID, deadline time.Time) (queue.QueueID, error) {
	return c.s.PrepareAs(acc, qid, deadline)
}

func (c contract) PrepareReport(_ context.Context, acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return c.s.PrepareReport(acc, deadline)
}

func (c contract) WriteContent(_ context.Context, acc queue.AcceptanceID, r io.Reader) (int64, string, error) {
	return c.s.WriteContent(acc, r)
}

func (c contract) Publish(_ context.Context, acc queue.AcceptanceID, env queue.Envelope, length int64, sum string, policy queue.RetryPolicy) (queue.QueueID, error) {
	return c.s.Publish(acc, env, length, sum, policy)
}

func (c contract) Abort(_ context.Context, acc queue.AcceptanceID, deadline time.Time) error {
	return c.s.Abort(acc, deadline)
}

func (c contract) Clarify(_ context.Context, acc queue.AcceptanceID, sum string) (queue.Clarification, queue.QueueID, error) {
	return c.s.Clarify(acc, sum)
}

func (c contract) SetRetry(p queue.RetryPolicy) error { return c.s.SetRetry(p) }

func (c contract) Cursor(context.Context) (int64, error) { return c.s.Cursor(), nil }

func (c contract) Select(_ context.Context, limit int, keep func(*queue.Candidate) bool) ([]queue.Candidate, error) {
	return c.s.Select(limit, keep), nil
}

func (c contract) Lease(_ context.Context, cand queue.Candidate) (queue.Lease, error) {
	return c.s.Lease(cand)
}

func (c contract) Renew(_ context.Context, token queue.Token) (time.Time, error) {
	return c.s.Renew(token)
}

func (c contract) KeepHookData(_ context.Context, token queue.Token, changed string) error {
	return c.s.KeepHookData(token, changed)
}

func (c contract) MarkRisk(_ context.Context, token queue.Token, rcpts []int) error {
	return c.s.MarkRisk(token, rcpts)
}

func (c contract) Report(_ context.Context, token queue.Token, results []queue.Result) error {
	return c.s.Report(token, results)
}

func (c contract) Hold(_ context.Context, token queue.Token) (queue.QueueID, error) {
	return c.s.Hold(token)
}

func (c contract) HoldRecipients(_ context.Context, qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	return c.s.HoldRecipients(qid, rcpts, lock)
}

func (c contract) ReleaseRecipients(_ context.Context, qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	return c.s.ReleaseRecipients(qid, rcpts, lock)
}

func (c contract) HoldChecked(_ context.Context, qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error) {
	return c.s.HoldChecked(qid, rcpts, lock, release, version)
}

func (c contract) LeaseInfo(_ context.Context, token queue.Token) (queue.ActiveLease, bool, error) {
	l, ok := c.s.LeaseInfo(token)

	return l, ok, nil
}

func (c contract) OpenContent(_ context.Context, token queue.Token) (io.ReadCloser, int64, string, error) {
	return c.s.OpenContent(token)
}

func (c contract) PendingReports(_ context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error) {
	return c.s.PendingReports(after, limit), nil
}

func (c contract) MarkDelayed(_ context.Context, acceptedBefore, now time.Time, limit int) (int, error) {
	return c.s.MarkDelayed(acceptedBefore, now, limit)
}

func (c contract) DropReports(_ context.Context, r queue.ReportOf) error {
	return c.s.DropReports(r)
}

func (c contract) ReportContent(_ context.Context, qid queue.QueueID) (io.ReadCloser, int64, string, error) {
	return c.s.ReportContent(qid)
}

func (c contract) Job(_ context.Context, qid queue.QueueID) (queue.Job, bool, error) {
	// A failed store answers unavailable, never "no such job".
	if c.s.Failed() {
		return queue.Job{}, false, queue.ErrFailed
	}

	j, ok := c.s.Job(qid)

	return j, ok, nil
}

func (c contract) Jobs(_ context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error) {
	if c.s.Failed() {
		return nil, queue.ErrFailed
	}

	return c.s.Jobs(after, limit), nil
}

func (c contract) CopyFailures(_ context.Context, after int64, limit int, pending bool) ([]queue.CopyFailure, error) {
	return c.s.CopyFailures(after, limit, pending)
}

func (c contract) EscalateCopyFailures(_ context.Context, seqs []int64) error {
	return c.s.EscalateCopyFailures(seqs)
}

func (c contract) Events(_ context.Context, qid queue.QueueID, from, count int) ([]queue.Event, error) {
	return c.s.Events(qid, from, count)
}

func (c contract) Submission(_ context.Context, id string, after int64, limit int) (queue.SubmissionRecord, error) {
	return c.s.Submission(id, after, limit)
}

func (c contract) Active(context.Context) ([]queue.ActiveLease, error) { return c.s.Active(), nil }

// Expire and Sweep finish their work in one call.
func (c contract) Expire(context.Context) (bool, error) { return false, c.s.Expire() }

func (c contract) Sweep(context.Context) (bool, error) { return false, c.s.Sweep() }

func (c contract) Reclaim(context.Context) (bool, error) { return c.s.Reclaim() }

func (c contract) Deletion(context.Context) (int64, time.Time, error) {
	b, t := c.s.Deletion()

	return b, t, nil
}

func (c contract) Inventory(_ context.Context, now time.Time) (queue.Inventory, error) {
	return c.s.Inventory(now), nil
}

func (c contract) Close() error { return c.s.Close() }

func (c contract) Occupancy(context.Context) (queue.Occupancy, error) { return c.s.Occupancy() }

// Lead is always true: the store has one owner.
func (c contract) Lead(context.Context, time.Duration) (bool, error) { return true, nil }

func (c contract) ChangeChecked(_ context.Context, qid queue.QueueID, rcpts []int, ch queue.Change, version string) ([]int, string, error) {
	return c.s.ChangeChecked(qid, rcpts, ch, version)
}
