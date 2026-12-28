package queue

import (
	"errors"
	"slices"
	"time"
)

// SubmissionClaim is how long after its first dispatch a native submission may
// be published for the first time. A record outlives its job by at least as
// much, so whatever has lost its record is refused as stale and never queued
// again.
const SubmissionClaim = 7 * 24 * time.Hour

// Submission identifies a native submission (M17.1, ARCHITECTURE "Migrating
// ShardPost submission from Postfix"). Its publication leaves a record until
// Retain after the end of the job; a repetition with the same Binding, which
// condenses the account, the envelope and the content as the producer named
// them, is answered with the first queue ID and publishes nothing.
type Submission struct {
	// ID condenses the service, the account and the job's ID there.
	ID            string        `json:"id"`
	Binding       string        `json:"binding"`
	FirstDispatch time.Time     `json:"first_dispatch"`
	Retain        time.Duration `json:"retain"`
	// Hold is the request for a later release that its service has carried out,
	// for the delivery reports (RFC 4865 §5.1.2).
	Hold string `json:"hold,omitempty"`
}

// Stale reports that the time for a first publication is over.
func (s *Submission) Stale(now time.Time) bool {
	return now.Sub(s.FirstDispatch) >= SubmissionClaim
}

// Kept is how long the record outlives the job: longer by what the producer's
// clock was ahead at the acceptance, so that no record ends before its claim.
func (s *Submission) Kept(accepted time.Time) time.Duration {
	return s.Retain + max(0, s.FirstDispatch.Sub(accepted))
}

// Errors of native submissions; none of them changed anything.
var (
	// ErrSubmissionConflict refuses other data under an ID with a record.
	ErrSubmissionConflict = errors.New("queue: different data under the same submission")
	// ErrSubmissionStale refuses a first publication after SubmissionClaim.
	ErrSubmissionStale = errors.New("queue: submission outside its replay window")
	ErrNoSubmission    = errors.New("queue: unknown submission")
)

// SubmissionRecord is what a store keeps of a native submission, also after its
// job is gone.
type SubmissionRecord struct {
	ID      string        `json:"id"`
	Binding string        `json:"binding"`
	QID     string        `json:"qid"`
	Retain  time.Duration `json:"retain"`
	// Ended is when the job was forgotten; the record goes Retain later.
	Ended time.Time `json:"ended,omitzero"`
	// Seq is the number of the last status.
	Seq int64 `json:"seq,omitempty"`
	// Origins are, per recipient of the job, the submitted recipients it
	// stands for (Via.Origin).
	Origins [][]int `json:"origins"`
	// Statuses holds each recipient's latest outcome, in the order of Seq.
	Statuses []SubmissionStatus `json:"statuses,omitempty"`
}

// Over reports a record that is no longer needed.
func (r *SubmissionRecord) Over(now time.Time) bool {
	return !r.Ended.IsZero() && !now.Before(r.Ended.Add(r.Retain))
}

// SubmissionStatus is a recipient's latest outcome. Seq grows within the
// submission with every outcome; a later one replaces the recipient's former.
type SubmissionStatus struct {
	Seq       int64     `json:"seq"`
	Recipient int       `json:"recipient"`
	State     State     `json:"state"`
	Code      int       `json:"code,omitempty"`
	Enhanced  string    `json:"enhanced,omitempty"`
	At        time.Time `json:"at"`
}

// Put replaces the recipient's status by e under the next number.
func (r *SubmissionRecord) Put(e Event) {
	r.Seq++
	r.Statuses = append(slices.DeleteFunc(r.Statuses, func(s SubmissionStatus) bool { return s.Recipient == e.Recipient }),
		SubmissionStatus{Seq: r.Seq, Recipient: e.Recipient, State: e.State, Code: e.Code, Enhanced: e.Enhanced, At: e.At})
}

// Since returns at most limit statuses after seq, oldest first.
func (r *SubmissionRecord) Since(seq int64, limit int) []SubmissionStatus {
	i := slices.IndexFunc(r.Statuses, func(s SubmissionStatus) bool { return s.Seq > seq })
	if i < 0 {
		return nil
	}

	return slices.Clone(r.Statuses[i:min(len(r.Statuses), i+limit)])
}

// SubmittedOrigins are the submitted recipients each recipient stands for;
// none for an automatic copy.
func (e *Envelope) SubmittedOrigins() [][]int {
	out := make([][]int, len(e.Recipients))

	for i, r := range e.Recipients {
		out[i] = []int{}

		for _, v := range r.Via {
			if !v.Hidden && v.Origin != NoOrigin && !slices.Contains(out[i], v.Origin) {
				out[i] = append(out[i], v.Origin)
			}
		}
	}

	return out
}
