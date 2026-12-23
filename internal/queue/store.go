package queue

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"time"
)

// The store-neutral lifecycle contract (ARCHITECTURE §"QueueStore"). Only
// the queue manager calls it. FileQueueStore and PostgreSQLQueueStore
// implement it; internal/queue/storetest pins its behavior for both.

// Error classes beyond the per-operation sentinels.
var (
	// ErrUnavailable: the operation was definitely not applied and may be
	// retried later (backpressure).
	ErrUnavailable = errors.New("queue: store unavailable; nothing applied")
	// ErrUnknownOutcome: a deciding write may or may not have taken
	// effect. The caller resolves it: Publish and Abort through Clarify,
	// lease operations by treating the lease as lost (Expire then applies
	// the risk rules), never by a blind retry under a new identity.
	ErrUnknownOutcome = errors.New("queue: outcome of the write unknown")

	// ErrRaced: another manager of the queue leased since the limits were
	// judged; ErrPaced: the route's spacing has not passed (M15.2).
	ErrRaced = errors.New("queue: another manager leased meanwhile")
	ErrPaced = errors.New("queue: the route's spacing has not passed")
)

// Store is the lifecycle contract of one logical queue.
//
// Deciding calls (Publish, Abort, Clarify, Renew, MarkRisk, Report, Hold)
// should receive a context that carries a deadline but no cancellation from
// shutdown, so that a stop never abandons a decision half-way.
type Store interface {
	Prepare(ctx context.Context, acc AcceptanceID, deadline time.Time) (QueueID, error)
	// PrepareAs is Prepare under a queue ID the receiver chose, so that
	// filters could name the message before its content (M13.2). An empty one
	// is as Prepare; one that is in use answers ErrConflict.
	PrepareAs(ctx context.Context, acc AcceptanceID, qid QueueID, deadline time.Time) (QueueID, error)
	// PrepareReport is Prepare for a generated report or alert: the
	// acceptance and its content may use ReportHeadroom beyond the
	// capacity limits (M3.5 WP-4b).
	PrepareReport(ctx context.Context, acc AcceptanceID, deadline time.Time) (QueueID, error)
	// WriteContent stores the stream in bounded blocks and returns its
	// length and SHA-256. An identical retry is idempotent.
	WriteContent(ctx context.Context, acc AcceptanceID, r io.Reader) (int64, string, error)
	// Publish releases a prepared acceptance as a job. For a prepared copy
	// it may answer ErrReplayed or ErrCopyConflict (Copy).
	Publish(ctx context.Context, acc AcceptanceID, env Envelope, length int64, sum string, policy RetryPolicy) (QueueID, error)
	Abort(ctx context.Context, acc AcceptanceID, deadline time.Time) error
	Clarify(ctx context.Context, acc AcceptanceID, sum string) (Clarification, QueueID, error)

	// SetRetry replaces the retry schedule of failures to come; a job keeps its
	// lifetime and attempt cap (M16.3).
	SetRetry(policy RetryPolicy) error

	// Cursor is the durable 3:1 selection position.
	Cursor(ctx context.Context) (int64, error)
	// Select lists due work in due order, at most limit groups that keep
	// accepts. keep may narrow c.Rcpts (keeping c.Addrs in step) and must
	// not call the store; Lease then takes the narrowed set. Every due
	// group is considered until limit are kept.
	Select(ctx context.Context, limit int, keep func(c *Candidate) bool) ([]Candidate, error)
	Lease(ctx context.Context, c Candidate) (Lease, error)
	Renew(ctx context.Context, token Token) (time.Time, error)
	MarkRisk(ctx context.Context, token Token, rcpts []int) error
	// KeepHookData merges what outbound hooks of a valid lease changed into
	// Envelope.HookData (queuewire.MergeHookData).
	KeepHookData(ctx context.Context, token Token, changed string) error
	Report(ctx context.Context, token Token, results []Result) error
	// Hold sets LockIntegrity on the open recipients of the lease's job:
	// its stored content failed the checksum.
	Hold(ctx context.Context, token Token) (QueueID, error)
	// HoldRecipients adds lock to the open recipients rcpts of qid (all
	// when rcpts is empty) and ReleaseRecipients removes it; both return
	// the recipients that changed and are idempotent. Neither changes
	// attempts, failures, results or report obligations.
	HoldRecipients(ctx context.Context, qid QueueID, rcpts []int, lock string) ([]int, error)
	ReleaseRecipients(ctx context.Context, qid QueueID, rcpts []int, lock string) ([]int, error)
	// HoldChecked is HoldRecipients (release false) or ReleaseRecipients
	// (release true) on condition that HoldVersion of the job's
	// recipients is version, checked in the same step as the write; a
	// mismatch is ErrStale and changes nothing. It returns the changed
	// recipients and the version afterwards (M4.5 WP-2).
	HoldChecked(ctx context.Context, qid QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error)
	// ChangeChecked carries out an operator's change on condition of version, as
	// HoldChecked does (M16.2). A changed recipient is due at once, or failed
	// with ReasonCancelled; attempts, failures and the last reply stay.
	ChangeChecked(ctx context.Context, qid QueueID, rcpts []int, c Change, version string) ([]int, string, error)
	LeaseInfo(ctx context.Context, token Token) (ActiveLease, bool, error)
	OpenContent(ctx context.Context, token Token) (io.ReadCloser, int64, string, error)
	// PendingReports lists up to limit jobs with a report obligation
	// whose queue ID sorts after after, in queue ID order, so a caller
	// sweeps them all with a cursor; ReportContent
	// opens such a job's content without a lease, for the report the
	// queue manager generates (M3.5 WP-2).
	PendingReports(ctx context.Context, after QueueID, limit int) ([]QueueID, error)
	// MarkDelayed records the delay notice obligation (DelayPending and
	// DelayDone) of up to limit open recipients accepted at or before
	// acceptedBefore that owe one (Recipient.WantsDelayReport, a
	// non-null reverse-path, not yet marked) and returns how many it
	// marked (M3.5 WP-3b). Jobs with DelayPending count as pending
	// reports.
	MarkDelayed(ctx context.Context, acceptedBefore, now time.Time, limit int) (int, error)
	ReportContent(ctx context.Context, qid QueueID) (io.ReadCloser, int64, string, error)
	// DropReports ends the obligations r names without a publication:
	// the terminal path of a report that is never generated, a double
	// bounce without a destination and a failed alert, each logged by
	// the caller (M3.5 WP-4). It checks and discharges like a
	// publication carrying r, and releases content no obligation keeps.
	DropReports(ctx context.Context, r ReportOf) error
	Job(ctx context.Context, qid QueueID) (Job, bool, error)
	// Jobs lists up to limit queue IDs after after, in order, of the
	// published jobs whose content is not released: the management API's
	// listing pages through it (M4.5 WP-2b).
	Jobs(ctx context.Context, after QueueID, limit int) ([]QueueID, error)
	// Events lists the recorded outcomes of qid's recipients from to
	// from+count-1, by recipient and in the order they were recorded,
	// at most MaxEvents per recipient; ErrNoJob for an unknown job (M4.5
	// WP-2c). A caller pages by recipient, so a page stays bounded.
	Events(ctx context.Context, qid QueueID, from, count int) ([]Event, error)
	// Submission returns the record of a native submission with at most limit
	// statuses after after; ErrNoSubmission without one (M17.1).
	Submission(ctx context.Context, id string, after int64, limit int) (SubmissionRecord, error)
	// CopyFailures lists up to limit durable failure records of
	// automatic copies with a sequence number above after, in order;
	// pending lists only those not yet escalated. EscalateCopyFailures
	// marks exactly the records seqs names escalated, never a range, since
	// a record with a lower number may commit after a higher one was
	// listed; it keeps the newest MaxCopyFailures escalated ones and is
	// idempotent (M4.5f). For the same reason a listing that continues
	// after a number can miss a record committed later; only the pending
	// listing from 0 sees every record.
	CopyFailures(ctx context.Context, after int64, limit int, pending bool) ([]CopyFailure, error)
	EscalateCopyFailures(ctx context.Context, seqs []int64) error
	Active(ctx context.Context) ([]ActiveLease, error)

	// Expire and Sweep work in bounded batches and report whether more
	// work remains.
	Expire(ctx context.Context) (bool, error)
	Sweep(ctx context.Context) (bool, error)
	// Reclaim deletes one bounded batch of content marked for deletion;
	// Deletion reports the marked bytes and the oldest mark (zero when
	// none). A job stays until its mark is gone (M2.5).
	Reclaim(ctx context.Context) (bool, error)
	Deletion(ctx context.Context) (int64, time.Time, error)
	// Lead reports whether this process does the queue's upkeep for the next
	// ttl: one of several managers at a time, always the only one of a queue
	// that is not shared (M15.2).
	Lead(ctx context.Context, ttl time.Duration) (bool, error)
	// Occupancy is what counts against the capacity limits now (M15.1).
	Occupancy(ctx context.Context) (Occupancy, error)
	// Inventory counts the open work as of now for the queue gauges
	// (M4.5 WP-4c).
	Inventory(ctx context.Context, now time.Time) (Inventory, error)
	Close() error
}

// Inventory is a store's open work (docs/telemetry.md "Queue and
// scheduler"; M4.5 WP-4c).
type Inventory struct {
	// Recipients counts the open recipients of published jobs by state:
	// ready, active, deferred and uncertain, and StateHeld for one with
	// a lock, whatever its underlying state.
	Recipients map[State]int64
	// Messages counts the published jobs with an open recipient.
	Messages int64
	// OldestDue is the earliest due time of a ready or deferred
	// recipient without a lock or lease that is due by now; zero when
	// none is.
	OldestDue time.Time
	// HeldMessages and HeldBytes count the jobs with a held recipient
	// and their content; OldestHeld is the earliest pause of a held
	// recipient, zero without one.
	HeldMessages, HeldBytes int64
	OldestHeld              time.Time
}

// Candidate is a group of due recipients of one job on one route.
type Candidate struct {
	QID   QueueID
	Route string
	// Class is the job's delivery class.
	Class string
	Rcpts []int
	// Retry is set when the recipients were attempted before: such a candidate
	// counts as a retry for the 3:1 selection. New work and retries never
	// share one.
	Retry bool
	Due   time.Time
	// Addrs are the effective addresses of Rcpts, index by index, and Dues
	// their due times: Rcpts are in due order, in recipient order when equal.
	Addrs []string
	Dues  []time.Time
	// Hidden marks a candidate of automatic copies: a lease never mixes
	// them with visible recipients of the same job (M3.2 WP-6).
	Hidden bool
	// Binding is the route's current egress identity (source addresses
	// and EHLO name); a lease stores it for each recipient that has none
	// yet, before the first handoff (M3.4 WP-6b).
	Binding string
	// Selected reports, index by index, a recipient whose route is bound
	// (M3.4 WP-9a).
	Selected []bool
	// Bound are the identities stored with Rcpts, index by index; empty
	// while unbound. Select fills it; the selection callback drops a
	// recipient bound to another identity than the route's, so it waits
	// without a lease.
	Bound []string
	// Judged is the cursor the concurrency limits were judged at, plus one
	// (M15.2): Lease answers ErrRaced when another manager leased since. 0
	// checks nothing.
	Judged int64
	// Spacing is the route's shortest time between two leases, which managers
	// of one queue share; ErrPaced says it has not passed.
	Spacing time.Duration
}

// Add takes a due recipient into the candidate.
func (c *Candidate) Add(rcpt int, addr, bound string, selected bool, due time.Time) {
	c.Rcpts, c.Addrs, c.Bound = append(c.Rcpts, rcpt), append(c.Addrs, addr), append(c.Bound, bound)
	c.Selected, c.Dues = append(c.Selected, selected), append(c.Dues, due)

	if c.Due.IsZero() || due.Before(c.Due) {
		c.Due = due
	}
}

// Keep narrows the candidate to the positions ok accepts.
func (c *Candidate) Keep(ok func(k int) bool) {
	at := make([]int, 0, len(c.Rcpts))

	for k := range c.Rcpts {
		if ok(k) {
			at = append(at, k)
		}
	}

	c.pick(at)
}

// Limit keeps the first n recipients; the others stay due.
func (c *Candidate) Limit(n int) {
	c.Keep(func(k int) bool { return k < n })
}

// SortByDue brings the recipients into due order.
func (c *Candidate) SortByDue() {
	at := make([]int, len(c.Rcpts))
	for k := range at {
		at[k] = k
	}

	slices.SortStableFunc(at, func(a, b int) int { return c.Dues[a].Compare(c.Dues[b]) })
	c.pick(at)
}

func (c *Candidate) pick(at []int) {
	c.Rcpts, c.Addrs, c.Bound = picked(c.Rcpts, at), picked(c.Addrs, at), picked(c.Bound, at)
	c.Selected, c.Dues = picked(c.Selected, at), picked(c.Dues, at)
}

// picked are the values of v at the positions; a slice nobody filled stays empty.
func picked[T any](v []T, at []int) []T {
	out := make([]T, 0, len(at))

	for _, k := range at {
		if k < len(v) {
			out = append(out, v[k])
		}
	}

	return out
}

// ActiveLease describes a lease for concurrency limits.
type ActiveLease struct {
	QID   QueueID
	Route string
	// Class is the job's delivery class; only Active fills it.
	Class string
	// Domains are the distinct recipient domains of the lease.
	Domains []string
	// Attempt counts the leases of the job; Rcpts are the recipient
	// indexes of this one.
	Attempt int64
	Rcpts   []int
}

// Job is an accepted message.
type Job struct {
	QID             string          `json:"qid"`
	Acc             string          `json:"acc"`
	Env             Envelope        `json:"env"`
	Len             int64           `json:"len"`
	Sum             string          `json:"sum"`
	AcceptedAt      time.Time       `json:"accepted_at"`
	Expires         time.Time       `json:"expires"`
	MaxAttempts     int64           `json:"max_attempts"`
	Rcpts           []RecipientInfo `json:"rcpts"`
	ContentReleased bool            `json:"content_released,omitempty"`
	// Held reports that an open recipient is held (derived from the
	// recipients' locks). Expires is the lifetime set at acceptance; each
	// recipient carries its own, paused while held.
	Held bool `json:"held,omitempty"`
}

// CopyFailure is the durable record of an automatic copy that ended
// failed, by a delivery report or by the store at the end of its
// lifetime (ARCHITECTURE "Archive copies and role-specific controls";
// M4.5f). The store writes it in the same step as the recipient's
// failed state, so it outlives the job and a crash before the operator
// was told; the queue manager escalates pending records at least once
// and marks them. It names the copy by job and recipient index, never
// by address or content.
type CopyFailure struct {
	Seq       int64     `json:"seq"`
	QID       string    `json:"qid"`
	Recipient int       `json:"recipient"`
	Route     string    `json:"route"`
	Code      int       `json:"code,omitempty"`
	Enhanced  string    `json:"enhanced,omitempty"`
	Reason    string    `json:"reason"`
	At        time.Time `json:"at,omitzero"`
	Escalated bool      `json:"escalated,omitempty"`
}

// MaxCopyFailures bounds the escalated copy failure records a store
// keeps for inspection; pending records are never dropped.
const MaxCopyFailures = 1000

// EndedCopy is an automatic copy that the store ended without a
// delivery report: its lifetime ran out, also after an expired lease. A
// copy that a report ends is seen by the reporter instead.
type EndedCopy struct {
	QID       string
	Recipient int
	Route     string
	Reason    string
}

// RecipientInfo is the state of one recipient of a job.
type RecipientInfo struct {
	State    State         `json:"state"`
	Attempts int64         `json:"attempts"`
	Failures int64         `json:"failures"`
	Due      time.Time     `json:"due,omitzero"`
	Base     time.Duration `json:"base,omitempty"`
	Token    string        `json:"token,omitempty"`
	Risk     bool          `json:"risk,omitempty"`
	// Doubt reports that an earlier attempt may have handed the message
	// over: the recipient was leased again from the uncertain state. It
	// stays, sticky, until the recipient is final: a permanent refusal of
	// a retry, which a receiver's replay check makes likely, keeps its
	// reason and reply but is reported as unconfirmed, and a later local
	// end is handoff.uncertain (WP-7c5a finding F1).
	Doubt         bool   `json:"doubt,omitempty"`
	Code          int    `json:"code,omitempty"`
	Enhanced      string `json:"enhanced,omitempty"`
	Reason        string `json:"reason,omitempty"`
	ReportPending bool   `json:"report_pending,omitempty"`
	// DelayPending is an open recipient's delay notice obligation and
	// DelayDone the marker that it was recorded, so no restart or retry
	// records it again; a final result drops DelayPending (M3.5 WP-3b).
	DelayPending bool `json:"delay_pending,omitempty"`
	DelayDone    bool `json:"delay_done,omitempty"`
	// DelayAt, when set, is when the delay notice becomes due instead of
	// dsn.after past acceptance: an outbound hook's nextDsnAt, kept
	// until the notice is recorded (M3.5 WP-7).
	DelayAt time.Time `json:"delay_at,omitzero"`
	// ExpandPending is the expanded report obligation of the split
	// origins this recipient carries (Envelope.ExpandedOrigins), recorded
	// with the publication; it keeps the content (M3.5 WP-3c).
	ExpandPending bool `json:"expand_pending,omitempty"`
	// Expires is the recipient's lifetime end; zero while held. Locks,
	// PausedAt and Remaining describe a hold (hold.go).
	Expires   time.Time     `json:"expires,omitzero"`
	Locks     []string      `json:"locks,omitempty"`
	PausedAt  time.Time     `json:"paused_at,omitzero"`
	Remaining time.Duration `json:"remaining,omitempty"`
	// Binding is the egress identity stored at the first lease; every
	// later attempt must leave with the same one (ARCHITECTURE
	// "Required stable mapping", M3.4 WP-6b).
	Binding string `json:"binding,omitempty"`
	// Route is the route a selection chose when it differs from the
	// envelope's; Selected reports that the route is bound, so selection
	// never runs again for the recipient (M3.4 WP-9a).
	Route    string `json:"route,omitempty"`
	Selected bool   `json:"selected,omitempty"`
	// Override are properties bound with the route, opaque here
	// (queuewire.RouteOverride, M14.3).
	Override string `json:"override,omitempty"`
}

// RouteOf is recipient i's current route: the selected one, or the
// envelope's.
func (j *Job) RouteOf(i int) string {
	if r := j.Rcpts[i].Route; r != "" {
		return r
	}

	return j.Env.Recipients[i].Route
}

// Lease is an active delivery attempt.
type Lease struct {
	QID      string    `json:"qid"`
	Token    string    `json:"token"`
	Attempt  int64     `json:"attempt"`
	Deadline time.Time `json:"deadline"`
	FixedEnd time.Time `json:"fixed_end"`
	Rcpts    []int     `json:"rcpts"`
}

// Event is one recorded outcome of a recipient (M4.5 WP-2c): an attempt's
// result, with the attempt ID of its lease, or an end the store decided
// (a lifetime or an expired lease), with attempt 0 for a lifetime end.
// Reason is a fixed diagnostic key, never peer text.
type Event struct {
	Recipient int       `json:"recipient"`
	Attempt   int64     `json:"attempt,omitempty"`
	At        time.Time `json:"at,omitzero"`
	Route     string    `json:"route,omitempty"`
	State     State     `json:"state"`
	Code      int       `json:"code,omitempty"`
	Enhanced  string    `json:"enhanced,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	// Evidence says how an attempt's peer was found and secured (M12.3).
	Evidence string `json:"evidence,omitempty"`
}

// MaxEvents bounds the recorded events per recipient; older ones go
// first.
const MaxEvents = 32

// ID is the event's evidence ID, stable across restarts: A<attempt>R<n>
// for an attempt's result, L<n> for the lifetime end of recipient n,
// which happens once.
func (e Event) ID() string {
	if e.Attempt == 0 {
		return "L" + strconv.Itoa(e.Recipient)
	}

	return "A" + strconv.FormatInt(e.Attempt, 10) + "R" + strconv.Itoa(e.Recipient)
}

// AppendEvent adds e to one recipient's events and drops its oldest
// beyond MaxEvents; the cost does not depend on the job's other
// recipients.
func AppendEvent(events []Event, e Event) []Event {
	events = append(events, e)
	if n := len(events); n > MaxEvents {
		events = slices.Delete(events, 0, n-MaxEvents)
	}

	return events
}
