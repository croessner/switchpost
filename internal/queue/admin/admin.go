// Package admin is the queue manager's management API (M4.5 WP-2,
// ARCHITECTURE "CLI and access"): HTTP with JSON over a local Unix socket
// that identifies each peer by its user ID. The contract is
// docs/api/admin-v1.yaml; server and client here are tested against it.
//
// Rights are split: inspect reads queue state, queue_mutate holds, releases,
// retries and moves recipients, queue_cancel ends them (M16.2), simulate plans a configuration candidate and
// activate activates it (M4.5 WP-2b). A mutation carries an audited reason and the job
// version the operator saw; a stale version is refused. Message content is
// never returned.
package admin

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Socket is the management socket's name in the instance's runtime
// directory.
const Socket = "admin.sock"

// InstanceHeader names the instance a client means; a queue manager of
// another instance refuses the request as forbidden.
const InstanceHeader = "SwitchPost-Instance"

// MaxRemoteConns bounds the open connections of a remote listener, so
// peers without a certificate cannot hold unbounded handshakes.
const MaxRemoteConns = 32

// Lock is the hold lock operators set and remove. Other locks, such as
// the integrity lock of content that failed its checksum, are not theirs
// to release.
const Lock = "operator"

// Permissions.
const (
	PermInspect  = "inspect"
	PermMutate   = "queue_mutate"
	PermCancel   = "queue_cancel"
	PermSimulate = "simulate"
	PermActivate = "activate"
)

// Error codes of the contract, with their HTTP status.
const (
	CodeInvalid     = "invalid_request" // 400
	CodeForbidden   = "forbidden"       // 403
	CodeNotFound    = "not_found"       // 404
	CodeStale       = "stale_version"   // 409
	CodeLocksFull   = "locks_full"      // 409
	CodeRefused     = "reload_refused"  // 409
	CodeUnavailable = "unavailable"     // 503
)

// MaxReason bounds an audited reason.
const MaxReason = 200

// Listing bounds: a page holds DefaultPage jobs unless the caller asks
// for up to MaxPage.
const (
	DefaultPage = 50
	MaxPage     = 100
)

// JobSummary is one entry of GET /v1/jobs.
type JobSummary struct {
	QueueID string `json:"queue_id"`
	// Version is what a mutation of the listed state expects; Matched are the
	// recipients that a filter by state, route or domain selects (M16.2).
	Version    string         `json:"version"`
	Matched    []int          `json:"matched,omitempty"`
	AcceptedAt time.Time      `json:"accepted_at"`
	Size       int64          `json:"size"`
	Recipients int            `json:"recipients"`
	Held       bool           `json:"held"`
	States     map[string]int `json:"states"`
}

// JobList is GET /v1/jobs: the matching jobs among those scanned and, when
// more may follow, the cursor for the next page.
type JobList struct {
	Jobs []JobSummary `json:"jobs"`
	Next string       `json:"next,omitempty"`
}

// CopyFailureList is GET /v1/copy-failures (M7.1): the durable records of
// failed automatic copies in sequence order and, when more may follow, the
// sequence number to continue after.
type CopyFailureList struct {
	Failures []CopyFailure `json:"failures"`
	Next     int64         `json:"next,omitempty"`
}

// CopyFailure is one failed automatic copy: the job and the position of
// its hidden recipient, never the address. Escalated reports that the
// queue manager logged it for the operator.
type CopyFailure struct {
	Sequence  int64     `json:"sequence"`
	QueueID   string    `json:"queue_id"`
	Recipient int       `json:"recipient"`
	Route     string    `json:"route"`
	At        time.Time `json:"at,omitzero"`
	Code      int       `json:"code,omitempty"`
	Enhanced  string    `json:"enhanced,omitempty"`
	Reason    string    `json:"reason"`
	Escalated bool      `json:"escalated"`
}

// ConfigPlan answers POST /v1/config/check and /v1/config/activate: the
// paths of the queue view that differ from the active generation, the
// values that need a restart (any refuses activation) and whether the
// candidate was activated.
type ConfigPlan struct {
	Generation string   `json:"generation"`
	Activated  bool     `json:"activated"`
	Changed    []string `json:"changed"`
	Restart    []string `json:"restart"`
	// Findings are the advisory warnings the active generation's
	// config.check bindings raised and the queue manager verified (M4.5
	// WP-3); a finding never refuses a candidate.
	Findings []ConfigFinding `json:"findings,omitempty"`
}

// ConfigFinding is one verified config.check suggestion: a granted
// finding key at a path of the candidate.
type ConfigFinding struct {
	Binding string `json:"binding"`
	Finding string `json:"finding"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
}

// Explained is the answer of GET /v1/jobs/{qid}/explain (M4.5 WP-3):
// what the ops.explain bindings infer from a page of the recorded
// history. It is an assessment, never a recorded decision.
type Explained struct {
	QueueID      string        `json:"queue_id"`
	Inferred     bool          `json:"inferred"`
	Explanations []Explanation `json:"explanations"`
	// Next is the first recipient of the following page of the history
	// the bindings saw; absent on the last page.
	Next int `json:"next,omitempty"`
}

// Explanation is one binding's answer: suggested with a granted
// explanation key and evidence IDs among the events it was offered,
// none, or unavailable when the call failed.
type Explanation struct {
	Binding     string   `json:"binding"`
	Status      string   `json:"status"`
	Explanation string   `json:"explanation,omitempty"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

// Explanation statuses.
const (
	ExplainSuggested   = "suggested"
	ExplainNone        = "none"
	ExplainUnavailable = "unavailable"
)

// MaxQuestion bounds the question of an explain request.
const MaxQuestion = 200

// History is the answer of GET /v1/jobs/{qid}/events (M4.5 WP-2c).
type History struct {
	QueueID string  `json:"queue_id"`
	Events  []Event `json:"events"`
	// Next is the first recipient of the following page; absent on the
	// last page.
	Next int `json:"next,omitempty"`
}

// Event is one recorded recipient outcome with its evidence ID, which
// stays the same across restarts (queue.Event.ID).
type Event struct {
	ID        string      `json:"id"`
	Recipient int         `json:"recipient"`
	Attempt   int64       `json:"attempt,omitempty"`
	At        time.Time   `json:"at,omitzero"`
	Route     string      `json:"route,omitempty"`
	State     queue.State `json:"state"`
	Code      int         `json:"code,omitempty"`
	Enhanced  string      `json:"enhanced,omitempty"`
	Reason    string      `json:"reason,omitempty"`
	// Evidence says how an attempt's peer was found and secured, as
	// key=value pairs (M12.3).
	Evidence string `json:"evidence,omitempty"`
}

// Activation is the body of POST /v1/config/activate: the audited reason
// and the generation the operator planned against; another activation in
// between makes the request stale.
type Activation struct {
	Reason             string `json:"reason"`
	ExpectedGeneration string `json:"expected_generation"`
}

// Status is GET /v1/status.
type Status struct {
	Instance   string `json:"instance"`
	Generation string `json:"generation"`
	// UID is a local peer's user ID; Principal a remote peer's verified
	// certificate names (M4.5 WP-2d). Exactly one is set.
	UID         *uint32  `json:"uid,omitempty"`
	Principal   string   `json:"principal,omitempty"`
	Permissions []string `json:"permissions"`
}

// Job is GET /v1/jobs/{qid}: the job's envelope metadata and per-recipient
// state, never its content.
type Job struct {
	QueueID     string    `json:"queue_id"`
	Version     string    `json:"version"`
	From        string    `json:"from"`
	Size        int64     `json:"size"`
	AcceptedAt  time.Time `json:"accepted_at"`
	MaxAttempts int64     `json:"max_attempts"`
	Held        bool      `json:"held"`
	// Hold says who held the job at its acceptance and why, also after the
	// release (M13.1).
	Hold       *Hold       `json:"hold,omitempty"`
	Recipients []Recipient `json:"recipients"`
}

// Hold is the rule or filter that held a job at its acceptance, with the
// filter's text.
type Hold struct {
	Source string `json:"source"`
	Reason string `json:"reason,omitempty"`
}

// Recipient is one recipient of a Job.
type Recipient struct {
	Index   int    `json:"index"`
	Address string `json:"address"`
	Route   string `json:"route"`
	// RouteOverride are properties an MTA hook scanner chose beside the route,
	// as JSON (M14.3).
	RouteOverride string    `json:"route_override,omitempty"`
	State         string    `json:"state"`
	Attempts      int64     `json:"attempts"`
	Failures      int64     `json:"failures"`
	Due           time.Time `json:"due,omitzero"`
	Expires       time.Time `json:"expires,omitzero"`
	Code          int       `json:"code,omitempty"`
	Enhanced      string    `json:"enhanced,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Locks         []string  `json:"locks,omitempty"`
	PausedAt      time.Time `json:"paused_at,omitzero"`
	Remaining     string    `json:"remaining,omitempty"`
	// Hidden marks an automatic copy (blind or archive copy) the sender
	// never sees; a hold of every recipient holds it too.
	Hidden bool `json:"hidden,omitempty"`
}

// Mutation is the body of POST /v1/jobs/{qid}/hold and /release.
// Recipients are indexes; empty means every recipient.
type Mutation struct {
	Reason          string `json:"reason"`
	ExpectedVersion string `json:"expected_version"`
	Recipients      []int  `json:"recipients,omitempty"`
	// Lock is the lock to release: operator (the default) or quarantine, the
	// hold of the acceptance. A hold sets the operator's only.
	Lock string `json:"lock,omitempty"`
	// Route of a retry moves the recipients to this route (M16.2).
	Route string `json:"route,omitempty"`
	// Report of a cancellation says whether the sender gets a failure report; a
	// cancellation without it is refused.
	Report *bool `json:"report,omitempty"`
}

// Result answers a mutation: the recipients that changed and the job's
// version afterwards.
type Result struct {
	Changed []int  `json:"changed"`
	Version string `json:"version"`
}

// Problem is every error body.
type Problem struct {
	Error ProblemDetail `json:"error"`
}

// ProblemDetail is a stable code and a human message.
type ProblemDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Version is the job's state version (queue.HoldVersion): a lease, a
// report, a hold and a release change it, and the store checks it in the
// same step as a mutation.
func Version(j queue.Job) string { return queue.HoldVersion(j.Rcpts) }

// view is the Job a peer with inspect sees.
func view(j queue.Job) Job {
	out := Job{
		QueueID: j.QID, Version: Version(j), From: j.Env.From, Size: j.Len, AcceptedAt: j.AcceptedAt.UTC(),
		MaxAttempts: j.MaxAttempts, Held: j.Held, Recipients: make([]Recipient, len(j.Rcpts)),
	}

	if h := j.Env.Hold; h != nil {
		out.Hold = &Hold{Source: h.Source, Reason: h.Reason}
	}

	for i, r := range j.Rcpts {
		rv := Recipient{
			Index: i, Route: j.RouteOf(i), RouteOverride: r.Override, State: string(r.State), Attempts: r.Attempts, Failures: r.Failures,
			Due: utc(r.Due), Expires: utc(r.Expires), Code: r.Code, Enhanced: r.Enhanced, Reason: r.Reason,
			Locks: r.Locks, PausedAt: utc(r.PausedAt),
		}

		if i < len(j.Env.Recipients) {
			rv.Address = j.Env.Recipients[i].Effective
			rv.Hidden = j.Env.Recipients[i].Hidden()
		}

		if r.Remaining > 0 {
			rv.Remaining = r.Remaining.String()
		}

		out.Recipients[i] = rv
	}

	return out
}

func utc(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}

	return t.UTC()
}

// summary is a job's entry in a listing.
func summary(j queue.Job) JobSummary {
	out := JobSummary{QueueID: j.QID, Version: Version(j), AcceptedAt: j.AcceptedAt.UTC(), Size: j.Len, Recipients: len(j.Rcpts), Held: j.Held, States: map[string]int{}}

	for _, r := range j.Rcpts {
		out.States[string(r.State)]++
	}

	return out
}
