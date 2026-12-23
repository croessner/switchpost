// Package manage is the part of the management API that every role serves: HTTP with
// JSON over a local Unix socket that identifies each peer by its user ID, or over
// mutual TLS (M4.5 WP-2, M16.3; ARCHITECTURE "CLI and access"). The queue
// manager's own operations are internal/queue/admin; the contract is
// docs/api/admin-v1.yaml.
package manage

import "time"

// InstanceHeader names the instance a client means; a queue manager of
// another instance refuses the request as forbidden.
const InstanceHeader = "SwitchPost-Instance"

// MaxRemoteConns bounds the open connections of a remote listener, so
// peers without a certificate cannot hold unbounded handshakes.
const MaxRemoteConns = 32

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

// ConfigPlan answers POST /v1/config/check and /v1/config/activate: the
// paths of the queue view that differ from the active generation, the
// values that need a restart (any refuses activation) and whether the
// candidate was activated.
type ConfigPlan struct {
	Generation string `json:"generation"`
	// Revision names the candidate's settings (M16.3); empty where a role does not
	// know them.
	Revision  string   `json:"revision,omitempty"`
	Activated bool     `json:"activated"`
	Changed   []string `json:"changed"`
	Restart   []string `json:"restart"`
	// Findings are the advisory warnings the active generation's
	// config.check bindings raised and the queue manager verified (M4.5
	// WP-3); a finding never refuses a candidate.
	Findings []ConfigFinding `json:"findings,omitempty"`
}

// Findings are the findings of a role's config.check bindings for a plan.
func Findings[F ~struct{ Binding, Finding, Path, Reason string }](in []F) []ConfigFinding {
	out := make([]ConfigFinding, 0, len(in))
	for _, f := range in {
		out = append(out, ConfigFinding(f))
	}

	return out
}

// ConfigFinding is one verified config.check suggestion: a granted
// finding key at a path of the candidate.
type ConfigFinding struct {
	Binding string `json:"binding"`
	Finding string `json:"finding"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
}

// Activation is the body of POST /v1/config/activate: the audited reason
// and the generation the operator planned against; another activation in
// between makes the request stale.
type Activation struct {
	Reason             string `json:"reason"`
	ExpectedGeneration string `json:"expected_generation"`
	// Revision publishes the prepared candidate with these settings; without it
	// the candidate on disk is activated.
	Revision string `json:"revision,omitempty"`
}

// ConfigChange is one entry of GET /v1/config/history: an attempt to prepare or
// change the configuration, with the generation active afterwards.
type ConfigChange struct {
	At         time.Time `json:"at"`
	Operation  string    `json:"operation"`
	Outcome    string    `json:"outcome"`
	Generation string    `json:"generation"`
	Revision   string    `json:"revision,omitempty"`
	By         string    `json:"by,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// ConfigHistory is GET /v1/config/history, newest first.
type ConfigHistory struct {
	Changes []ConfigChange `json:"changes"`
}

// Status is GET /v1/status.
type Status struct {
	Instance string `json:"instance"`
	// Role is the program that answers, Revision its active settings, the same on
	// every node that runs them (M16.1).
	Role       string `json:"role"`
	Revision   string `json:"revision,omitempty"`
	Generation string `json:"generation"`
	// Draining are the replaced generations that sessions or deliveries begun under
	// them still use.
	Draining []DrainingGeneration `json:"draining,omitempty"`
	// UID is a local peer's user ID; Principal a remote peer's verified
	// certificate names (M4.5 WP-2d). Exactly one is set.
	UID         *uint32  `json:"uid,omitempty"`
	Principal   string   `json:"principal,omitempty"`
	Permissions []string `json:"permissions"`
}

// DrainingGeneration is a replaced configuration still in use. Overdue says that
// core.drain_timeout is over.
type DrainingGeneration struct {
	Generation string    `json:"generation"`
	Since      time.Time `json:"since"`
	Users      int       `json:"users"`
	Overdue    bool      `json:"overdue,omitempty"`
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
