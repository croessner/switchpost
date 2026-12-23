// Package queue is the queue manager's domain: the queue store contract,
// recipient states and the retry policy. Only the queue role writes queue
// state; other roles reach it through the IPC protocol and only for the job
// they were assigned.
package queue

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// AcceptanceID names one publication attempt. Cleanup assigns it before
// the first attempt, so a lost reply can always be clarified.
type AcceptanceID string

// QueueID names an accepted message.
type QueueID string //nolint:revive // "queue ID" is the architecture's term

// Token authorizes the writes of one delivery attempt. It never appears in
// logs or diagnostics.
type Token string

// NewAcceptanceID returns a random 128-bit acceptance ID.
func NewAcceptanceID() AcceptanceID { return AcceptanceID(randomHex(16)) }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return hex.EncodeToString(b)
}

// ValidID reports whether s is a lower-case hexadecimal ID of 32 digits, the
// form of acceptance IDs, queue IDs and tokens.
func ValidID(s string) bool {
	if len(s) != 32 {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// Envelope is the published envelope of a message.
type Envelope struct {
	// From is the reverse-path in wire form; empty for the null path.
	From string `json:"from"`
	// Recipients in RCPT order.
	Recipients []Recipient `json:"recipients"`
	// EightBit records BODY=8BITMIME.
	EightBit bool `json:"eight_bit,omitempty"`
	// SMTPUTF8 records the MAIL parameter SMTPUTF8 (RFC 6531 §3.4) and
	// UTF8Header a header section with non-ASCII octets (RFC 6532); the
	// client decides the next hop from both. An older peer refuses them
	// as unknown fields.
	SMTPUTF8   bool `json:"smtputf8,omitempty"`
	UTF8Header bool `json:"utf8_header,omitempty"`
	// RequireTLS records the MAIL parameter REQUIRETLS (RFC 8689 §4):
	// every recipient and every retry keeps it.
	RequireTLS bool `json:"require_tls,omitempty"`
	// TLSOptional records a message tagged "TLS-Required: No" without
	// REQUIRETLS (RFC 8689 §4.1); every recipient and retry keeps it.
	TLSOptional bool `json:"tls_optional,omitempty"`
	// Ret and EnvID are the MAIL parameters RET and ENVID (RFC 3461), in
	// xtext; empty without them.
	Ret   string `json:"ret,omitempty"`
	EnvID string `json:"envid,omitempty"`
	// Account is the account ID of an authenticated submission (M3.1),
	// empty otherwise; for ownership and logs, never for delivery.
	Account string `json:"account,omitempty"`
	// RedirectInput marks a message a redirect account submitted
	// (smtpd.redirect_accounts, M6.1): only then may a mailbox server's
	// redirect marker send it through srsmail.
	RedirectInput bool `json:"redirect_input,omitempty"`
	// RedirectMarker names the marker field the redirect input's relay
	// host read at admission; delivery fails closed when the route now
	// names another, which would let a redirect pass as unmarked.
	RedirectMarker string `json:"redirect_marker,omitempty"`
	// RedirectRoute names the relay host at admission: a recipient still
	// on that route defers when it no longer is an srsmail route.
	RedirectRoute string `json:"redirect_route,omitempty"`
	// ReturnRoutes name the srsmail return routes recipients were
	// published on (M6.1): one still on such a route defers once it is
	// no return route any more, never delivering an SRS address as is.
	ReturnRoutes []string `json:"return_routes,omitempty"`
	// ForwardRoutes name the srsmail redirect routes alias forwards were
	// published on: one still on such a route defers once it is no
	// redirect route, never leaving without SRS.
	ForwardRoutes []string `json:"forward_routes,omitempty"`
	// ReturnBindings are the egress identities of the return routes at
	// publication: srsmail's return addresses are its provider's, so a
	// recipient waits while its route names another provider.
	ReturnBindings []string `json:"return_bindings,omitempty"`
	// Prepared marks a copy srsmail prepared (smtpd.prepared, M6.1):
	// delivery sends it as queued, without delivery headers or
	// outbound.transmit edits that could break its signatures.
	Prepared bool `json:"prepared,omitempty"`
	// Copy is the grant a prepared copy was submitted under (M6.1); nil
	// without one. A job read back does not carry it.
	Copy *Copy `json:"copy,omitempty"`
	// Submission identifies a native submission (M17.1); like Copy it is
	// kept beside the job.
	Submission *Submission `json:"submission,omitempty"`
	// DKIM2 reports DKIM2-Signature or Message-Instance fields in the
	// message as received, before a Milter, hook or rule changed it: a
	// classic srsmail return needs their proven absence (M6.1).
	DKIM2 bool `json:"dkim2,omitempty"`
	// Trace is the span context of a sampled acceptance (internal/timing);
	// a repeated publication keeps the first one's.
	Trace string `json:"trace,omitempty"`
	// HookData is what MTA hook scanners keep with the message, opaque here
	// (queuewire.HookData, M14).
	HookData string `json:"hook_data,omitempty"`
	// Provenance is the message's origin for a later hop, opaque here
	// (queuewire.Provenance, M11.3); empty without a record.
	Provenance string `json:"provenance,omitempty"`
	// Class is the delivery class accepted at publication (queue.classes,
	// M7.1); empty without one. It bounds parallel deliveries only, and a
	// repeated publication keeps the first one's.
	Class string `json:"class,omitempty"`
	// Sender is the canonical reverse-path for outbound MAIL FROM; empty
	// means From. From stays the target of reports (ARCHITECTURE
	// "Canonical rewriting and automatic blind copies"). Reports address
	// From, never Sender.
	Sender string `json:"sender,omitempty"`
	// Client is the verified client address in canonical text form, for
	// the admission quotas (M3.4 WP-8b); empty for mail the system makes.
	Client string `json:"client,omitempty"`
	// Service is the source service whose quota the message uses (M8.1);
	// empty without one. A job read back does not carry it.
	Service string `json:"service,omitempty"`
	// ServiceBytes is the size of the message as the service handed it over,
	// before any change here.
	ServiceBytes int64 `json:"service_bytes,omitempty"`
	// Hold publishes every recipient held (M13.1): content, jobs and lock
	// are one durable step, so nothing is due before the release.
	Hold *AcceptHold `json:"hold,omitempty"`
	// Report marks a delivery status notification the queue manager
	// generated: Publish clears the report obligation of the named
	// recipients in the same durable step, or publishes nothing (M3.5
	// WP-2, ARCHITECTURE "Bounces and requested reports").
	Report *ReportOf `json:"report_of,omitempty"`
}

// ReportOf names the original job and the recipients a report covers.
type ReportOf struct {
	QueueID    QueueID `json:"qid"`
	Recipients []int   `json:"rcpts"`
	// Delayed marks a delay notice: it discharges the covered recipients'
	// DelayPending, which only an open recipient can hold, instead of
	// ReportPending (M3.5 WP-3b).
	Delayed bool `json:"delayed,omitempty"`
	// Expanded marks an expanded report: it discharges the covered
	// recipients' ExpandPending, whatever their state (M3.5 WP-3c).
	Expanded bool `json:"expanded,omitempty"`
	// Alert marks the administrative alert for a generated report that
	// failed (a double bounce): it discharges the report job's final
	// obligations like a failure report, and a failed alert owes only
	// its discard log (M3.5 WP-4).
	Alert bool `json:"alert,omitempty"`
	// Return is what a report returns of the original: full, headers or
	// none; empty for one an older queue generated (M4.4 WP-3c).
	Return string `json:"return,omitempty"`
}

// ReportHeadroom is how far a generated report or alert may exceed a
// queue capacity limit (queue.max_messages, queue.max_bytes): a twentieth
// of it, at least one. A queue filled by failed mail must still take the
// reports that release it (M3.5 WP-4b).
func ReportHeadroom(limit int64) int64 {
	return max(limit/20, 1)
}

// OwesFailureReport reports whether a final failure of recipient i
// leaves an obligation: the sender's failure report as NOTIFY asks for
// it, or for a generated report or alert, which has the null
// reverse-path, the double-bounce alert or the discard log (M3.5 WP-4).
func (e Envelope) OwesFailureReport(i int) bool {
	if e.From == "" {
		return e.Report != nil
	}

	return e.Recipients[i].WantsFailureReport()
}

// kinds counts the report kinds a link names; at most one is valid.
func kinds(r *ReportOf) int {
	n := 0

	for _, k := range []bool{r.Delayed, r.Expanded, r.Alert} {
		if k {
			n++
		}
	}

	return n
}

// ValidReportOf checks the shape of a report link: a queue ID and
// distinct recipient indexes below n (the original's recipient count).
func ValidReportOf(r *ReportOf, n int) bool {
	if r == nil || r.QueueID == "" || len(r.Recipients) == 0 || len(r.Recipients) > n || kinds(r) > 1 {
		return false
	}

	seen := map[int]bool{}

	for _, i := range r.Recipients {
		if i < 0 || i >= n || seen[i] {
			return false
		}

		seen[i] = true
	}

	return true
}

// Recipient is one envelope recipient.
type Recipient struct {
	// Original is the address as received, in wire form.
	Original string `json:"original"`
	// Effective is the address delivery uses.
	Effective string `json:"effective"`
	// Route names the configured route.
	Route string `json:"route"`
	// Via links the recipient to the received RCPTs it serves (M3.2);
	// empty in a job published before, which reads as one origin per
	// recipient: Original.
	Via []Via `json:"via,omitempty"`
	// Removed ends the recipient with the publication (M13.2): a filter took
	// it out after RCPT had accepted it. A job read back may carry it without
	// details; its final state and event have them.
	Removed *Removal `json:"removed,omitempty"`
	// Expires ends the recipient's lifetime before queue.max_age would, for a
	// message another instance handed over with less time left. A job read back
	// does not carry it.
	Expires time.Time `json:"expires,omitzero"`
}

// Removal is the disposition of an accepted recipient a filter removed.
type Removal struct {
	// Source is the filter, such as "milter:scan".
	Source string `json:"source"`
	// Report keeps the sender's failure report as NOTIFY asks for it.
	Report bool `json:"report,omitempty"`
}

// ReasonRemoved is the final reason of a removed recipient.
const ReasonRemoved = "recipient.removed"

// RemovalEvidence is the event's evidence of a removal.
func RemovalEvidence(source string) string { return "removed_by=" + source }

// Initial is the state recipient i is published in: ready, or failed for one
// a filter removed.
func (e Envelope) Initial(i int, now, expires time.Time) RecipientInfo {
	if at := e.Recipients[i].Expires; !at.IsZero() && at.Before(expires) {
		expires = at
	}

	if r := e.Recipients[i].Removed; r != nil {
		return RecipientInfo{State: StateFailed, Expires: expires, Code: 550, Enhanced: "5.7.1", Reason: ReasonRemoved, ReportPending: r.Report && e.OwesFailureReport(i)}
	}

	return RecipientInfo{State: StateReady, Due: now, Expires: expires}
}

// Via is one path from a received RCPT to a recipient; see
// queuewire.Via for the fields.
type Via struct {
	Origin  int      `json:"origin"`
	Address string   `json:"address"`
	ORCPT   string   `json:"orcpt,omitempty"`
	Notify  string   `json:"notify,omitempty"`
	Path    []string `json:"path,omitempty"`
	Rule    string   `json:"rule,omitempty"`
	RuleID  string   `json:"rule_id,omitempty"`
	Hidden  bool     `json:"hidden,omitempty"`
	// Expanded marks an "edit" path the alias map expanded (M6.1).
	Expanded bool `json:"expanded,omitempty"`
}

// NoOrigin is the Origin of an automatic copy that no single RCPT caused.
const NoOrigin = -1

// Hidden reports whether the recipient is an automatic copy only: every
// path is hidden. Such a recipient never appears in a report to the
// sender (ARCHITECTURE "Canonical rewriting and automatic blind copies").
func (r Recipient) Hidden() bool {
	if len(r.Via) == 0 {
		return false
	}

	for _, v := range r.Via {
		if !v.Hidden {
			return false
		}
	}

	return true
}

// WantsFailureReport reports whether a final failure of the recipient
// owes the sender a report (RFC 3461 §4.1, §5.2.7.3; ARCHITECTURE
// "Failure report"): never for an automatic copy; otherwise when one of
// its visible paths asks for it, that is has no NOTIFY (the default
// FAILURE,DELAY) or a NOTIFY with FAILURE. A recipient published before
// paths were kept asks for the default.
func (r Recipient) WantsFailureReport() bool {
	if len(r.Via) == 0 {
		return true
	}

	for _, v := range r.Via {
		if v.WantsFailureReport() {
			return true
		}
	}

	return false
}

// WantsDelayReport reports whether a recipient still pending after the
// delay notice interval owes the sender a delay notice (RFC 3461 §4.1;
// M3.5 WP-3b): a visible path with an origin and no NOTIFY (the default
// FAILURE,DELAY) or one with DELAY. A recipient published before origins
// were kept is its own direct origin without NOTIFY.
func (r Recipient) WantsDelayReport() bool {
	if len(r.Via) == 0 {
		return true
	}

	for _, v := range r.Via {
		if v.Asks() && (v.Notify == "" || v.notifies("DELAY")) {
			return true
		}
	}

	return false
}

// Asks reports a visible path that carries DSN parameters of a sender: an
// accepted RCPT's, or an added address's that took them over (M13.2).
func (v Via) Asks() bool {
	return !v.Hidden && (v.Origin != NoOrigin || v.Notify != "" || v.ORCPT != "")
}

// WantsFailureReport reports a visible path that asks for a failure
// report: no NOTIFY (the default FAILURE,DELAY) or one with FAILURE.
func (v Via) WantsFailureReport() bool {
	return !v.Hidden && (v.Notify == "" || v.notifies("FAILURE"))
}

// notifies reports a NOTIFY that names flag.
func (v Via) notifies(flag string) bool {
	for f := range strings.SplitSeq(v.Notify, ",") {
		if strings.EqualFold(f, flag) {
			return true
		}
	}

	return false
}

// WantsSuccessReport reports whether a successful delivery or relay of
// the recipient owes the sender a report (RFC 3461 §4.1, §6.2;
// M3.5 WP-3): a visible path with SUCCESS in its NOTIFY, unless that
// path's origin was split over several recipients, which the expanded
// report answers instead (§6.2.2; split is Envelope.SplitOrigins).
func (r Recipient) WantsSuccessReport(split map[int]bool) bool {
	for _, v := range r.Via {
		if v.Asks() && !split[v.Origin] && v.notifies("SUCCESS") {
			return true
		}
	}

	return false
}

// ExpandedOrigins returns, per recipient index, the paths of the split
// origins whose expanded report that recipient carries (RFC 3461
// §5.2.7.3, M3.5 WP-3c): a visible origin with an address and NOTIFY
// naming SUCCESS that reaches several recipients, at the first recipient
// it reaches that no filter removed. A null reverse-path owes none.
func (e Envelope) ExpandedOrigins() map[int][]Via {
	if e.From == "" {
		return nil
	}

	split := e.SplitOrigins()
	done := map[int]bool{}
	out := map[int][]Via{}

	for i, r := range e.Recipients {
		if r.Removed != nil {
			continue // it was never delivered to; its own report says so
		}

		for _, v := range r.Via {
			if split[v.Origin] && !v.Hidden && v.Address != "" && !done[v.Origin] && v.notifies("SUCCESS") {
				done[v.Origin] = true
				out[i] = append(out[i], v)
			}
		}
	}

	return out
}

// SplitOrigins reports the visible origins that reach more than one
// recipient: an alias expanded to several targets.
func (e Envelope) SplitOrigins() map[int]bool {
	count := map[int]int{}

	for _, r := range e.Recipients {
		seen := map[int]bool{}

		for _, v := range r.Via {
			if !v.Hidden && v.Origin != NoOrigin && !seen[v.Origin] {
				seen[v.Origin] = true
				count[v.Origin]++
			}
		}
	}

	out := map[int]bool{}

	for o, n := range count {
		if n > 1 {
			out[o] = true
		}
	}

	return out
}

// Origins returns the recipient's paths; a recipient without them has
// one direct path from its Original.
func (r Recipient) Origins() []Via {
	if len(r.Via) > 0 {
		return r.Via
	}

	return []Via{{Address: r.Original}}
}

// State is a recipient's queue state (ARCHITECTURE §5 logical queues).
type State string

// Recipient states.
const (
	StateReady     State = "ready"
	StateActive    State = "active"
	StateDeferred  State = "deferred"
	StateUncertain State = "uncertain"
	// StateHeld is reported for an open recipient with a hold lock; the
	// store keeps the underlying state (RecipientInfo.Held).
	StateHeld      State = "held"
	StateDelivered State = "delivered"
	StateRelayed   State = "relayed"
	StateFailed    State = "failed"
)

// Final reports a state that ends delivery for the recipient.
func (s State) Final() bool {
	return s == StateDelivered || s == StateRelayed || s == StateFailed
}

// Outcome is a delivery result reported for one recipient.
type Outcome string

// Outcomes.
const (
	OutcomeDelivered Outcome = "delivered"
	OutcomeRelayed   Outcome = "relayed"
	OutcomeDeferred  Outcome = "deferred"
	OutcomeFailed    Outcome = "failed"
	OutcomeUncertain Outcome = "uncertain"
	// OutcomeDiscarded ends a recipient without a report: an outbound
	// hook discarded it (MTA Hooks -03 §6.5). It is recorded as failed
	// with the reason, never as a delivery.
	OutcomeDiscarded Outcome = "discarded"
)

// Result is the outcome of one recipient in one attempt.
type Result struct {
	Recipient int     `json:"recipient"`
	Outcome   Outcome `json:"outcome"`
	// Code and Enhanced are the deciding reply, if any.
	Code     int    `json:"code,omitempty"`
	Enhanced string `json:"enhanced,omitempty"`
	// Reason is a fixed diagnostic key, never peer text.
	Reason string `json:"reason,omitempty"`
	// Evidence is the attempt's record of the peer and its protection
	// (queuewire.Result.Evidence, M12.3).
	Evidence string `json:"evidence,omitempty"`
	// NotBefore, for a deferral only, replaces the computed retry time
	// (an outbound hook's nextAttemptAt); the lifetime still bounds it.
	NotBefore time.Time `json:"not_before,omitzero"`
	// Profile, for a deferral only, spaces the next attempt more widely
	// than the retry policy, never less (queue.retry advice, M7.1). It
	// has no effect with NotBefore or without an attempt.
	Profile *RetryProfile `json:"profile,omitempty"`
	// DelayAt, for a deferral only, reschedules the recipient's delay
	// notice while it is not yet recorded (an outbound hook's
	// nextDsnAt, MTA Hooks -03 §6.5; M3.5 WP-7). It never changes the
	// lifetime.
	DelayAt time.Time `json:"delay_at,omitzero"`
	// Route, set once route selection ran for an unbound recipient,
	// binds it to this route for good; with ReasonRouteSelected it is
	// another route than the lease's (M3.4 WP-9a).
	Route string `json:"route,omitempty"`
	// DSN reports a next hop that took the DSN parameters: a relay to
	// it owes no relayed report (RFC 3461 §6.2.1; M3.5 WP-3). Read only
	// with a relay.
	DSN bool `json:"dsn,omitempty"`
	// Override goes with Route: properties the recipient is bound to beside it
	// (M14.3).
	Override string
}

// Clarification is the durable state of an acceptance ID.
type Clarification string

// Clarifications.
const (
	ClarifyUnknown  Clarification = "unknown"
	ClarifyPrepared Clarification = "prepared"
	ClarifyReleased Clarification = "released"
	ClarifyAborted  Clarification = "aborted"
)

// Copy identifies the submission of one prepared copy. The first
// publication under an ID leaves a receipt until CopyReceiptSlack after
// Expires; one with the same Binding, which condenses the bytes and the
// envelope, is answered with the first queue ID and publishes nothing. A
// repetition under a later expiry extends the receipt, so one exists as
// long as any grant for the copy is valid.
type Copy struct {
	ID      string    `json:"id"`
	Binding string    `json:"binding"`
	Expires time.Time `json:"expires"`
}

// CopyReceiptSlack is how long a receipt outlives its grant.
const CopyReceiptSlack = time.Hour

// Store errors.
var (
	ErrUnknownAcceptance = errors.New("queue: unknown acceptance")
	ErrAborted           = errors.New("queue: acceptance aborted")
	ErrReleased          = errors.New("queue: acceptance already released")
	ErrConflict          = errors.New("queue: different data under the same acceptance")
	// ErrReplayed answers a publication whose Copy has a receipt with the
	// same binding: Publish returns the first queue ID with it, and the
	// acceptance stays prepared, for the caller to abort.
	ErrReplayed = errors.New("queue: prepared copy already accepted")
	// ErrCopyExpired refuses the first publication of a Copy that has
	// expired; nothing changed.
	ErrCopyExpired = errors.New("queue: grant of the prepared copy expired")
	// ErrCopyConflict refuses a publication whose Copy has a receipt with
	// another binding; nothing changed.
	ErrCopyConflict = errors.New("queue: different data under the same copy")
	// ErrNoReport: the job owes no report (any more) or its content is gone.
	ErrNoReport = errors.New("queue: no report pending")
	ErrFull     = errors.New("queue: store capacity reached")
	// ErrHoldFull refuses a publication that is to be held while the hold
	// area is full; it is an ErrFull, and nothing changed.
	ErrHoldFull = fmt.Errorf("%w: hold area", ErrFull)
	// ErrRateLimited refuses a publication that an admission quota of the
	// instance does not admit; nothing was charged or released.
	ErrRateLimited = errors.New("queue: admission quota exhausted")
	// ErrRateLimitExceeded refuses a publication whose contribution
	// alone exceeds a limit: no wait can admit it.
	ErrRateLimitExceeded = errors.New("queue: message exceeds an admission limit")
	ErrStaleToken        = errors.New("queue: stale or unknown token")
	ErrNotDue            = errors.New("queue: recipient not available")
	ErrFailed            = errors.New("queue: store failed; restart required")
	ErrLocked            = errors.New("queue: store is locked by another process")
	ErrNoJob             = errors.New("queue: unknown queue ID")
	ErrInvalid           = errors.New("queue: invalid request")
	// ErrHeld refuses the handoff-risk marker of a held recipient: the
	// attempt stops before the terminator (ARCHITECTURE §5 "Ongoing
	// handoffs").
	ErrHeld = errors.New("queue: recipient held")
	// ErrStale refuses a checked hold or release whose expected version
	// no longer matches the recipients' state (M4.5 WP-2).
	ErrStale = errors.New("queue: state changed since the expected version")
)

// Scheduling constants of the queue manager (ARCHITECTURE §5 "Delivery
// slots and overload control"). They are code, not configuration.
const (
	NewDeliveryWeight   = 3
	RetryDeliveryWeight = 1
	MaxBundle           = 50
	MaxSlotsPerMessage  = 4
)

// The defaults of queue.lease and of the stores' own settings (Tuning).
const (
	LeaseDuration   = 60 * time.Second
	LeaseRenewal    = 20 * time.Second
	LeaseMaxAttempt = 30 * time.Minute
	ResultReserve   = 10 * time.Second
	OrphanGrace     = time.Hour
)

// Domain returns the domain key of an address (config.DomainKey: one key for the U-label, A-label and case spellings of a domain),
// or "" without one. Leases and the per-domain limit group by it.
func Domain(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}

	return config.DomainKey(addr[i+1:])
}
