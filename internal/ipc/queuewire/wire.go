// Package queuewire defines the messages on the queue role's sockets: the
// ingest socket (client: cleanup) and the deliver socket (client:
// deliver). Both sides import it; it holds no behavior beyond encoding
// helpers, so a role does not depend on the queue's implementation.
//
// Every request is one control frame; every request gets exactly one
// control frame in reply, except where content follows. Content travels as
// content frames, always closed by an explicit end frame that carries its
// length and SHA-256. EOF or an error is never the end of content.
package queuewire

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Roles in the handshake.
const (
	RoleCleanup = "cleanup"
	RoleDeliver = "deliver"
	RoleQueue   = "queue"
)

// Ingest operations.
const (
	OpPrepare    = "prepare"    // Prepare → Prepared
	OpContent    = "content"    // Content, content frames, End → Stored
	OpPublish    = "publish"    // Recipients batches, Publish → Released
	OpRecipients = "recipients" // a batch of a coming Publish; no reply
	OpAbort      = "abort"      // Abort → Aborted
	OpClarify    = "clarify"    // Clarify → State
	OpEnd        = "end"        // closes content in both directions
	OpPrepared   = "prepared"   // reply
	OpStored     = "stored"     // reply
	OpReleased   = "released"   // reply
	OpAborted    = "aborted"    // reply
	OpState      = "state"      // reply
	OpError      = "error"      // reply to any request
	// OpSubmission asks for the record of a native submission (M17.1):
	// SubmissionQuery → SubmissionRecord, or Error with CodeUnknown. Cleanup
	// passes both on for receive.
	OpSubmission       = "submission"
	OpSubmissionRecord = "submission_record" // reply
)

// Deliver operations.
const (
	OpReserve  = "reserve"  // Reserve → Lease or Idle
	OpLease    = "lease"    // reply
	OpIdle     = "idle"     // reply: no due work
	OpFetch    = "fetch"    // Fetch → content frames, End (or Error)
	OpRenew    = "renew"    // Renew → Renewed
	OpRenewed  = "renewed"  // reply
	OpRisk     = "risk"     // Risk → RiskRecorded
	OpRiskOK   = "risk_ok"  // reply
	OpReport   = "report"   // Report → Reported
	OpReported = "reported" // reply
)

// Error codes.
const (
	CodeUnknown   = "unknown"    // acceptance ID unknown
	CodeAborted   = "aborted"    // acceptance aborted for good
	CodeReleased  = "released"   // acceptance already released
	CodeConflict  = "conflict"   // data differs from the stored data
	CodeFull      = "full"       // queue capacity reached
	CodeHoldFull  = "hold_full"  // no room for a message to be held; nothing changed
	CodeRateLimit = "rate_limit" // an admission quota refused the publication; nothing changed
	CodeOverLimit = "over_limit" // the message alone exceeds an admission limit; nothing changed
	// CodeCopyConflict: the prepared copy's branch was accepted with other
	// bytes or another envelope; nothing changed.
	CodeCopyConflict = "copy_conflict"
	// CodeCopyExpired: the copy's grant ended before its publication;
	// nothing changed.
	CodeCopyExpired = "copy_expired"
	// CodeSubmissionConflict: the native submission was accepted with other
	// data; nothing changed.
	CodeSubmissionConflict = "submission_conflict"
	// CodeSubmissionStale: it has no record and is too old for a first
	// acceptance; nothing changed.
	CodeSubmissionStale = "submission_stale"
	CodeStale           = "stale"       // lease token unknown or expired
	CodeNotDue          = "not_due"     // work is no longer available
	CodeFailed          = "failed"      // store stopped after a sync failure
	CodeUnavail         = "unavailable" // store unreachable; the request had no effect
	CodeHeld            = "held"        // the recipient is held; the attempt stops before the terminator
	CodeIntegrity       = "integrity"   // stored content does not match its checksum
	CodeProtocol        = "protocol"    // malformed or unexpected request
	CodeInternal        = "internal"    // any other failure; the request had no effect or its effect is unknown
)

// Clarification states.
const (
	StateUnknown  = "unknown"
	StatePrepared = "prepared"
	StateReleased = "released"
	StateAborted  = "aborted"
)

// Prepare reserves a queue ID for an acceptance before content arrives.
type Prepare struct {
	Acceptance string    `json:"acceptance"`
	Deadline   time.Time `json:"deadline"`
	// Report marks a generated report or alert from cleanup's system
	// path, which may use the queue's report headroom (M3.5 WP-4b).
	Report bool `json:"report,omitempty"`
	// QueueID is the ID receive chose for the message (M13.2); empty lets the
	// queue choose, which refuses one in use.
	QueueID string `json:"queue_id,omitempty"`
}

// Prepared answers Prepare.
type Prepared struct {
	QueueID string `json:"queue_id"`
	// Throttle is how long receive makes the next transactions wait, 0 while
	// the queue has room (M15.1). An older receiver refuses it.
	Throttle time.Duration `json:"throttle,omitempty"`
}

// Content starts the content of a prepared acceptance.
type Content struct {
	Acceptance string `json:"acceptance"`
}

// End closes content.
type End struct {
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// Stored answers Content with what the queue counted and hashed itself.
type Stored struct {
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// Recipient is one envelope recipient. Via links it to the received
// RCPTs it serves; empty in a job published before M3.2, which reads as
// one origin per recipient (Original).
type Recipient struct {
	// Original is the received address of the first origin only; for a
	// merged or expanded recipient, Delivered-To and DSN consumers read
	// Via.
	Original  string `json:"original"`
	Effective string `json:"effective"`
	Route     string `json:"route"`
	Via       []Via  `json:"via,omitempty"`
	// Removed publishes the recipient with its final state (M13.2); an older
	// queue refuses it as an unknown field.
	Removed *Removal `json:"removed,omitempty"`
	// Expires ends the recipient's lifetime earlier than the queue would (M18).
	Expires time.Time `json:"expires,omitzero"`
}

// Removal says which filter removed an accepted recipient, and whether the
// sender's failure report stays owed.
type Removal struct {
	Source string `json:"source"`
	Report bool   `json:"report,omitempty"`
}

// ValidRemovals reports named sources, and at least one recipient left.
func ValidRemovals(removed []*Removal) bool {
	left := len(removed) == 0

	for _, r := range removed {
		if r == nil {
			left = true
		} else if r.Source == "" || HoldText(r.Source) != r.Source {
			return false
		}
	}

	return left
}

// Via is one path from a received RCPT (an origin) to a recipient
// (docs/addresses-and-provenance.md). Two paths to one mailbox merge into
// one recipient that keeps every Via.
type Via struct {
	// Origin numbers the accepted RCPT in its transaction, from 0.
	Origin int `json:"origin"`
	// Address is the RCPT address as received, in wire form.
	Address string `json:"address"`
	// ORCPT and Notify are the DSN parameters as received (RFC 3461),
	// empty without.
	ORCPT  string `json:"orcpt,omitempty"`
	Notify string `json:"notify,omitempty"`
	// Path lists the alias addresses between Address and the recipient;
	// empty for a direct recipient.
	Path []string `json:"path,omitempty"`
	// Rule names what generated the recipient: "alias", "canonical",
	// "postmaster" (the instance's postmaster target; a canonical step
	// before it is not recorded), "bcc" (an automatic copy), "edit" (added
	// by an envelope change at the end of the message, Origin NoOrigin,
	// Address the added address), empty for a direct one.
	Rule string `json:"rule,omitempty"`
	// RuleID names the bcc.rules entry of an automatic copy.
	RuleID string `json:"rule_id,omitempty"`
	// Hidden marks a path whose recipient appears in no header and in no
	// report to the sender.
	Hidden bool `json:"hidden,omitempty"`
	// Expanded marks an "edit" path the alias map expanded (M6.1): the
	// recipient is an alias target as at RCPT, not the added address
	// itself; an older queue refuses it as an unknown field.
	Expanded bool `json:"expanded,omitempty"`
}

// NoOrigin is the Origin of an automatic copy that no single RCPT caused
// (a bcc rule of source always or sender); it carries no DSN parameters
// and no path.
const NoOrigin = -1

// Via limits: a recipient serves at most MaxVias origins, a path holds at
// most MaxPath addresses.
const (
	MaxVias   = 64
	MaxPath   = 16
	MaxORCPT  = 500
	MaxNotify = 64
)

// ConsistentOrigins reports whether every visible copy of an origin number
// across the recipients of one message names the same address, ORCPT and NOTIFY,
// and whether the origin numbers form 0..n-1 without gaps.
func ConsistentOrigins(vias [][]Via) bool {
	type origin struct{ address, orcpt, notify string }

	seen := map[int]origin{}

	var hidden []int

	for _, vs := range vias {
		for _, v := range vs {
			if v.Hidden {
				hidden = append(hidden, v.Origin)

				continue // copies carry no DSN parameters of their own
			}

			if v.Origin == NoOrigin {
				continue // added by an envelope change, no RCPT (M3.4 WP-9b)
			}

			o := origin{v.Address, v.ORCPT, v.Notify}
			if prev, ok := seen[v.Origin]; ok && prev != o {
				return false
			}

			seen[v.Origin] = o
		}
	}

	for i := range len(seen) {
		if _, ok := seen[i]; !ok {
			return false
		}
	}

	// A copy names an existing RCPT or none.
	for _, o := range hidden {
		if o != NoOrigin && o >= len(seen) {
			return false
		}
	}

	return true
}

// ValidVias checks the paths of one recipient: bounded, printable ASCII,
// each origin once.
func ValidVias(vias []Via) bool {
	if len(vias) > MaxVias {
		return false
	}

	type key struct {
		origin int
		rule   string
	}

	seen := map[key]bool{}

	for _, v := range vias {
		k := key{v.Origin, v.RuleID}
		if v.Origin < NoOrigin || v.Origin >= MaxRecipients || seen[k] || !ValidAddress(v.Address, MaxAddress, v.Origin == NoOrigin) ||
			!printable(v.ORCPT, MaxORCPT, true) || !printable(v.Notify, MaxNotify, true) || !validNotify(v.Notify) || !validORCPT(v.ORCPT) || len(v.Path) > MaxPath ||
			!rules[v.Rule] || !validPath(v) || !validCopy(v) {
			return false
		}

		seen[k] = true
	}

	return true
}

// validPath checks the alias path: only an alias has one, and every entry
// is an address.
func validPath(v Via) bool {
	if len(v.Path) > 0 && v.Rule != "alias" && v.Rule != "edit" {
		return false
	}

	for _, a := range v.Path {
		if !printable(a, MaxAddress, false) {
			return false
		}
	}

	return true
}

// validCopy checks the bcc fields: an automatic copy is hidden, names its
// rule, carries no DSN parameters or path; NoOrigin, a rule ID and
// hidden belong to copies only.
func validCopy(v Via) bool {
	if v.Rule == "edit" {
		// Added by an envelope change: no RCPT, visible like a recipient the
		// client named (M3.4 WP-9b). It carries the DSN parameters of the
		// RCPTs it replaces (M13.2).
		return v.Origin == NoOrigin && v.RuleID == "" && !v.Hidden
	}

	if v.Expanded {
		// Only an added address records its expansion so.
		return false
	}

	if v.Rule != "bcc" {
		return v.Origin != NoOrigin && v.RuleID == "" && !v.Hidden
	}

	return v.Hidden && v.RuleID != "" && printable(v.RuleID, 64, false) && v.ORCPT == "" && v.Notify == "" && len(v.Path) == 0
}

// rules are the generating rules of a Via: empty for a direct recipient,
// alias for an expansion, postmaster for the instance's postmaster target
// after a genuine miss.
var rules = map[string]bool{"": true, "alias": true, "canonical": true, "postmaster": true, "bcc": true, "edit": true}

// ValidAddress is an address field within limit, non-empty unless empty
// is allowed: printable ASCII, or valid UTF-8 without control characters
// for an SMTPUTF8 message (RFC 6531 §3.3). Whether UTF-8 is allowed is
// the envelope's decision (ASCIIEnvelope).
func ValidAddress(v string, limit int, empty bool) bool {
	if len(v) > limit || (v == "" && !empty) || !utf8.ValidString(v) {
		return false
	}

	for _, r := range v {
		if r < 32 || (r >= 127 && r < 160) {
			return false
		}
	}

	return true
}

// ASCII reports a string of ASCII octets only.
func ASCII(v string) bool {
	for i := range len(v) {
		if v[i] >= 0x80 {
			return false
		}
	}

	return true
}

// ASCIIEnvelope reports an envelope whose paths are ASCII, as a message
// without SMTPUTF8 must have them: the reverse-path, the canonical
// sender, each recipient's addresses and received paths.
func ASCIIEnvelope(from, sender string, rcpts []Recipient) bool {
	if !ASCII(from) || !ASCII(sender) {
		return false
	}

	for _, r := range rcpts {
		if !ASCII(r.Original) || !ASCII(r.Effective) {
			return false
		}

		for _, v := range r.Via {
			if !ASCII(v.Address) {
				return false
			}
		}
	}

	return true
}

// printable is ASCII without control characters, within limit, and
// non-empty unless empty is allowed.
func printable(v string, limit int, empty bool) bool {
	if len(v) > limit || (v == "" && !empty) {
		return false
	}

	for i := range len(v) {
		if v[i] < 32 || v[i] > 126 {
			return false
		}
	}

	return true
}

// Hold says who held a message at its acceptance and why (M13.1).
type Hold struct {
	Source string `json:"source"`
	Reason string `json:"reason,omitempty"`
}

// MaxHoldText bounds each text of a Hold.
const MaxHoldText = 256

// HoldText makes a source's or filter's text fit a Hold: valid, printable and
// within the bound.
func HoldText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}

		return r
	}, s)

	for len(s) > MaxHoldText {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}

	return s
}

// ValidHold reports a hold whose source is named and whose texts are as
// HoldText leaves them; none is valid.
func ValidHold(h *Hold) bool {
	return h == nil || h.Source != "" && HoldText(h.Source) == h.Source && HoldText(h.Reason) == h.Reason
}

// Envelope is a message's envelope.
type Envelope struct {
	// Hold publishes the message held; an older queue refuses it as an
	// unknown field.
	Hold       *Hold       `json:"hold,omitempty"`
	From       string      `json:"from"`
	Recipients []Recipient `json:"recipients"`
	EightBit   bool        `json:"eight_bit,omitempty"`
	// HookData is what scanners keep with the message (HookData.Encode, M14); an
	// older queue refuses it.
	HookData string `json:"hook_data,omitempty"`
	// Provenance is the message's origin (Provenance.Encode); an older
	// queue refuses it as an unknown field.
	Provenance string `json:"provenance,omitempty"`
	// SMTPUTF8 records the MAIL parameter SMTPUTF8 (RFC 6531 §3.4) and
	// UTF8Header a header section with non-ASCII octets (RFC 6532); the
	// client decides the next hop from both. An older peer refuses them
	// as unknown fields.
	SMTPUTF8   bool `json:"smtputf8,omitempty"`
	UTF8Header bool `json:"utf8_header,omitempty"`
	// RequireTLS records REQUIRETLS (RFC 8689); an older queue refuses
	// it as an unknown field, so the requirement is never dropped.
	RequireTLS bool `json:"require_tls,omitempty"`
	// TLSOptional records a message tagged "TLS-Required: No" without
	// REQUIRETLS (RFC 8689 §4.1): delivery ignores the recipient domain's
	// DANE and MTA-STS policy (§4.2.2). An older queue refuses it as an
	// unknown field.
	TLSOptional bool `json:"tls_optional,omitempty"`
	// RedirectInput marks a message a redirect account submitted
	// (M6.1); an older queue refuses it as an unknown field.
	RedirectInput bool `json:"redirect_input,omitempty"`
	// RedirectMarker names the marker field read at admission (M6.1).
	RedirectMarker string `json:"redirect_marker,omitempty"`
	// RedirectRoute names the relay host at admission (M6.1).
	RedirectRoute string `json:"redirect_route,omitempty"`
	// ReturnRoutes and ForwardRoutes name, as receive's generation saw
	// them, the srsmail return routes of the recipients and the redirect
	// routes of alias forwards (M6.1); the queue adds its own view.
	ReturnRoutes  []string `json:"return_routes,omitempty"`
	ForwardRoutes []string `json:"forward_routes,omitempty"`
	// ReturnBindings are the egress identities of ReturnRoutes, in
	// order, as receive validated the return addresses (M6.1).
	ReturnBindings []string `json:"return_bindings,omitempty"`
	// Prepared marks a copy srsmail prepared (M6.1); an older queue
	// refuses it as an unknown field.
	Prepared bool `json:"prepared,omitempty"`
	// Service is the source service whose quota the message uses (M8.1); an
	// older queue refuses it as an unknown field.
	Service      string `json:"service,omitempty"`
	ServiceBytes int64  `json:"service_bytes,omitempty"`
	// Trace is the acceptance's sampled span context, stored with the job;
	// an older queue refuses it as an unknown field.
	Trace string `json:"trace,omitempty"`
	// Copy is the grant of a prepared copy (M6.1); an older queue refuses
	// it as an unknown field, so a grant is never accepted without its
	// receipt.
	Copy *Copy `json:"copy,omitempty"`
	// Submission identifies a native submission (M17.1); an older queue refuses
	// it as an unknown field.
	Submission *Submission `json:"submission,omitempty"`
	// DKIM2 reports DKIM2 fields in the message as received, before any
	// change (M6.1).
	DKIM2 bool `json:"dkim2,omitempty"`
	// Ret and EnvID are the MAIL parameters RET (FULL or HDRS) and ENVID
	// as received, in xtext (RFC 3461 §4.3, §4.4); empty without them.
	// An older queue refuses them as unknown fields.
	Ret   string `json:"ret,omitempty"`
	EnvID string `json:"envid,omitempty"`
	// Account is the submitting session's account ID; empty without a
	// login.
	Account string `json:"account,omitempty"`
	// Sender is the canonical reverse-path for outbound MAIL FROM; empty
	// means From. From stays the target of reports (ARCHITECTURE
	// "Canonical rewriting and automatic blind copies").
	Sender string `json:"sender,omitempty"`
	// Client is the verified client address for the admission quotas
	// (M3.4 WP-8b); an older queue refuses it as an unknown field rather
	// than publish without the charge.
	Client string `json:"client,omitempty"`
	// Report links a report the queue manager generated to the original
	// job's recipients; publication discharges their report obligation
	// (M3.5 WP-2). Only cleanup's system path sets it.
	Report *ReportOf `json:"report_of,omitempty"`
}

// Copy names a prepared copy's branch and what its submission binds, both
// SHA-256 in lowercase hexadecimal, and the grant's expiry in Unix
// seconds.
type Copy struct {
	ID      string `json:"id"`
	Binding string `json:"binding"`
	Expires int64  `json:"expires"`
}

// ValidCopy checks a prepared copy's grant: none, or one that belongs to
// a prepared copy with one recipient.
func ValidCopy(c *Copy, prepared bool, recipients int) bool {
	return c == nil || prepared && recipients == 1 && validDigest(c.ID) && validDigest(c.Binding) && c.Expires > 0
}

// Submission identifies a native submission (queue.Submission): SHA-256 of
// what names it and of what it binds, both in lowercase hexadecimal.
type Submission struct {
	ID            string        `json:"id"`
	Binding       string        `json:"binding"`
	FirstDispatch time.Time     `json:"first_dispatch"`
	Retain        time.Duration `json:"retain"`
	// Hold is the request for a later release that its service has carried out
	// (ValidFutureRelease); an older queue refuses it.
	Hold string `json:"hold,omitempty"`
}

var holdRequest = regexp.MustCompile(`^(for;[1-9][0-9]{0,8}|until;[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2}))$`)

// ValidFutureRelease checks the value of a Future-Release-Request field (RFC 4865
// §5.1.2); an empty one is none.
func ValidFutureRelease(s string) bool { return s == "" || holdRequest.MatchString(s) }

// MaxSubmissionRetain bounds how long a record outlives its job.
const MaxSubmissionRetain = 31 * 24 * time.Hour

// ValidSubmission checks a native submission: none, or one of a user's own
// message.
func ValidSubmission(s *Submission, account string) bool {
	return s == nil || account != "" && validDigest(s.ID) && validDigest(s.Binding) && !s.FirstDispatch.IsZero() && s.Retain > 0 && s.Retain <= MaxSubmissionRetain && ValidFutureRelease(s.Hold)
}

// SubmissionQuery asks for a submission's record with at most Limit outcomes
// after After.
type SubmissionQuery struct {
	ID    string `json:"id"`
	After int64  `json:"after"`
	Limit int    `json:"limit"`
}

// Valid checks a query.
func (q SubmissionQuery) Valid() bool {
	return validDigest(q.ID) && q.After >= 0 && q.Limit >= 0 && q.Limit <= MaxSubmissionStatuses
}

// MaxSubmissionStatuses bounds the outcomes of one answer.
const MaxSubmissionStatuses = 200

// SubmissionRecord answers a SubmissionQuery.
type SubmissionRecord struct {
	Binding string `json:"binding"`
	QueueID string `json:"queue_id"`
	// Deliveries counts the job's recipients without automatic copies.
	Deliveries int                `json:"deliveries"`
	Seq        int64              `json:"seq"`
	Statuses   []SubmissionStatus `json:"statuses,omitempty"`
}

// SubmissionStatus is the latest outcome of a recipient; Origins are the
// submitted recipients it stands for.
type SubmissionStatus struct {
	Seq       int64     `json:"seq"`
	Recipient int       `json:"recipient"`
	Origins   []int     `json:"origins"`
	State     string    `json:"state"`
	Code      int       `json:"code,omitempty"`
	Enhanced  string    `json:"enhanced,omitempty"`
	At        time.Time `json:"at"`
}

func validDigest(s string) bool {
	b, err := hex.DecodeString(s)

	return err == nil && len(b) == 32 && s == strings.ToLower(s)
}

// ReportOf names the original job and recipients of a generated report.
type ReportOf struct {
	QueueID    string `json:"qid"`
	Recipients []int  `json:"rcpts"`
	// Delayed marks a delay notice (queue.ReportOf.Delayed).
	Delayed bool `json:"delayed,omitempty"`
	// Expanded marks an expanded report (queue.ReportOf.Expanded).
	Expanded bool `json:"expanded,omitempty"`
	// Alert marks an administrative alert (queue.ReportOf.Alert).
	Alert bool `json:"alert,omitempty"`
	// Return is what the report returns of the original
	// (queue.ReportOf.Return).
	Return string `json:"return,omitempty"`
}

// ValidReturn accepts a report's return mode: full, headers, none, or
// empty from a queue older than M4.4 WP-3c.
func ValidReturn(s string) bool {
	return s == "" || s == "full" || s == "headers" || s == "none"
}

// validQueueID: 1 to 64 letters, digits, '-' or '_'.
func validQueueID(q string) bool {
	if q == "" || len(q) > 64 {
		return false
	}

	for _, c := range q {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}

	return true
}

// ValidReportOf checks a report link's shape: a queue ID and 1 to
// MaxRecipients distinct non-negative indexes below MaxRecipients. The
// queue checks the indexes against the original job.
func ValidReportOf(r *ReportOf) bool {
	if r == nil || !validQueueID(r.QueueID) || len(r.Recipients) == 0 || len(r.Recipients) > MaxRecipients || !ValidReturn(r.Return) {
		return false
	}

	seen := make(map[int]bool, len(r.Recipients))

	for _, i := range r.Recipients {
		if i < 0 || i >= MaxRecipients || seen[i] {
			return false
		}

		seen[i] = true
	}

	return true
}

// MaxAccount bounds an account ID in octets.
const MaxAccount = 256

// ValidAccount accepts an account ID: valid UTF-8 of 1 to MaxAccount
// octets without control characters or surrounding space.
func ValidAccount(a string) bool {
	if a == "" || len(a) > MaxAccount || !utf8.ValidString(a) || strings.TrimSpace(a) != a {
		return false
	}

	return !strings.ContainsFunc(a, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) })
}

// Recipient limits. A Publish envelope larger than one control frame
// sends its recipients ahead in Recipients messages on the same
// connection; Publish then appends its own (possibly empty) list.
const (
	MaxRecipientsPerFrame = 50
	MaxRecipients         = 100000
	MaxAddress            = 256
	MaxRoute              = 64
)

// Recipients carries a batch of a coming Publish's recipients. It has no
// reply. A batch for another acceptance discards the earlier ones.
type Recipients struct {
	Acceptance string      `json:"acceptance"`
	Recipients []Recipient `json:"recipients"`
}

// Publish releases a prepared acceptance as a job.
type Publish struct {
	Acceptance string   `json:"acceptance"`
	Envelope   Envelope `json:"envelope"`
	// RecipientCount is the total of batched and own recipients; a
	// mismatch is refused, so a lost batch never publishes a partial list.
	RecipientCount int    `json:"recipient_count"`
	Length         int64  `json:"length"`
	SHA256         string `json:"sha256"`
}

// Released answers Publish. Replayed: an earlier publication of the same
// prepared copy or native submission has this queue ID.
type Released struct {
	QueueID  string `json:"queue_id"`
	Replayed bool   `json:"replayed,omitempty"`
}

// Abort makes an acceptance unpublishable.
type Abort struct {
	Acceptance string `json:"acceptance"`
}

// Clarify asks for the durable state of an acceptance.
type Clarify struct {
	Acceptance string `json:"acceptance"`
	SHA256     string `json:"sha256,omitempty"`
}

// State answers Clarify.
type State struct {
	State   string `json:"state"`
	QueueID string `json:"queue_id,omitempty"`
}

// Error answers a request that failed.
type Error struct {
	Code string `json:"code"`
}

// Reserve asks for one bundle of due work.
type Reserve struct {
	// Paused asks for Lease.Paused; sent only where a route group needs it,
	// since an older queue refuses the field.
	Paused bool `json:"paused,omitempty"`
}

// Idle answers Reserve when nothing is due.
type Idle struct {
	RetryAfter time.Duration `json:"retry_after"`
}

// LeaseRecipient is one recipient of a lease.
type LeaseRecipient struct {
	Index   int    `json:"index"`
	Address string `json:"address"`
	// The rest is what outbound hooks see (MTA Hooks -03 §5.4): the
	// address before expansion or rewriting, when it differs; earlier
	// attempts; the last reply; the end of the recipient's lifetime
	// (zero while held).
	Original string    `json:"original,omitempty"`
	Attempts int64     `json:"attempts,omitempty"`
	Code     int       `json:"code,omitempty"`
	Enhanced string    `json:"enhanced,omitempty"`
	Expires  time.Time `json:"expires,omitzero"`
	// Hidden marks an automatic copy only: outbound hooks never see it,
	// as inbound entries never do.
	Hidden bool `json:"hidden,omitempty"`
	// Binding is the egress identity stored at the recipient's first
	// lease; deliver defers the recipient when its route now has another
	// (M3.4 WP-6b). Empty for a recipient bound to none.
	Binding string `json:"binding,omitempty"`
	// Selected reports a recipient whose route is bound: route selection
	// never runs for it again (M3.4 WP-9a).
	Selected bool `json:"selected,omitempty"`
	// Notify and ORCPT are the DSN parameters for the next hop (RFC 3461
	// §5.2): as received, without SUCCESS for a split alias, NEVER for
	// an automatic copy, ORCPT naming the received address.
	Notify string `json:"notify,omitempty"`
	ORCPT  string `json:"orcpt,omitempty"`
	// Alias reports a recipient that only alias expansion reached, from
	// the hosted address Original (M6.1): srsmail forwards it as the
	// producer's own alias expansion.
	Alias bool `json:"alias,omitempty"`
	// Due is when this attempt was scheduled, DelayAt when the next delay
	// notice is, LastAt and Last the time and Evidence of the last attempt,
	// for outbound hooks (M14). An older deliver refuses them.
	Due     time.Time `json:"due,omitzero"`
	DelayAt time.Time `json:"delay_at,omitzero"`
	LastAt  time.Time `json:"last_at,omitzero"`
	Last    string    `json:"last,omitempty"`
}

// Lease answers Reserve.
type Lease struct {
	Token    string    `json:"token"`
	QueueID  string    `json:"queue_id"`
	Route    string    `json:"route"`
	Deadline time.Time `json:"deadline"`
	FixedEnd time.Time `json:"fixed_end"`
	From     string    `json:"from"`
	// ReceivedFrom is the reverse-path as received when canonical
	// rewriting changed From, empty otherwise: srsmail registers the
	// received envelope (M6.1). An older deliver refuses it as unknown.
	ReceivedFrom string `json:"received_from,omitempty"`
	EightBit     bool   `json:"eight_bit,omitempty"`
	// SMTPUTF8 records the MAIL parameter SMTPUTF8 (RFC 6531 §3.4) and
	// UTF8Header a header section with non-ASCII octets (RFC 6532); the
	// client decides the next hop from both. An older peer refuses them
	// as unknown fields.
	SMTPUTF8   bool `json:"smtputf8,omitempty"`
	UTF8Header bool `json:"utf8_header,omitempty"`
	RequireTLS bool `json:"require_tls,omitempty"`
	// TLSOptional: the message is tagged "TLS-Required: No" (RFC 8689
	// §4.2.2); an older deliver refuses it as an unknown field.
	TLSOptional bool `json:"tls_optional,omitempty"`
	// RedirectInput: the message came from a redirect input, so an
	// srsmail route may take its marker (M6.1); an older deliver refuses
	// it as an unknown field.
	RedirectInput bool `json:"redirect_input,omitempty"`
	// RedirectMarker names the marker field read at admission; the
	// srsmail route fails closed when it names another (M6.1).
	RedirectMarker string `json:"redirect_marker,omitempty"`
	// RedirectRoute names the relay host at admission: a lease of that
	// route defers unless it still is an srsmail route (M6.1).
	RedirectRoute string `json:"redirect_route,omitempty"`
	// SRSMode is the srsmail mode the lease's route had for these
	// recipients at publication ("return" or "redirect" for alias
	// forwards): the lease defers unless the route still has it (M6.1).
	SRSMode string `json:"srs_mode,omitempty"`
	// Unadmitted reports that the queue found the route no longer
	// matching the job's admission (M6.1): deliver defers without a
	// handoff, and an older deliver refuses the unknown field.
	Unadmitted bool `json:"unadmitted,omitempty"`
	// Prepared: a copy srsmail prepared leaves as queued (M6.1); an
	// older deliver refuses it as an unknown field.
	Prepared bool `json:"prepared,omitempty"`
	// Trace is the acceptance's span context of a sampled submission,
	// Attempt this lease's number and Prior the numbers of its recipients'
	// last attempts, for the attempt's own trace and its links (M7.1). All
	// are absent without a trace; an older deliver refuses them.
	Trace   string  `json:"trace,omitempty"`
	Attempt int64   `json:"attempt,omitempty"`
	Prior   []int64 `json:"prior,omitempty"`
	// Override are the properties the recipients are bound to beside Route
	// (RouteOverride, M14.3); an older deliver refuses it.
	Override string `json:"override,omitempty"`
	// HookData is what scanners keep with the message (M14); an older deliver
	// refuses it.
	HookData string `json:"hook_data,omitempty"`
	// Provenance is the message's origin (Provenance.Encode), present only
	// when it was recorded; an older deliver refuses it.
	Provenance string `json:"provenance,omitempty"`
	// Accepted is when the queue took the message (M18).
	Accepted time.Time `json:"accepted,omitzero"`
	// DKIM2 reports DKIM2 fields in the message as received, before any
	// change (M6.1): a return never takes srsmail's classic route then.
	DKIM2 bool `json:"dkim2,omitempty"`
	// Ret and EnvID go to a next hop that offers DSN (RFC 3461 §5).
	Ret        string           `json:"ret,omitempty"`
	EnvID      string           `json:"envid,omitempty"`
	Length     int64            `json:"length"`
	SHA256     string           `json:"sha256"`
	Recipients []LeaseRecipient `json:"recipients"`
	// Paused are the routes the target outage control pauses now, when
	// Reserve asked for them (M12.1).
	Paused []string `json:"paused,omitempty"`
	// Report is the original job's queue ID when the leased message is a
	// report the queue manager generated: deliver runs the MTA Hooks dsn
	// stage for it instead of route, transmit and delivery (M3.5 WP-7b).
	// An older deliver refuses it as an unknown field, so a report is
	// never sent past a required checker.
	Report string `json:"report,omitempty"`
	// ReportKind and ReportReturn describe that report for the Lua stage
	// dsn.transmit (M4.4 WP-3c): final, delay or expanded, and full,
	// headers or none. An older deliver refuses them.
	ReportKind   string `json:"report_kind,omitempty"`
	ReportReturn string `json:"report_return,omitempty"`
	// Sign asks deliver to sign the copy through the DKIM2 daemon before
	// it leaves: mail an authenticated account submitted, on an instance
	// with dkim2.sign. Such a lease carries one recipient, so rt= never
	// names a blind recipient to another (M3.5 WP-7c2). An older deliver
	// refuses the field, so a copy is never sent unsigned by accident.
	Sign bool `json:"sign,omitempty"`
	// Revise asks deliver to revise a forwarded copy through the DKIM2
	// daemon: mail nobody submitted whose one recipient replaced the
	// received address on an onward route (dkim2.forward, M3.5 WP-7c4b).
	// An older deliver refuses the field.
	Revise *Revision `json:"revise,omitempty"`
	// Return is the reverse-path a forwarded copy leaves with instead of
	// From, without the originator's DSN parameters, so that no later hop
	// tells the originator where it went (lookup.alias_forward_return,
	// M12.5); "<>" keeps the null reverse-path and drops the parameters. An
	// older deliver refuses the field.
	Return string `json:"return,omitempty"`
}

// Revision is what deliver needs to revise a forwarded copy: the
// forwarder-owned reverse-path the copy leaves with, the signing domain
// (the received recipient's) and the envelope the message was received
// with. Plan, for a fan-out, is the message's complete copy set for
// batch revision and Self this copy's ID in it (M3.5 WP-7c4c).
type Revision struct {
	MailFrom string     `json:"mail_from"`
	Domain   string     `json:"domain"`
	InFrom   string     `json:"in_from"`
	InRcpts  []string   `json:"in_rcpts"`
	Plan     []PlanCopy `json:"plan,omitempty"`
	Self     string     `json:"self,omitempty"`
}

// PlanCopy is one actual copy of a fan-out: delivered locally, or sent
// on with the forwarder-owned reverse-path under its signing domain.
type PlanCopy struct {
	ID       string `json:"id"`
	Local    bool   `json:"local,omitempty"`
	MailFrom string `json:"mail_from"`
	Rcpt     string `json:"rcpt"`
	Domain   string `json:"domain,omitempty"`
}

// Fetch asks for the content of a lease's message.
type Fetch struct {
	Token string `json:"token"`
}

// Renew extends a lease.
type Renew struct {
	Token string `json:"token"`
}

// Renewed answers Renew.
type Renewed struct {
	Deadline time.Time `json:"deadline"`
}

// Risk records that the peer may accept the given recipients.
type Risk struct {
	Token      string `json:"token"`
	Recipients []int  `json:"recipients"`
}

// Outcomes in a report.
const (
	OutcomeDelivered = "delivered"
	OutcomeRelayed   = "relayed"
	OutcomeDeferred  = "deferred"
	OutcomeFailed    = "failed"
	OutcomeUncertain = "uncertain"
	OutcomeDiscarded = "discarded"
)

// Result is the outcome for one recipient of a lease.
type Result struct {
	Recipient int    `json:"recipient"`
	Outcome   string `json:"outcome"`
	Code      int    `json:"code,omitempty"`
	Enhanced  string `json:"enhanced,omitempty"`
	Reason    string `json:"reason,omitempty"`
	// Evidence says how the peer was found and secured (M12.3): key=value
	// pairs of printable ASCII, for the attempt's record only. An older
	// queue refuses it.
	Evidence string `json:"evidence,omitempty"`
	// NotBefore, with a deferral only, is a hook's next attempt time.
	NotBefore time.Time `json:"not_before,omitzero"`
	// DelayAt, with a deferral only, is a hook's nextDsnAt: when the
	// recipient's pending delay notice becomes due (M3.5 WP-7).
	DelayAt time.Time `json:"delay_at,omitzero"`
	// Route binds an unbound recipient after route selection; with
	// reason route.selected it is the other route it waits for.
	Route string `json:"route,omitempty"`
	// Override are the properties chosen beside Route (RouteOverride, M14.3); an
	// older queue refuses it.
	Override string `json:"override,omitempty"`
	// DSN reports a next hop that offered DSN and so got the DSN
	// parameters; for a relay its reports answer them and no relayed
	// report is owed (RFC 3461 §5.2.2, §6.2.1; M3.5 WP-3). Read only
	// with a relay.
	DSN bool `json:"dsn,omitempty"`
}

// MaxEvidence bounds Result.Evidence.
const MaxEvidence = 512

// ValidEvidence reports printable ASCII within the bound.
func ValidEvidence(s string) bool {
	return len(s) <= MaxEvidence && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// Report records results of a lease.
type Report struct {
	Token   string   `json:"token"`
	Results []Result `json:"results"`
	// HookData are the namespaces outbound hooks changed (MergeHookData, M14);
	// an older queue refuses them.
	HookData string `json:"hook_data,omitempty"`
	// Detached: a scanner chose the next hop, so the outcome says nothing about
	// the route's own (M14.3).
	Detached bool `json:"detached,omitempty"`
}

// Reported answers a Report. Brakes are accepted queue.pace advice for
// the attempt's own source address (M7.1); an older worker ignores them.
type Reported struct {
	Brakes []Brake `json:"brakes,omitempty"`
}

// Brake lowers the worker's local rate to a recipient domain to Percent
// of its limits for DurationMS from now. Rule and Reason name the
// binding and its registered reason, for the worker's log and journal.
type Brake struct {
	Domain     string `json:"domain"`
	Percent    int64  `json:"percent"`
	DurationMS int64  `json:"duration_ms"`
	Rule       string `json:"rule"`
	Reason     string `json:"reason"`
}

// MaxBinding bounds an egress identity (LeaseRecipient.Binding): load
// refuses a route whose identity is longer, and the queue budgets it in
// every lease entry.
const MaxBinding = 512

// NewID returns a random 128-bit ID in lower-case hex: acceptance IDs,
// queue IDs and lease tokens.
func NewID() string {
	var b [16]byte

	_, _ = rand.Read(b[:])

	return hex.EncodeToString(b[:])
}

// ValidID reports an ID in the form NewID returns.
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

// ReasonHeld is the result reason of an attempt that stopped before the
// terminator because the queue refused its risk marker with CodeHeld; it
// equals queue.ReasonHeld.
const ReasonHeld = "queue.held"

// Result reasons the queue's target outage control reads (ARCHITECTURE "Target outage control"). A connection or handshake
// failure counts against the route's endpoint; a resolution failure or a
// cancelled dial says nothing about the endpoint.
const (
	ReasonConnect   = "connect.failed"    // the dial to the resolved endpoint failed
	ReasonResolve   = "connect.resolve"   // the next hop's name did not resolve
	ReasonCancelled = "connect.cancelled" // the attempt ended before the dial completed
	ReasonGreeting  = "smtp.greeting"     // the peer's greeting failed or refused
	ReasonHello     = "smtp.hello"        // EHLO or LHLO failed or was refused
	// ReasonTLSUnavailable: the route requires TLS and the peer offers no
	// STARTTLS. It names the peer's capability, not an outage, and does
	// not count against the endpoint.
	ReasonTLSUnavailable = "tls.unavailable"
)

// TLSHandshakeReason reports a reason of a refused STARTTLS or a failed
// handshake ("tls." and smtp.TLSFailure's kind, other than unavailable):
// a handshake failure that counts against the endpoint like ReasonHello.
func TLSHandshakeReason(r string) bool {
	return strings.HasPrefix(r, "tls.") && r != ReasonTLSUnavailable
}

// MaxSRSRoutes bounds the srsmail routes of a configuration and so the
// route lists a message carries (M6.1).
const MaxSRSRoutes = 16

// ValidRouteList reports a sorted list of distinct route names, each 1
// to 64 printable ASCII characters without spaces, at most
// MaxSRSRoutes.
func ValidRouteList(rs []string) bool {
	if len(rs) > MaxSRSRoutes || !slices.IsSorted(rs) || len(slices.Compact(slices.Clone(rs))) != len(rs) {
		return false
	}

	for _, r := range rs {
		if r == "" || len(r) > 64 || strings.IndexFunc(r, func(c rune) bool { return c <= ' ' || c > '~' }) >= 0 {
			return false
		}
	}

	return true
}

// ValidForwarding checks the forwarding marks of a message (M6.1): a
// redirect input names its marker field and route (each 1 to 64
// printable ASCII characters without spaces) and is a login; a prepared
// copy came from no login and is no redirect input.
func ValidForwarding(input bool, marker, route, account string, prepared bool) bool {
	if input != (marker != "") || input != (route != "") || (input && (!ValidRouteList([]string{marker}) || !ValidRouteList([]string{route}))) {
		return false
	}

	if input && account == "" {
		return false
	}

	return !prepared || (account == "" && !input)
}

// ValidReturnBindings checks the egress identities receive validated
// return addresses under (M6.1): none (an older receive) or one per
// return route, in its order, each naming its route and fitting a
// lease.
func ValidReturnBindings(routes, bindings []string) bool {
	if len(bindings) == 0 {
		return true
	}

	if len(bindings) != len(routes) {
		return false
	}

	for i, b := range bindings {
		if len(b) > MaxBinding || !strings.HasPrefix(b, "route="+routes[i]+" ") || strings.IndexFunc(b, func(c rune) bool { return c < ' ' || c > '~' }) >= 0 {
			return false
		}
	}

	return true
}

// AliasOnly reports paths every one of which is an alias expansion, of
// a received RCPT or of an address an envelope edit added: nothing
// named the recipient directly (M6.1).
func AliasOnly(vias []Via) bool {
	if len(vias) == 0 {
		return false
	}

	for _, v := range vias {
		if v.Rule != "alias" && !v.Expanded {
			return false
		}
	}

	return true
}
