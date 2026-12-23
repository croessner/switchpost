// Package cleanupwire defines the messages on the cleanup role's socket
// (client: receive). One connection carries one message at a time:
//
//	receive                         cleanup
//	Recipients (batches)     ->     (no reply)
//	Begin                    ->
//	                         <-     Ready (queue ID) | Error
//	content frames, End      ->
//	                         <-     Released (queue ID) | Aborted | Error
//
// Begin happens before the 354 reply, so a capacity refusal is a 452
// before any content. Cleanup publishes only after receive's End frame;
// EOF or an error is never the end of content. Receive answers the client
// 250 only for Released and 451 only for Aborted. Without an answer, or
// on any connection failure after End, receive closes the SMTP connection
// without a reply: publication may have happened.
package cleanupwire

import (
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// RoleReceive is the client role in the handshake.
const RoleReceive = "receive"

// RoleQueue is the queue manager submitting a report it generated; cleanup
// accepts it only from the configured queue user (M3.5 WP-2).
const RoleQueue = "queue"

// Operations.
const (
	OpRecipients = "recipients" // a batch of the next Begin's recipients; no reply
	OpBegin      = "begin"      // Begin → Ready or Error
	OpReady      = "ready"      // reply
	OpEnd        = "end"        // closes content
	OpCancel     = "cancel"     // receive gives up before End → Aborted
	OpReleased   = "released"   // reply: durably published
	OpAborted    = "aborted"    // reply: durably not published
	OpError      = "error"      // reply
	// OpSubmission passes a queuewire.SubmissionQuery on to the queue manager
	// (M17.1) → OpSubmissionRecord, or Error with CodeUnknown.
	OpSubmission       = queuewire.OpSubmission
	OpSubmissionRecord = queuewire.OpSubmissionRecord // reply
)

// Error codes.
const (
	CodeBusy        = "busy"        // admission saturated: try later
	CodeFull        = "full"        // queue or staging capacity reached
	CodeUnavailable = "unavailable" // queue not reachable or stopped
	CodeContent     = "content"     // content refused by a check: Reason holds the catalog key
	CodeProtocol    = "protocol"    // malformed or unexpected request
	CodeUnknown     = "unknown"     // the native submission has no record
)

// Recipient is one accepted envelope recipient with the received RCPTs
// it serves.
type Recipient struct {
	Original  string          `json:"original"`
	Effective string          `json:"effective"`
	Route     string          `json:"route"`
	Via       []queuewire.Via `json:"via,omitempty"`
	// Removed is a filter's removal of the accepted recipient (M13.2); an
	// older cleanup refuses it as an unknown field.
	Removed *queuewire.Removal `json:"removed,omitempty"`
	// Expires is the end of the lifetime a handoff left the recipient.
	Expires time.Time `json:"expires,omitzero"`
}

// MaxRecipientsPerFrame bounds a Recipients batch so that it fits one
// control frame; Begin appends its own list to the batches before it.
const MaxRecipientsPerFrame = 50

// Recipients carries a batch of the next Begin's recipients.
type Recipients struct {
	Recipients []Recipient `json:"recipients"`
}

// IngressJMAP is Begin.Ingress of a native submission (M17.1).
const IngressJMAP = "jmap"

// ProtocolHandoff is Begin.Protocol of an internal gRPC handoff and of a
// native submission; the
// Received field then has no "with" clause, whose keywords are registered for
// mail protocols (RFC 5321 §4.4).
const ProtocolHandoff = "HANDOFF"

// Begin opens one message after the last accepted RCPT, before 354.
type Begin struct {
	// QueueID is the ID receive already showed to its filters (M13.2); empty
	// where it needs none.
	QueueID string `json:"queue_id,omitempty"`
	// ClientAddress is the client's IP address in text form.
	ClientAddress string `json:"client_address"`
	// Helo is the validated EHLO, HELO or LHLO name.
	Helo string `json:"helo"`
	// HideClient leaves ClientAddress and Helo out of the Received field
	// (smtpd.trace_client: hide); every other use keeps them.
	HideClient bool `json:"hide_client,omitempty"`
	// Protocol is the hello's protocol: SMTP, ESMTP or LMTP. Cleanup
	// derives the Received "with" keyword from it and TLS (RFC 3848).
	Protocol string `json:"protocol"`
	// Ingress is the listener's protocol: smtp, submission, lmtp, relay or
	// jmap; empty from an older receive.
	Ingress string `json:"ingress,omitempty"`
	// TLS is the negotiated TLS of the session, nil without.
	TLS *TLS `json:"tls,omitempty"`
	// Account is the account ID Nauthilus confirmed for the session, empty
	// without a login. It travels to the queue and never into Received.
	Account string `json:"account,omitempty"`
	From    string `json:"from"`
	// Sender is the canonical reverse-path; empty means From.
	Sender     string      `json:"sender,omitempty"`
	Recipients []Recipient `json:"recipients"`
	EightBit   bool        `json:"eight_bit,omitempty"`
	// SMTPUTF8 records the MAIL parameter SMTPUTF8 (RFC 6531); the paths
	// may then hold UTF-8. An older cleanup refuses it as unknown.
	SMTPUTF8 bool `json:"smtputf8,omitempty"`
	// RequireTLS records the MAIL parameter REQUIRETLS (RFC 8689); an
	// older cleanup refuses it as an unknown field.
	RequireTLS bool `json:"require_tls,omitempty"`
	// Ret and EnvID are the MAIL parameters RET (FULL or HDRS) and ENVID
	// as received, in xtext (RFC 3461 §4.3, §4.4); empty without them.
	// An older cleanup refuses them as unknown fields.
	Ret   string `json:"ret,omitempty"`
	EnvID string `json:"envid,omitempty"`
	// NoBcc marks a copy whose Bcc fields receive removed
	// (smtpd.remove_bcc): cleanup refuses a before_queue change that adds
	// one (M4.2 WP-1). An older cleanup refuses the
	// field as unknown.
	NoBcc bool `json:"no_bcc,omitempty"`
	// Prepend are header fields PREPEND access actions added (M5), each
	// "Name: value" on one line; cleanup writes them below its Received
	// field. An older cleanup refuses the field as unknown.
	Prepend []string `json:"prepend,omitempty"`
	// Prepared marks a copy from a listener with smtpd.prepared (M6.1):
	// cleanup runs none of its before_queue rules on it, so the copy a
	// forwarding service prepared is queued as it came, behind the
	// Received field. Only an SMTP session without a login sends it; an
	// older cleanup refuses the field as unknown.
	Prepared bool `json:"prepared,omitempty"`
	// Service is the source service of an internal handoff, or of an SMTP
	// submission under one of its accounts (M8.1): the key of its quota. An
	// older cleanup refuses the field as unknown.
	Service string `json:"service,omitempty"`
	// Trace is the submission's sampled span context (W3C traceparent,
	// internal/timing); empty without one. An older cleanup refuses it.
	Trace string `json:"trace,omitempty"`
	// HookData is what scanners keep with the message (queuewire.HookData, M14);
	// an older cleanup refuses it.
	HookData string `json:"hook_data,omitempty"`
	// Provenance is the message's origin for a later hop (M11.3), a
	// queuewire.Provenance in its stored form; an older cleanup refuses it.
	Provenance string `json:"provenance,omitempty"`
	// Copy is the grant of a prepared copy, which receive verified; an
	// older cleanup refuses the field as unknown.
	Copy *queuewire.Copy `json:"copy,omitempty"`
	// Submission identifies a native submission (M17.1); an older cleanup
	// refuses the field as unknown.
	Submission *queuewire.Submission `json:"submission,omitempty"`
	// AuthResults are the results of trusted filters for the ARC set of a message
	// that is passed on (M17.4): an Authentication-Results value; empty seals
	// nothing. An older cleanup refuses the field as unknown.
	AuthResults string `json:"auth_results,omitempty"`
	// SealRoutes are the recipients' routes to other hosts, set exactly with
	// AuthResults: without a recipient left on one, nothing is sealed.
	SealRoutes []string `json:"seal_routes,omitempty"`
	// RedirectInput marks a message a redirect account submitted
	// (smtpd.redirect_accounts, M6.1), recorded with the job; an older
	// cleanup refuses the field as unknown.
	RedirectInput bool `json:"redirect_input,omitempty"`
	// RedirectMarker names the marker field of the redirect input's
	// relay host at admission, set exactly with RedirectInput.
	RedirectMarker string `json:"redirect_marker,omitempty"`
	// RedirectRoute names that relay host, set exactly with
	// RedirectInput.
	RedirectRoute string `json:"redirect_route,omitempty"`
	// ReturnRoutes and ForwardRoutes name the srsmail return routes of
	// the recipients and the redirect routes of alias forwards at
	// admission (M6.1), sorted.
	ReturnRoutes  []string `json:"return_routes,omitempty"`
	ForwardRoutes []string `json:"forward_routes,omitempty"`
	// ReturnBindings are the egress identities of ReturnRoutes, in
	// order: the providers that validated the return addresses.
	ReturnBindings []string `json:"return_bindings,omitempty"`
	// Report, on the queue role only, links the generated report to the
	// original job's recipients; such a message has origin system and no
	// session facts (M3.5 WP-2).
	Report *queuewire.ReportOf `json:"report_of,omitempty"`
	// Notice marks a message of the queue manager about itself, the digest of
	// the hold area (M13.1); it is no report.
	Notice bool `json:"notice,omitempty"`
	// MaxReceived is smtpd.max_received_headers: cleanup refuses content
	// with more outer Received fields (RFC 5321 §6.3); 0 from an older
	// receive takes 100.
	MaxReceived int `json:"max_received,omitempty"`
	// Parse bounds the header section and the MIME structure
	// (smtpd.limits, M10.3); an older receive sends none, which takes
	// DefaultParse.
	Parse *ParseLimits `json:"parse,omitempty"`
	// Findings are what receive's own checks found about the client.
	Findings []Finding `json:"findings,omitempty"`
	// Deadline is when receive stops waiting for the outcome.
	Deadline time.Time `json:"deadline"`
}

// TLS describes a session's TLS for the Received field: Go's names of
// the version and the cipher suite. No certificate data.
type TLS struct {
	Version string `json:"version"`
	Cipher  string `json:"cipher"`
}

// Ready answers Begin: content may follow.
type Ready struct {
	QueueID string `json:"queue_id"`
	// Throttle is the queue's queuewire.Prepared.Throttle.
	Throttle time.Duration `json:"throttle,omitempty"`
}

// End closes the content as receive read it: the octets after DATA with
// dot transparency removed and without the terminator.
type End struct {
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
	// DKIM2 reports DKIM2-Signature or Message-Instance fields in the
	// message as received, before any change removed them (M6.1): a
	// classic srsmail return needs their proven absence.
	DKIM2 bool `json:"dkim2,omitempty"`
	// Received is the length before any change, for the quota of
	// Begin.Service; absent without one.
	Received int64 `json:"received,omitempty"`
	// Hold holds the message at its acceptance (M13.1); an older cleanup
	// refuses the field as unknown.
	Hold *queuewire.Hold `json:"hold,omitempty"`
}

// Released answers End when the message is durably published, by this call or
// an earlier one (queuewire.Released).
type Released struct {
	QueueID  string `json:"queue_id"`
	Replayed bool   `json:"replayed,omitempty"`
}

// Error answers a request that failed.
type Error struct {
	Code   string `json:"code"`
	Reason string `json:"reason,omitempty"`
	// QueueID is the ID the refused message had, for the reply's footer
	// (M10.6); nothing remains in the queue under it.
	QueueID string `json:"queue_id,omitempty"`
}

// Finding is the result of a check receive made itself, for the ctx field
// findings of a Lua binding (M10.6).
type Finding struct {
	Source string `json:"source"`
	Check  string `json:"check"`
	Result string `json:"result"`
}

// MaxFindings bounds the findings of a message.
const MaxFindings = 64

// Valid bounds a finding to short printable ASCII.
func (f Finding) Valid() bool {
	for _, s := range []string{f.Source, f.Check, f.Result} {
		if s == "" || len(s) > 255 {
			return false
		}

		for i := range len(s) {
			if s[i] < 0x20 || s[i] > 0x7e {
				return false
			}
		}
	}

	return true
}

// ParseLimits bound what cleanup reads of a message's structure; content
// beyond one is refused, never cut or accepted unread (ARCHITECTURE
// "Bounded parsing").
type ParseLimits struct {
	HeaderBytes   int `json:"header_bytes"`
	HeaderFields  int `json:"header_fields"`
	MIMEDepth     int `json:"mime_depth"`
	MIMEParts     int `json:"mime_parts"`
	BoundaryBytes int `json:"boundary_bytes"`
}

// DefaultParse are the defaults of smtpd.limits, MaxParse its highest
// values.
var (
	DefaultParse = ParseLimits{HeaderBytes: 1 << 20, HeaderFields: 5000, MIMEDepth: 100, MIMEParts: 10000, BoundaryBytes: 2048}
	MaxParse     = ParseLimits{HeaderBytes: 1 << 20, HeaderFields: 100000, MIMEDepth: 100, MIMEParts: 1000000, BoundaryBytes: 4096}
)

// Named are the limits under the names of their settings, as a Lua binding
// reads them.
func (l ParseLimits) Named() map[string]int {
	return map[string]int{
		"max_header_bytes": l.HeaderBytes, "max_header_fields": l.HeaderFields, "max_mime_depth": l.MIMEDepth, "max_mime_parts": l.MIMEParts, "max_mime_boundary_bytes": l.BoundaryBytes,
	}
}

// FindingList is the ctx form of findings, an empty list without any.
func FindingList(in []Finding) []any {
	out := make([]any, len(in))
	for i, f := range in {
		out[i] = map[string]any{"source": f.Source, "check": f.Check, "result": f.Result}
	}

	return out
}

// Valid reports limits within 1 and MaxParse.
func (l ParseLimits) Valid() bool {
	ok := func(v, most int) bool { return v >= 1 && v <= most }

	return ok(l.HeaderBytes, MaxParse.HeaderBytes) && ok(l.HeaderFields, MaxParse.HeaderFields) && ok(l.MIMEDepth, MaxParse.MIMEDepth) &&
		ok(l.MIMEParts, MaxParse.MIMEParts) && ok(l.BoundaryBytes, MaxParse.BoundaryBytes)
}
