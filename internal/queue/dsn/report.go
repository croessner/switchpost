// Package dsn builds the delivery status notifications the queue manager
// generates (RFC 3464, RFC 3461 §6; ARCHITECTURE "Bounces and requested
// reports", M3.5 WP-2). It renders bytes only: the report obligation, the
// recipients a report may name and the durable publication belong to the
// queue manager.
package dsn

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// Action is the RFC 3464 §2.3.3 action of one recipient.
type Action string

// Actions.
const (
	ActionFailed    Action = "failed"
	ActionDelayed   Action = "delayed"
	ActionDelivered Action = "delivered"
	ActionRelayed   Action = "relayed"
	ActionExpanded  Action = "expanded"
)

// Recipient is one per-recipient block of a report.
type Recipient struct {
	// Final is the address the report names: the address the report
	// recipient may see. A non-ASCII one, from an SMTPUTF8 message, is
	// written with the utf-8 type in utf-8-addr-xtext (RFC 6533 §3).
	Final string
	// ORCPT is the ORCPT parameter as received ("type;xtext"; the report
	// carries the address decoded), empty
	// without one; it becomes Original-Recipient (RFC 3464 §2.3.1).
	ORCPT  string
	Action Action
	// Code and Enhanced are the deciding reply, if any; Enhanced, or a
	// status derived from Code and Reason, becomes Status.
	Code     int
	Enhanced string
	// Local marks a reply this system decided itself, which is no diagnostic of
	// a peer. RemoteMTA is the peer that gave it otherwise, when known.
	Local     bool
	RemoteMTA string
	// Reason is the fixed diagnostic key; it selects the explanation in
	// the human-readable part and never carries peer text.
	Reason string
	// Unconfirmed marks a failure after a possible handoff of an earlier
	// attempt (queue.RecipientInfo.Doubt): the message may have been
	// delivered, whatever the last reply says (WP-7c5a finding F1).
	Unconfirmed bool
	// RetryUntil, for a delayed recipient, is the end of its lifetime:
	// Will-Retry-Until (RFC 3464 §2.3.9; M3.5 WP-3b). Zero leaves it out.
	RetryUntil time.Time
}

// Report is one notification to one envelope sender.
type Report struct {
	// Hostname is the reporting MTA (core.hostname).
	Hostname string
	// To is the original envelope sender, the report's only recipient.
	// A non-ASCII one makes the report an SMTPUTF8 message (Built.UTF8).
	To string
	// QueueID is the original job's queue ID.
	QueueID string
	// Arrival is when the original was accepted.
	Arrival time.Time
	// Hold is the request for a later release that was carried out before the
	// arrival (RFC 4865 §5.1.2), or empty.
	Hold string
	// EnvID is the ENVID as received, in xtext; empty without one. The
	// report carries it decoded.
	EnvID string
	// Recipients are the blocks, in order; at least one.
	Recipients []Recipient
	// Headers is the original header section without the empty line
	// that ends it (RFC 6522 §4), or nil to return nothing.
	Headers []byte
	// Original is the complete original message to return as
	// message/rfc822 (RET=FULL within the size limit, M3.5 WP-5a), or nil;
	// when set, Headers is not used.
	Original []byte
	// OriginalHeader is Original's header section as the queue finds it
	// with cleanup's field and continuation rules; it decides between
	// message/global and message/rfc822. nil falls back
	// to the part before the first empty line.
	OriginalHeader []byte
	// Now is the report's date.
	Now time.Time
	// Template overrides the subject and per-recipient text of failure
	// and delay reports, or nil for the English defaults (M3.5 WP-5b).
	Template *Template
}

// Template is a validated dsn.templates entry (config.ValidDSNText).
type Template struct {
	Failure, Delay Text
}

// Text is one report type's subject and per-recipient paragraph; an
// empty field keeps the default.
type Text struct {
	Subject, Body string
}

// Built is a rendered report.
type Built struct {
	Content []byte
	// EightBit reports content that needs BODY=8BITMIME: the returned
	// header section carries octets above 127.
	EightBit bool
	// MessageID is the report's Message-ID without angle brackets.
	MessageID string
	// UTF8 reports a header section with UTF-8, the To field of a
	// non-ASCII sender: the report needs SMTPUTF8 (RFC 6532; M3.6 WP-3c).
	UTF8 bool
}

// ErrInvalid reports a Report that cannot be rendered safely.
var ErrInvalid = errors.New("dsn: invalid report")

// Build renders r as multipart/report; report-type=delivery-status
// (RFC 3464 §2, RFC 6522). Every line ends with CRLF.
func Build(r Report) (Built, error) {
	r, ok := decoded(r)
	if !ok || !validReport(r) {
		return Built{}, ErrInvalid
	}

	boundary, id, err := tokens(r)
	if err != nil {
		return Built{}, err
	}

	// A returned message never contains the delimiter (RFC 2046 §5.1.1);
	// with 128 random bits this practically never repeats.
	for r.Original != nil && bytes.Contains(r.Original, []byte("--"+boundary)) {
		if boundary, _, err = tokens(r); err != nil {
			return Built{}, err
		}
	}

	var b bytes.Buffer

	// RFC 6533 §4: a returned header section with UTF-8 goes as
	// message/global or message/global-headers. When the report itself is
	// ASCII it may travel a path without SMTPUTF8, so such a part is
	// base64 encoded (§4.5, RFC 6532 §3.7); in an SMTPUTF8 report it
	// stays 8bit.
	utf8To := !ascii([]byte(r.To))
	ret := returned(r)
	encode := ret.global && !utf8To
	eight := !encode && (!ascii(r.Headers) || !ascii(r.Original))
	line(&b, "From: Mail Delivery System <MAILER-DAEMON@"+r.Hostname+">")
	line(&b, "To: <"+r.To+">")
	line(&b, "Subject: "+r.subject(defaultSubject(r.Recipients)))
	line(&b, "Date: "+r.Now.Format(time.RFC1123Z))
	line(&b, "Message-ID: <"+id+">")
	line(&b, "Auto-Submitted: auto-replied")
	line(&b, "MIME-Version: 1.0")
	line(&b, `Content-Type: multipart/report; report-type=delivery-status;`)
	line(&b, "\tboundary=\""+boundary+"\"")

	// The enclosing entity declares the 8bit data it contains (RFC 2045 §6.4).
	if eight {
		line(&b, "Content-Transfer-Encoding: 8bit")
	}

	line(&b, "")
	line(&b, "This is a MIME-encapsulated message.")
	line(&b, "")

	var human bytes.Buffer

	humanPart(&human, r)
	textPart(&b, boundary, human.Bytes())

	line(&b, "--"+boundary)
	line(&b, "Content-Type: message/delivery-status")
	line(&b, "")
	statusPart(&b, r)

	if ret.content != nil {
		returnPart(&b, boundary, ret.ctype, ret.content, eight, encode)
	}

	line(&b, "--"+boundary+"--")

	return Built{Content: b.Bytes(), EightBit: eight, MessageID: id, UTF8: utf8To}, nil
}

// defaultSubject is the subject without a template. A failure leads it
// even next to a success.
func defaultSubject(rcs []Recipient) string {
	switch {
	case slices.ContainsFunc(rcs, undelivered):
		return "Undelivered Mail Returned to Sender"
	case slices.ContainsFunc(rcs, unconfirmed):
		return "Delivery Not Confirmed"
	case slices.ContainsFunc(rcs, func(rc Recipient) bool { return rc.Action == ActionDelayed }):
		return "Delayed Mail (still being retried)"
	}

	return "Delivery Status Notification"
}

// returnedPart is what the third part returns and as which type.
type returnedPart struct {
	content []byte
	ctype   string
	global  bool // the returned header section has non-ASCII octets
}

// returned chooses the third part: the whole message or its header
// section, as the RFC 6533 §4.2, §4.3 global types when its header
// section has non-ASCII octets.
func returned(r Report) returnedPart {
	switch {
	case r.Original != nil:
		hdr := r.OriginalHeader
		if hdr == nil {
			hdr, _, _ = bytes.Cut(r.Original, []byte("\r\n\r\n"))
		}

		if !ascii(hdr) {
			return returnedPart{r.Original, "message/global", true}
		}

		return returnedPart{r.Original, "message/rfc822", false}
	case r.Headers != nil:
		if !ascii(r.Headers) {
			return returnedPart{r.Headers, "message/global-headers", true}
		}

		return returnedPart{r.Headers, "text/rfc822-headers", false}
	}

	return returnedPart{}
}

// returnPart writes the third part: the returned header section or the
// whole original message (RFC 3464 §2, RFC 6522 §3). A message that does
// not end in a line break keeps its last line: the CRLF before the
// delimiter belongs to the delimiter.
func returnPart(b *bytes.Buffer, boundary, ctype string, p []byte, eight, encode bool) {
	line(b, "--"+boundary)
	line(b, "Content-Type: "+ctype)

	if encode {
		line(b, "Content-Transfer-Encoding: base64")
		line(b, "")
		base64Lines(b, crlf(p))

		return
	}

	if eight {
		line(b, "Content-Transfer-Encoding: 8bit")
	}

	line(b, "")

	b.Write(crlf(p))
	line(b, "") // the CRLF the next delimiter takes (RFC 2046 §5.1.1)
}

// humanPart writes one paragraph per recipient with its own result
// (ARCHITECTURE "Optional templates": never other recipients').
func humanPart(b *bytes.Buffer, r Report) {
	line(b, "This is the mail system at host "+r.Hostname+".")
	line(b, "")

	used := 0

	for _, rc := range r.Recipients {
		// A template paragraph replaces the default text of a failed or
		// delayed recipient (M3.5 WP-5b).
		if lines, ok := r.paragraph(rc, reasonText(rc), &used); ok {
			for _, l := range lines {
				line(b, l)
			}

			line(b, "")

			continue
		}

		switch {
		case unconfirmed(rc):
			// A possible handoff is not called undelivered.
			line(b, "Delivery of your message to <"+rc.Final+"> could not be confirmed.")
		case rc.Action == ActionFailed:
			line(b, "Your message to <"+rc.Final+"> could not be delivered.")
		case rc.Action == ActionDelayed:
			line(b, "Delivery of your message to <"+rc.Final+"> has been delayed.")
		case rc.Action == ActionExpanded:
			// The targets are never named (RFC 3464 §2.3.3; M3.5 WP-3c).
			line(b, "Your message to <"+rc.Final+"> was delivered to that address and forwarded to more than one recipient ("+Status(rc)+").")
		case rc.Action == ActionRelayed:
			// A relay is no delivery: the next system sends no further
			// notification (RFC 3461 §6.2.1).
			line(b, "Your message to <"+rc.Final+"> was relayed to a system that does not send delivery notifications ("+Status(rc)+").")
		default:
			line(b, "Your message to <"+rc.Final+"> was "+string(rc.Action)+" ("+Status(rc)+").")
		}

		if rc.Action == ActionDelayed || rc.Action == ActionFailed {
			line(b, "Reason: "+reasonText(rc)+" ("+Status(rc)+")")
		}

		if rc.Action == ActionDelayed {
			line(b, "No action is required on your part; delivery attempts will continue.")
		}

		line(b, "")
	}

	// A template author places {queue_id} in the paragraph; the default
	// footer would repeat it.
	if used == 0 {
		line(b, "Reference: "+r.QueueID)
	}
}

// unconfirmed reports a possible handoff that was never confirmed: it is
// failed, but not called undelivered.
func unconfirmed(rc Recipient) bool {
	return rc.Action == ActionFailed && (rc.Reason == "handoff.uncertain" || rc.Unconfirmed)
}

// undelivered reports a definite failure.
func undelivered(rc Recipient) bool {
	return rc.Action == ActionFailed && !unconfirmed(rc)
}

// reasonText words a failed or delayed recipient's cause. Only a peer's
// temporary reply or a known local cause explains a delay.
func reasonText(rc Recipient) string {
	if rc.Action == ActionDelayed {
		return delayReason(rc)
	}

	if rc.Unconfirmed && rc.Reason != "handoff.uncertain" {
		// A refusal of a retry may answer a duplicate (finding F1).
		return "an earlier attempt may have delivered the message; a later attempt ended with: " + Explain(rc.Reason, rc.Code)
	}

	return Explain(rc.Reason, rc.Code)
}

// statusPart writes the per-message and per-recipient fields
// (RFC 3464 §2.2, §2.3) in the grammar's order, extension fields last:
// the DKIM2 daemon refuses a report in another order (M3.5 WP-7c4a).
func statusPart(b *bytes.Buffer, r Report) {
	if r.EnvID != "" {
		line(b, "Original-Envelope-Id: "+r.EnvID)
	}

	line(b, "Reporting-MTA: dns; "+r.Hostname)
	line(b, "Arrival-Date: "+r.Arrival.Format(time.RFC1123Z))

	if r.Hold != "" {
		line(b, "Future-Release-Request: "+r.Hold)
	}

	line(b, "X-SwitchPost-Queue-ID: "+r.QueueID)

	for _, rc := range r.Recipients {
		line(b, "")

		if rc.ORCPT != "" {
			line(b, "Original-Recipient: "+rc.ORCPT)
		}

		line(b, "Final-Recipient: "+finalRecipient(rc.Final))
		line(b, "Action: "+string(rc.Action))
		line(b, "Status: "+Status(rc))

		diagnostic(b, rc)

		if rc.Action == ActionDelayed && !rc.RetryUntil.IsZero() {
			line(b, "Will-Retry-Until: "+rc.RetryUntil.Format(time.RFC1123Z))
		}
	}

	line(b, "")
}

// diagnostic writes who said what. A delay names only a temporary reply, a failure
// only a negative one: a possible handoff's 250 is no diagnostic of a failure, and
// neither is what this system decided itself.
func diagnostic(b *bytes.Buffer, rc Recipient) {
	switch {
	case rc.Local, rc.Code < 200, rc.Code > 599, rc.Action == ActionDelayed && rc.Code/100 != 4, rc.Action == ActionFailed && rc.Code < 400:
		return
	}

	d := fmt.Sprintf("smtp; %d", rc.Code)
	if rc.Enhanced != "" && (rc.Action != ActionDelayed || strings.HasPrefix(rc.Enhanced, "4.")) {
		d += " " + rc.Enhanced
	}

	if remoteName(rc.RemoteMTA) {
		line(b, "Remote-MTA: dns; "+rc.RemoteMTA)
	}

	line(b, "Diagnostic-Code: "+d)
}

// remoteName accepts a host name for Remote-MTA.
func remoteName(v string) bool {
	return v != "" && len(v) <= 255 && strings.Trim(strings.ToLower(v), "abcdefghijklmnopqrstuvwxyz0123456789.-_") == ""
}

// finalRecipient is the Final-Recipient value: rfc822 for an ASCII
// address, else the utf-8 type in utf-8-addr-xtext, which a
// message/delivery-status must use (RFC 6533 §3).
func finalRecipient(a string) string {
	if ascii([]byte(a)) {
		return "rfc822; " + a
	}

	return "utf-8; " + queuewire.AddrXtext(a)
}

// base64Lines writes p in base64, 76 characters a line (RFC 2045 §6.8),
// and a final CRLF for the next delimiter.
func base64Lines(b *bytes.Buffer, p []byte) {
	s := base64.StdEncoding.EncodeToString(p)
	for len(s) > 76 {
		line(b, s[:76])
		s = s[76:]
	}

	line(b, s)
}

// Status is the RFC 3463 status of a block: the deciding enhanced code,
// or one derived from the reason and the reply class.
func Status(rc Recipient) string {
	// A delay is always class 4, whatever the last reply was.
	if rc.Action == ActionDelayed && !strings.HasPrefix(rc.Enhanced, "4.") {
		return "4.0.0"
	}

	// A recipient ended locally after temporary failures fails with
	// delivery time expired; the last reply stays in Diagnostic-Code
	// (docs/status.md, RFC 3463 X.4.7, M3.5 WP-6a).
	// A local end fails with delivery time expired; any other failure
	// with a stored reply outside class 5 is 5.0.0.
	if rc.Action == ActionFailed {
		switch {
		case rc.Reason == "expired" || rc.Reason == "attempts.exhausted" || rc.Reason == "handoff.uncertain":
			return "5.4.7"
		case validEnhanced(rc.Enhanced) && !strings.HasPrefix(rc.Enhanced, "5."):
			return "5.0.0"
		}
	}

	if validEnhanced(rc.Enhanced) {
		return rc.Enhanced
	}

	class := "5"

	switch {
	case rc.Action == ActionDelayed, rc.Code >= 400 && rc.Code < 500:
		class = "4"
	case rc.Action == ActionDelivered, rc.Action == ActionRelayed, rc.Action == ActionExpanded:
		return "2.0.0"
	}

	return class + ".0.0"
}

// explanations word the fixed reason keys (exact key first, then its
// first segment); peer text never appears.
var explanations = map[string]string{
	"expired":         "the message could not be delivered before its lifetime ended",
	"attempts":        "the message could not be delivered within the permitted number of attempts",
	"handoff":         "the message may have been delivered, but the destination never confirmed it",
	"hook.discarded":  "the message was discarded by local policy",
	"lua.deferred":    "delivery was deferred by local policy",
	"hook_discarded":  "the message was discarded by local policy",
	"recipient":       "the recipient was removed by local policy",
	"route.unknown":   "no route to the destination is configured",
	"route.lookup":    "the route to the destination could not be determined",
	"client.address":  "the address cannot be used for delivery",
	"client":          "the message could not be sent to the destination",
	"content.size":    "the message is too large for the destination",
	"dkim2.too_large": "the message is too large to be signed for delivery",
	"dkim2":           "the message could not be signed for delivery",
	"dns.nxdomain":    "the destination domain does not exist",
	"dns.no_domain":   "the destination domain does not exist",
	"dns.null_mx":     "the destination domain accepts no mail",
	"dns.nomx":        "the destination domain accepts no mail",
	"smtp.auth":       "the relay server did not accept the service login",
	"smtp.rcpt":       "the destination server refused the recipient",
	"smtp.mail":       "the destination server refused the sender",
	"smtp.data":       "the destination server refused the message",
	"smtp.content":    "the destination server refused the message",
	"smtp.final":      "the destination server refused the message",
	"smtp":            "the destination server did not accept the message",
	"connect":         "the destination server could not be reached",
	"dns":             "the destination could not be resolved",
	"mx":              "the destination server could not be reached",
	"tls":             "a required secure connection could not be established",
	"dane":            "a required secure connection could not be established",
	"sts":             "a required secure connection could not be established",
	"requiretls":      "the message requires a secure path the destination does not offer",
	"hook":            "the message was stopped by local policy",
	"route":           "no usable route to the destination is configured",
}

// Explain words a reason key; an unknown key falls back to the reply
// class.
func Explain(reason string, code int) string {
	if e, ok := explained(reason); ok {
		return e
	}

	if code >= 500 && code < 600 {
		return "the destination server rejected the message"
	}

	if code >= 400 && code < 500 {
		return "the destination server deferred the message"
	}

	return "delivery failed"
}

// delayReason words the cause of a delay: a known cause or a peer's
// temporary reply, otherwise a neutral line.
func delayReason(rc Recipient) string {
	temporary := rc.Code == 0 || rc.Code/100 == 4
	if e, ok := explained(rc.Reason); ok && temporary {
		return "so far, " + e
	}

	if rc.Code/100 == 4 {
		return "the destination server deferred the message"
	}

	return "delivery has not succeeded yet"
}

// explained looks up the explanation of a reason key or of its first
// segment.
func explained(reason string) (string, bool) {
	if e, ok := explanations[reason]; ok {
		return e, true
	}

	if k, _, ok := strings.Cut(reason, "."); ok {
		if e, ok := explanations[k]; ok {
			return e, true
		}
	}

	return "", false
}

func validReport(r Report) bool {
	if !hostname(r.Hostname) || r.To == "" || !address(r.To, 320) || !header(r.QueueID, 64) || !text(r.EnvID, 100) || len(r.Recipients) == 0 {
		return false
	}

	for _, rc := range r.Recipients {
		if rc.Final == "" || !address(rc.Final, 320) || !text(rc.ORCPT, queuewire.MaxReportORCPT) || !header(rc.Reason, 64) {
			return false
		}

		switch rc.Action {
		case ActionFailed, ActionDelayed, ActionDelivered, ActionRelayed, ActionExpanded:
		default:
			return false
		}
	}

	return true
}

// decoded returns r with ENVID and the ORCPT addresses decoded from
// xtext, as the report carries them (RFC 3461 §6.3(a), (d)); false when one is not xtext.
func decoded(r Report) (Report, bool) {
	if r.EnvID != "" {
		d, ok := queuewire.DecodeXtext(r.EnvID)
		if !ok {
			return r, false
		}

		r.EnvID = d
	}

	r.Recipients = slices.Clone(r.Recipients)

	for i, rc := range r.Recipients {
		if rc.ORCPT == "" {
			continue
		}

		// Admission accepts only an ORCPT a report can carry; a value an
		// older build accepted that it cannot leaves the field out rather
		// than fail the whole report or name another address.
		o, ok := queuewire.ReportORCPT(rc.ORCPT)
		if !ok {
			o = ""
		}

		r.Recipients[i].ORCPT = o
	}

	return r, true
}

// text reports a decoded ENVID or ORCPT: printable ASCII and spaces,
// angle brackets included; ENVID holds at most 100
// decoded octets.
func text(v string, limit int) bool {
	if len(v) > limit {
		return false
	}

	for i := range len(v) {
		if c := v[i]; c < 0x20 || c > 0x7e {
			return false
		}
	}

	return true
}

// header reports printable ASCII without CR, LF or angle brackets.
func header(v string, limit int) bool {
	if len(v) > limit {
		return false
	}

	for i := range len(v) {
		if c := v[i]; c < 0x21 || c > 0x7e || c == '<' || c == '>' {
			return false
		}
	}

	return true
}

// address is a header-safe address: printable ASCII without angle
// brackets, or valid UTF-8 without controls and spaces for an SMTPUTF8
// message (RFC 6531 §3.3).
func address(v string, limit int) bool {
	if ascii([]byte(v)) {
		return header(v, limit)
	}

	if len(v) > limit || !utf8.ValidString(v) {
		return false
	}

	for _, c := range v {
		if c <= 0x20 || (c >= 0x7f && c < 0xa0) || c == '<' || c == '>' {
			return false
		}
	}

	return true
}

func hostname(v string) bool {
	return v != "" && header(v, 253) && !strings.ContainsAny(v, "@;\"")
}

func validEnhanced(v string) bool {
	p := strings.Split(v, ".")
	if len(p) != 3 || (p[0] != "2" && p[0] != "4" && p[0] != "5") {
		return false
	}

	for _, s := range p[1:] {
		if s == "" || len(s) > 3 || strings.Trim(s, "0123456789") != "" {
			return false
		}
	}

	return true
}

func ascii(p []byte) bool {
	for _, c := range p {
		if c > 0x7e {
			return false
		}
	}

	return true
}

// crlf normalises bare LF to CRLF, so the returned header section keeps
// the message's line form.
func crlf(p []byte) []byte {
	// Content without a bare LF is used as it is: a full return is not
	// copied.
	if bytes.Count(p, []byte("\n")) == bytes.Count(p, []byte("\r\n")) {
		return p
	}

	var out bytes.Buffer

	for i, c := range p {
		if c == '\n' && (i == 0 || p[i-1] != '\r') {
			out.WriteByte('\r')
		}

		out.WriteByte(c)
	}

	return out.Bytes()
}

func line(b *bytes.Buffer, s string) {
	b.WriteString(s)
	b.WriteString("\r\n")
}

// randRead is the token source; a variable for the tests.
var randRead = rand.Read

// tokens draws the MIME boundary and the Message-ID.
func tokens(r Report) (boundary, id string, err error) {
	var p [16]byte
	if _, err := randRead(p[:]); err != nil {
		return "", "", err
	}

	h := hex.EncodeToString(p[:])

	return "=_" + h, r.Now.UTC().Format("20060102150405") + "." + h[:16] + "@" + r.Hostname, nil
}
