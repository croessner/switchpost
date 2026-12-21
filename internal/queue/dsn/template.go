package dsn

import (
	"bytes"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// actionUnconfirmed selects no template text.
const actionUnconfirmed Action = "unconfirmed"

// maxRendered bounds a rendered subject or paragraph line; a longer
// line, or a rendered text with a control character, falls back to the
// default (ARCHITECTURE "Optional templates for failures and delays").
const maxRendered = 900

// maxTemplateText bounds the template paragraphs of one report; further
// recipients keep the shorter default text, so a template cannot grow a
// report beyond its publication budget.
const maxTemplateText = 16 << 10

// text returns the template text for a report or recipient action.
// An unconfirmed handoff has none: a failure text would call it
// undelivered.
func (r Report) text(a Action) Text {
	if r.Template == nil || a == actionUnconfirmed {
		return Text{}
	}

	switch a {
	case ActionFailed:
		return r.Template.Failure
	case ActionDelayed:
		return r.Template.Delay
	}

	return Text{}
}

// subject renders the template subject of the report's leading type
// (failure before delay), else def. It carries report-wide values only;
// non-ASCII text is encoded (RFC 2047).
func (r Report) subject(def string) string {
	lead := ActionDelivered

	switch {
	case slices.ContainsFunc(r.Recipients, undelivered):
		lead = ActionFailed
	case slices.ContainsFunc(r.Recipients, unconfirmed):
		// The default "Delivery Not Confirmed" leads over a delay.
		lead = actionUnconfirmed
	case slices.ContainsFunc(r.Recipients, func(rc Recipient) bool { return rc.Action == ActionDelayed }):
		lead = ActionDelayed
	}

	t := r.text(lead).Subject
	if t == "" {
		return def
	}

	s := strings.NewReplacer("{queue_id}", r.QueueID).Replace(t)
	if !renderable(s) || strings.Contains(s, "\n") {
		return def
	}

	if ascii([]byte(s)) {
		return s
	}

	// Encoded words are separated by spaces; each starts a folded line,
	// the first too, so no line with an encoded word exceeds 76
	// characters (RFC 2047 §2, RFC 5322 §2.2.3).
	return "\r\n " + strings.ReplaceAll(mime.QEncoding.Encode("utf-8", s), "?= =?", "?=\r\n =?")
}

// paragraph renders the template body for rc, or reports false to keep
// the default text.
func (r Report) paragraph(rc Recipient, reason string, used *int) ([]string, bool) {
	a := rc.Action
	if unconfirmed(rc) {
		a = actionUnconfirmed
	}

	t := r.text(a).Body
	if t == "" {
		return nil, false
	}

	s := strings.NewReplacer("{recipient}", rc.Final, "{reason}", reason, "{status_code}", Status(rc), "{queue_id}", r.QueueID).Replace(t)
	if !renderable(s) || *used+len(s) > maxTemplateText {
		return nil, false
	}

	*used += len(s)

	return strings.Split(s, "\n"), true
}

// renderable reports valid UTF-8 without control characters other than
// LF and without overlong lines.
func renderable(s string) bool {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(c rune) bool { return c != '\n' && unicode.IsControl(c) }) {
		return false
	}

	for l := range strings.SplitSeq(s, "\n") {
		if len(l) > maxRendered {
			return false
		}
	}

	return true
}

// textPart writes the human-readable part: us-ascii as it is, else UTF-8
// in quoted-printable, so the report needs no 8BITMIME for its text.
func textPart(b *bytes.Buffer, boundary string, p []byte) {
	line(b, "--"+boundary)

	if ascii(p) {
		line(b, "Content-Type: text/plain; charset=us-ascii")
		line(b, "")
		b.Write(p)
		line(b, "")

		return
	}

	line(b, "Content-Type: text/plain; charset=utf-8")
	line(b, "Content-Transfer-Encoding: quoted-printable")
	line(b, "")

	w := quotedprintable.NewWriter(b)
	_, _ = w.Write(p)
	_ = w.Close()

	line(b, "")
}
