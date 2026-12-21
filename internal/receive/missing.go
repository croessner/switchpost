package receive

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// addMissing adds a Date and a Message-ID field to the spooled message
// of a listener with smtpd.add_missing_headers when the message has
// none, at the end of the header section, like Postfix
// always_add_missing_headers (RFC 6409 §8.2, §8.3; RFC 5322 §3.6). It
// runs before the end-of-message stage, so filters and signers see and
// may sign the fields; existing fields are kept. It reports whether it
// added one.
func (s *session) addMissing(sp *spool) (bool, smtp.Reply) {
	if !s.addMissingHeaders {
		return false, smtp.Reply{}
	}

	if sp == nil {
		return false, replyDataDefer
	}

	fields, bodyAt, err := parseHeader(sp.f, sp.n)
	if errors.Is(err, errHeaderTooLarge) {
		return false, replyHeaderTooBig
	} else if err != nil {
		return false, replyDataDefer
	}

	if !headerEnded(sp, bodyAt) {
		// A line that is no field ends the header without the empty
		// line; adding fields would insert one and turn that line into
		// body, hiding what stripBcc must refuse. The message stays as
		// received.
		return false, smtp.Reply{}
	}

	added := missingFields(fields, time.Now(), s.p.Hostname)
	if len(added) == 0 {
		return false, smtp.Reply{}
	}

	if err := sp.applyEdits([]milterEdits{{filter: "add_missing_headers", replace: true, header: append(fields, added...)}}); err != nil {
		s.logger().Warn("adding missing header fields failed", "error", err)

		return false, replyDataDefer
	}

	return true, smtp.Reply{}
}

// missingFields are the Date and Message-ID fields fields lacks. The
// Message-ID is unique by a random part and names host, the instance
// host name.
func missingFields(fields []headerField, now time.Time, host string) []headerField {
	var hasDate, hasID bool

	for _, f := range fields {
		hasDate = hasDate || strings.EqualFold(f.name, "Date")
		hasID = hasID || strings.EqualFold(f.name, "Message-ID")
	}

	var out []headerField

	if !hasDate {
		out = append(out, headerField{name: "Date", raw: []byte("Date: " + now.Format(time.RFC1123Z) + "\r\n")})
	}

	if !hasID {
		var b [12]byte

		_, _ = rand.Read(b[:])
		id := "<" + now.UTC().Format("20060102150405") + "." + hex.EncodeToString(b[:]) + "@" + host + ">"
		out = append(out, headerField{name: "Message-ID", raw: []byte("Message-ID: " + id + "\r\n")})
	}

	return out
}
