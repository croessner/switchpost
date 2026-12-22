package receive

import (
	"errors"
	"strings"

	"github.com/croessner/switchpost/smtp"
)

// stripBcc removes every Bcc field, continuation lines included, from
// the spooled message of a listener with smtpd.remove_bcc, after the
// end-of-message stage and its Milter changes, and checks the result
// again: a copy that still holds one is not published (RFC 8621 §7.5;
// ARCHITECTURE "Confirmed decision on the JMAP envelope and Bcc"). The
// envelope stays as authorized; only the header changes.
func (s *session) stripBcc(sp *spool) smtp.Reply {
	if !s.removeBcc {
		return smtp.Reply{}
	}

	if sp == nil {
		return replyDataDefer
	}

	fields, bodyAt, err := parseHeader(sp.f, sp.n)
	if errors.Is(err, errHeaderTooLarge) {
		// The client chose the size; a retry would fail the same way.
		return replyHeaderTooBig
	} else if err != nil {
		return replyDataDefer
	}

	if !headerEnded(sp, bodyAt) {
		// A line that is no field ends the header for SwitchPost, but a
		// lenient reader may skip it and show a Bcc field below it, so
		// such a copy is refused.
		return replyMalformed
	}

	kept := make([]headerField, 0, len(fields))

	for _, f := range fields {
		if !isBcc(f.name) {
			kept = append(kept, f)
		}
	}

	if len(kept) < len(fields) {
		if err := sp.applyEdits([]milterEdits{{filter: "remove_bcc", replace: true, header: kept}}); err != nil {
			s.logger().Warn("bcc removal failed", "error", err)

			return replyDataDefer
		}
	}

	if fields, _, err = parseHeader(sp.f, sp.n); err != nil || hasBcc(fields) {
		return replyDataDefer
	}

	return smtp.Reply{}
}

// isBcc names Bcc and Resent-Bcc, which carries the same blind
// addresses for a resent message (RFC 5322 §3.6.6).
func isBcc(name string) bool {
	return strings.EqualFold(name, "Bcc") || strings.EqualFold(name, "Resent-Bcc")
}

// headerEnded reports a header section that ends with the empty line,
// or a message that is all header.
func headerEnded(sp *spool, bodyAt int64) bool {
	return bodyAt == sp.n || endsHeader(sp, bodyAt)
}

// endsHeader reports the empty line in front of bodyAt.
func endsHeader(sp *spool, bodyAt int64) bool {
	var b [4]byte

	if bodyAt == 2 {
		_, err := sp.f.ReadAt(b[:2], 0)

		return err == nil && string(b[:2]) == "\r\n"
	}

	if bodyAt < 4 {
		return false
	}

	_, err := sp.f.ReadAt(b[:], bodyAt-4)

	return err == nil && string(b[:]) == "\r\n\r\n"
}

func hasBcc(fields []headerField) bool {
	for _, f := range fields {
		if isBcc(f.name) {
			return true
		}
	}

	return false
}
