package dsn

import (
	"bytes"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// Alert is the administrative alert for a generated report that could
// not be delivered, a double bounce (ARCHITECTURE "Administrative
// double-bounce alert"; M3.5 WP-4). It is no DSN and carries no part of
// the third party's message: only the queue IDs, the report's recipients
// and why each failed.
type Alert struct {
	// Hostname is the reporting MTA (core.hostname).
	Hostname string
	// To is the alert destination (dsn.double_bounce_recipient, else
	// core.postmaster).
	To string
	// QueueID is the failed report's queue ID, Original the queue ID of
	// the message it reported on.
	QueueID, Original string
	// Recipients are the report's failed recipients: Final, Code,
	// Enhanced and Reason are used.
	Recipients []Recipient
	// Now is the alert's date.
	Now time.Time
}

// BuildAlert renders a as a plain text message. A UTF-8 address is shown
// in utf-8-addr-xtext; another that is not printable ASCII is not shown.
func BuildAlert(a Alert) (Built, error) {
	if !hostname(a.Hostname) || a.To == "" || !header(a.To, 320) || !header(a.QueueID, 64) || !header(a.Original, 64) || len(a.Recipients) == 0 {
		return Built{}, ErrInvalid
	}

	_, id, err := tokens(Report{Hostname: a.Hostname, Now: a.Now})
	if err != nil {
		return Built{}, err
	}

	var b bytes.Buffer

	line(&b, "From: Mail Delivery System <MAILER-DAEMON@"+a.Hostname+">")
	line(&b, "To: <"+a.To+">")
	line(&b, "Subject: Undeliverable delivery status notification")
	line(&b, "Date: "+a.Now.Format(time.RFC1123Z))
	line(&b, "Message-ID: <"+id+">")
	line(&b, "Auto-Submitted: auto-generated")
	line(&b, "MIME-Version: 1.0")
	line(&b, "Content-Type: text/plain; charset=us-ascii")
	line(&b, "")
	line(&b, "This is the mail system at host "+a.Hostname+".")
	line(&b, "")
	line(&b, "A delivery status notification this system generated could not be delivered.")
	line(&b, "It is not retried and no further notification follows. The original message")
	line(&b, "is not attached.")
	line(&b, "")
	line(&b, "Report queue ID: "+a.QueueID)
	line(&b, "Original queue ID: "+a.Original)

	for _, rc := range a.Recipients {
		addr := "(not shown)"

		switch {
		case header(rc.Final, 320):
			addr = "<" + rc.Final + ">"
		case address(rc.Final, 320):
			// The alert stays ASCII: a UTF-8 address in RFC 6533
			// utf-8-addr-xtext (M3.6 WP-3c).
			addr = "<" + queuewire.AddrXtext(rc.Final) + ">"
		}

		rc.Action = ActionFailed

		line(&b, "")
		line(&b, "Report recipient: "+addr)
		line(&b, "Reason: "+Explain(rc.Reason, rc.Code)+" ("+Status(rc)+")")
	}

	return Built{Content: b.Bytes(), MessageID: id}, nil
}
