package dsn

import (
	"bytes"
	"fmt"
	"time"
)

// HoldNotice is the digest about an instance's hold area for its postmaster
// (M13.1). It carries counts only, never an address or a queue ID.
type HoldNotice struct {
	Hostname, Instance, To string
	Messages, Bytes        int64
	// MaxMessages and MaxBytes are the limits of the area; zero is none.
	MaxMessages, MaxBytes int64
	// Oldest is the age of the longest hold.
	Oldest time.Duration
	// Critical marks an area nearly full.
	Critical bool
	Now      time.Time
}

// BuildHoldNotice builds the digest, a plain text message.
func BuildHoldNotice(n HoldNotice) (Built, error) {
	if !hostname(n.Hostname) || n.To == "" || !header(n.To, 320) || !header(n.Instance, 255) {
		return Built{}, ErrInvalid
	}

	_, id, err := tokens(Report{Hostname: n.Hostname, Now: n.Now})
	if err != nil {
		return Built{}, err
	}

	of := func(limit int64) string {
		if limit <= 0 {
			return ""
		}

		return fmt.Sprintf(" of %d", limit)
	}

	subject := "Mail on hold"
	if n.Critical {
		subject = "Hold area nearly full"
	}

	var b bytes.Buffer

	line(&b, "From: Mail Delivery System <MAILER-DAEMON@"+n.Hostname+">")
	line(&b, "To: <"+n.To+">")
	line(&b, "Subject: "+subject)
	line(&b, "Date: "+n.Now.Format(time.RFC1123Z))
	line(&b, "Message-ID: <"+id+">")
	line(&b, "Auto-Submitted: auto-generated")
	line(&b, "MIME-Version: 1.0")
	line(&b, "Content-Type: text/plain; charset=us-ascii")
	line(&b, "")
	line(&b, "This is the mail system at host "+n.Hostname+".")
	line(&b, "")
	line(&b, "Instance: "+n.Instance)
	line(&b, fmt.Sprintf("Messages on hold: %d%s", n.Messages, of(n.MaxMessages)))
	line(&b, fmt.Sprintf("Octets on hold: %d%s", n.Bytes, of(n.MaxBytes)))
	line(&b, "Longest hold: "+n.Oldest.Truncate(time.Minute).String())
	line(&b, "")
	line(&b, "Nothing is released, returned or deleted by itself. While the area is full,")
	line(&b, "further mail to be held is refused temporarily. List it with")
	line(&b, "\"switchpost-queue admin list --held true\" on the mail host.")

	return Built{Content: b.Bytes()}, nil
}
