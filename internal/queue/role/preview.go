package role

import (
	"errors"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

// PreviewReport renders the report of kind failure, delay or success that the
// instance would send about a synthetic message (M16.1; ARCHITECTURE "Optional
// templates for failures and delays"): two recipients, so that a paragraph that
// repeats shows, and nothing read from a queue.
func PreviewReport(ic config.Instance, templates map[string]config.DSNTemplate, kind string) ([]byte, error) {
	now := time.Now().UTC()

	rcs, ok := map[string][]dsn.Recipient{
		"failure": {
			{Final: "unknown@example.org", ORCPT: "rfc822;unknown@example.org", Action: dsn.ActionFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
			{Final: "late@example.net", Action: dsn.ActionFailed, Code: 451, Enhanced: "4.4.1", Reason: "expired"},
		},
		"delay": {
			{Final: "busy@example.org", Action: dsn.ActionDelayed, Code: 452, Enhanced: "4.2.2", Reason: "smtp.rcpt", RetryUntil: now.Add(ic.Retry.MaxAge.Std())},
			{Final: "away@example.net", Action: dsn.ActionDelayed, Reason: "connect.timeout", RetryUntil: now.Add(ic.Retry.MaxAge.Std())},
		},
		"success": {
			{Final: "one@example.org", Action: dsn.ActionDelivered, Code: 250, Enhanced: "2.0.0", Reason: "lmtp.final"},
			{Final: "two@example.net", Action: dsn.ActionRelayed, Code: 250, Enhanced: "2.0.0", Reason: "smtp.final"},
		},
	}[kind]
	if !ok {
		return nil, errors.New("a report is of kind failure, delay or success")
	}

	b, err := dsn.Build(dsn.Report{
		Hostname: ic.Hostname, To: "sender@example.com", QueueID: "0123456789abcdef0123456789abcdef", Arrival: now.Add(-time.Hour), Now: now,
		Recipients: rcs, Template: template(ic.TemplateRef, templates),
		Headers: []byte("From: sender@example.com\r\nTo: unknown@example.org\r\nSubject: Synthetic message\r\n"),
	})

	return b.Content, err
}
