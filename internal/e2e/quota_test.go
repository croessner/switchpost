//go:build e2e && unix

package e2e

import (
	"strings"
	"testing"
)

// TestAdmissionQuota: with a client-IP quota of two messages a minute
// the third message from the same client is deferred with 451 4.7.0
// after DATA and is not published; the session stays usable; a message
// with more recipients than an hour allows is refused with 550 5.7.1 (M3.4
// WP-8b, ARCHITECTURE "Sliding-window rate limits for inbound mail and
// submission").
func TestAdmissionQuota(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		top := "smtpd.rate_limits:\n  by-client:\n    smtpd.key: client_ip\n    smtpd.windows:\n      - smtpd.window: 1m\n        smtpd.max_messages: 2\n      - smtpd.window: 1h\n        smtpd.max_final_recipients: 3\n"

		return top + strings.Replace(cfg, "    smtpd.limits:", "    smtpd.rate_limits_ref: [by-client]\n    smtpd.limits:", 1)
	})

	c := e.dial()

	for range 2 {
		expect(t, send(t, c, "sender@example.org", []string{"user@example.test"}, message), "250 2.0.0 Queued as ")
	}

	expect(t, send(t, c, "sender@example.org", []string{"user@example.test"}, message), "451 4.7.0 ")
	expect(t, c.cmd("NOOP"), "250")

	// More final recipients than the limit allows at all: refused for
	// good after the durable abort.
	expect(t, send(t, c, "sender@example.org", []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test"}, message), "550 5.7.1 ")

	if got := e.lmtp.wait(t, 2); len(got) != 2 {
		t.Fatalf("deliveries %d", len(got))
	}
}
