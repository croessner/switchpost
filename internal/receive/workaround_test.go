package receive

import (
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestClientWorkaround (RFC 5321 §3.3): after a login a client that sends a
// space before the path is refused by default and delivers with
// smtpd.client_workarounds whitespace-before-path.
func TestClientWorkaround(t *testing.T) {
	for _, on := range []bool{false, true} {
		addrs, ca, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
			if l := ic.Listeners["s587"]; on {
				l.ClientWorkarounds = []string{"whitespace-before-path"}
				ic.Listeners["s587"] = l
			}
		})
		c := dial(t, addrs["s587"])
		c.ehlo()
		c.startTLS(ca, nil)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

		if !on {
			expect(t, c.cmd("MAIL FROM: <anna@example.test>"), "501 5.1.7 ")

			continue
		}

		expect(t, c.cmd("MAIL FROM: <anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO: <user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")
		expect(t, c.cmd(bccMessage+"."), "250 2.0.0 Queued as ")
	}
}
