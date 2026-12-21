package smtp

import (
	"strings"
	"testing"
)

// TestClientLimits (RFC 9422 §4.2, §4.3, §3.7): the client sends at most
// RCPTMAX RCPT commands and RCPTDOMAINMAX domains per transaction; the
// rest are Limited, not sent, and temporary; invalid limits are ignored.
func TestClientLimits(t *testing.T) {
	ehlo := func(limits string) string {
		return "250-peer.test\r\n250-PIPELINING\r\n250-" + limits + "\r\n250 ENHANCEDSTATUSCODES\r\n"
	}

	for _, tc := range []struct {
		name, limits, want, sent string
		replies                  string
	}{
		{"rcptmax", "LIMITS RCPTMAX=2 MAILMAX=1", "accepted@final,accepted@final,temporary@rcpt",
			"RCPT TO:<b@y.test>\r\nRCPT TO:<c@y.test>\r\nDATA", "250 OK\r\n250 OK\r\n250 OK\r\n"},
		{"domains", "LIMITS RCPTDOMAINMAX=1", "accepted@final,temporary@rcpt,accepted@final",
			"RCPT TO:<b@y.test>\r\nRCPT TO:<d@Y.TEST>\r\nDATA", "250 OK\r\n250 OK\r\n250 OK\r\n"},
		{"invalid", "LIMITS RCPTMAX=0 RCPTDOMAINMAX=01 MAILMAX=1234567 RCPTMAX", "accepted@final,accepted@final,accepted@final",
			"RCPT TO:<b@y.test>\r\nRCPT TO:<c@z.test>\r\nRCPT TO:<d@Y.TEST>\r\nDATA", "250 OK\r\n250 OK\r\n250 OK\r\n250 OK\r\n"},
	} {
		env := envelope("a@x.test", "b@y.test", "c@z.test", "d@Y.TEST")
		if tc.name == "rcptmax" {
			env = envelope("a@x.test", "b@y.test", "c@y.test", "e@y.test")
		}

		res, c := send(t, clientConfig(), env, "Hi\r\n", Hooks{}, chunks(
			"220 peer.test ESMTP\r\n", ehlo(tc.limits), tc.replies, "354 go\r\n", "250 2.0.0 queued\r\n", "221 bye\r\n"))

		if got := outcomes(res); got != tc.want || res.Err != nil {
			t.Fatalf("%s: %s %v", tc.name, got, res.Err)
		}

		if !strings.Contains(c.out.String(), tc.sent) {
			t.Fatalf("%s: sent %q", tc.name, c.out.String())
		}

		for i, r := range res.Recipients {
			if r.Limited != (r.Outcome == OutcomeTemporary) || (r.Limited && (!r.Local || r.Reply.Code != 452)) {
				t.Fatalf("%s: recipient %d %+v", tc.name, i, r)
			}
		}
	}
}

// TestServerAdvertisesLimits: EHLO names the accepted recipient and DATA
// attempt limits, capped to six digits (RFC 9422 §4).
func TestServerAdvertisesLimits(t *testing.T) {
	for _, tc := range [][3]any{{100, 50, "LIMITS RCPTMAX=100 MAILMAX=50"}, {5000000, 0, "LIMITS RCPTMAX=999999 MAILMAX=1"}} {
		if got := limitsLine(tc[0].(int), tc[1].(int)); got != tc[2].(string) {
			t.Errorf("%v: %q", tc, got)
		}
	}
}

// TestClientLimitsRefusedSender: a permanent MAIL
// refusal decides the recipients LIMITS left out too; a temporary one
// leaves them limited.
func TestClientLimitsRefusedSender(t *testing.T) {
	for _, tc := range []struct{ mail, want string }{
		{"550 5.7.1 no", "permanent@mail,permanent@mail"},
		{"451 4.3.0 later", "temporary@mail,temporary@rcpt"},
	} {
		env := envelope("a@x.test", "b@y.test", "c@y.test")
		res, _ := send(t, clientConfig(), env, "Hi\r\n", Hooks{}, chunks(
			"220 peer.test ESMTP\r\n", "250-peer.test\r\n250-PIPELINING\r\n250 LIMITS RCPTMAX=1\r\n", tc.mail+"\r\n250 OK\r\n", "221 bye\r\n"))

		if got := outcomes(res); got != tc.want {
			t.Fatalf("%s: %s", tc.mail, got)
		}
	}
}
