package receive

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestAddMissingHeaders (M5, Postfix always_add_missing_headers; RFC
// 6409 §8.2, §8.3): a listener with smtpd.add_missing_headers adds a
// Date and a Message-ID field to a message without them, at the end of
// the header section, and keeps the fields a message has; a listener
// without it adds nothing.
func TestAddMissingHeaders(t *testing.T) {
	for _, tc := range []struct {
		add       bool
		msg       string
		date, mid int
	}{
		{true, "From: anna@example.test\r\nSubject: s\r\n\r\nbody\r\n", 1, 1},
		{true, "From: anna@example.test\r\nDATE: Mon, 1 Dec 2026 10:00:00 +0000\r\nMessage-Id: <a@b>\r\n\r\nbody\r\n", 1, 1},
		{true, "From: anna@example.test\r\nMessage-ID: <a@b>\r\n\r\nbody\r\n", 1, 1},
		{false, "From: anna@example.test\r\n\r\nbody\r\n", 0, 0},
	} {
		addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
			l := ic.Listeners["s587"]
			l.AddMissingHeaders = tc.add
			ic.Listeners["s587"] = l
		})
		c := dial(t, addrs["s587"])
		c.ehlo()
		c.startTLS(ca, nil)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		got := c.cmd(tc.msg + ".")
		expect(t, got, "250 2.0.0 Queued as ")

		b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
		head, body, _ := strings.Cut(b, "\r\n\r\n")
		lower := strings.ToLower(head)

		if strings.Count(lower, "\r\ndate: ") != tc.date || strings.Count(lower, "\r\nmessage-id: ") != tc.mid || body != "body\r\n" {
			t.Fatalf("add %v: %q", tc.add, b)
		}

		// The client's fields stay byte for byte; added ones follow them.
		client, _, _ := strings.Cut(tc.msg, "\r\n\r\n")
		if at := strings.Index(head, client); at < 0 || tc.date == 1 && !strings.Contains(tc.msg, "DATE") && strings.Index(lower, "\r\ndate: ") < at {
			t.Fatalf("client fields changed: %q", head)
		}
	}
}

// TestMissingFields: the fields have RFC 5322 syntax and a unique
// Message-ID naming the host.
func TestMissingFields(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 8, 7, 0, time.FixedZone("", 3600))
	a := missingFields(nil, now, "mx.example.test")
	b := missingFields(nil, now, "mx.example.test")

	if len(a) != 2 || string(a[0].raw) != "Date: Mon, 21 Dec 2026 09:08:07 +0100\r\n" {
		t.Fatalf("fields %q", a)
	}

	if !regexp.MustCompile(`^Message-ID: <20261221080807\.[0-9a-f]{24}@mx\.example\.test>\r\n$`).Match(a[1].raw) || string(a[1].raw) == string(b[1].raw) {
		t.Fatalf("message ids %q %q", a[1].raw, b[1].raw)
	}

	if got := missingFields([]headerField{{name: "date"}, {name: "MESSAGE-ID"}}, now, "h"); len(got) != 0 {
		t.Fatalf("existing fields: %q", got)
	}
}
