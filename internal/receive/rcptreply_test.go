package receive

import (
	"bytes"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// TestRcptReply (M3.5 WP-6c): the unknown-mailbox and relay replies for
// every disposition, soft bounce setting and disclosure mode
// (ARCHITECTURE "Rejection policy by reason", "Disclosure to the
// submitting peer").
func TestRcptReply(t *testing.T) {
	to := smtp.RcptTo{Path: smtp.Path{Local: "anna", Domain: "example.org"}}

	for _, tc := range []struct {
		mode, disposition string
		soft              bool
		want              string
	}{
		{"", "", false, "550 5.0.0 Recipient unavailable"},
		{"generic", "", false, "550 5.0.0 Recipient unavailable"},
		{"generic", "temporary", false, "450 4.0.0 Recipient unavailable"},
		{"generic", "", true, "450 4.0.0 Recipient unavailable"},
		{"reason", "", false, "550 5.1.1 No such mailbox"},
		{"reason", "permanent", false, "550 5.1.1 No such mailbox"},
		{"reason", "temporary", false, "450 4.0.0 No such mailbox"},
		// Soft bounce wins over a permanent override.
		{"reason", "permanent", true, "450 4.0.0 No such mailbox"},
		{"address", "", false, "550 5.1.1 No such mailbox <anna@example.org>"},
		{"address", "temporary", false, "450 4.0.0 No such mailbox <anna@example.org>"},
	} {
		s := testSession(tc.mode, tc.soft, map[string]string{keyUnknown: tc.disposition})
		if tc.disposition == "" {
			s.p.Dispositions = nil
		}

		if got := wire(s.rcptReply(replyUnknownRecipient, to)); got != tc.want {
			t.Errorf("%s %s soft=%v: %q, want %q", tc.mode, tc.disposition, tc.soft, got, tc.want)
		}
	}

	for _, tc := range []struct {
		disposition string
		soft        bool
		want        string
	}{
		{"", false, "550 5.7.1 Relaying denied"},
		{"temporary", false, "450 4.7.0 Relaying denied"},
		{"permanent", true, "450 4.7.0 Relaying denied"},
	} {
		s := testSession("generic", tc.soft, map[string]string{keyRelayDenied: tc.disposition})
		if tc.disposition == "" {
			s.p.Dispositions = nil
		}

		if got := wire(s.rcptReply(replyRelayDenied, to)); got != tc.want {
			t.Errorf("relay %s soft=%v: %q, want %q", tc.disposition, tc.soft, got, tc.want)
		}
	}

	// Other replies keep their code; a lookup failure stays temporary
	// whatever the policy says.
	s := testSession("reason", false, map[string]string{keyUnknown: "permanent"})
	if got := wire(s.rcptReply(replyLookup, to)); got != "451 4.3.0 Recipient lookup unavailable" {
		t.Errorf("lookup: %q", got)
	}

	if got := wire(s.rcptReply(replyRcptDenied, to)); got != "550 5.7.1 Recipient address rejected" {
		t.Errorf("denied: %q", got)
	}
}

// TestUnknownRecipientAddress: address mode names only a printable ASCII
// mailbox that fits the 512-octet line; otherwise the reason alone.
func TestUnknownRecipientAddress(t *testing.T) {
	s := testSession("address", false, nil)

	long := smtp.RcptTo{Path: smtp.Path{Local: strings.Repeat("a", 64), Domain: strings.Repeat("b", 470) + ".test"}}
	if got := wire(s.rcptReply(replyUnknownRecipient, long)); got != "550 5.1.1 No such mailbox" {
		t.Errorf("long: %q", got)
	}

	utf := smtp.RcptTo{Path: smtp.Path{Local: "jörg", Domain: "example.org"}}
	if got := wire(s.rcptReply(replyUnknownRecipient, utf)); got != "550 5.1.1 No such mailbox" {
		t.Errorf("non-ASCII: %q", got)
	}

	ctl := smtp.RcptTo{Path: smtp.Path{Local: "a\tb", Domain: "example.org"}}
	if got := wire(s.rcptReply(replyUnknownRecipient, ctl)); got != "550 5.1.1 No such mailbox" {
		t.Errorf("control: %q", got)
	}

	// At the boundary: a line of exactly 512 octets carries the address.
	text := "No such mailbox <"
	n := maxReplyLine - smtp.RenderedLen(smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, text+"@x.test>", true)
	fit := smtp.RcptTo{Path: smtp.Path{Local: strings.Repeat("c", n), Domain: "x.test"}}

	if got := wire(s.rcptReply(replyUnknownRecipient, fit)); !strings.HasSuffix(got, "@x.test>") || len(got)+2 != maxReplyLine {
		t.Errorf("512: %d %q", len(got)+2, got)
	}

	fit.Path.Local += "c"
	if got := wire(s.rcptReply(replyUnknownRecipient, fit)); got != "550 5.1.1 No such mailbox" {
		t.Errorf("513: %q", got)
	}

	// Without EHLO no enhanced code is sent, so the longer address fits.
	s.verb = "HELO"
	if got := wire(s.rcptReply(replyUnknownRecipient, fit)); !strings.HasSuffix(got, "@x.test>") {
		t.Errorf("plain: %q", got)
	}
}

func testSession(mode string, soft bool, d map[string]string) *session {
	return &session{p: &Policy{Disclosure: mode, SoftBounce: soft, Dispositions: d}, sid: "S1", verb: "EHLO"}
}

// wire renders a reply as one line without CRLF.
func wire(rp smtp.Reply) string {
	return strconv.Itoa(rp.Code) + " " + rp.Enhanced.String() + " " + strings.Join(rp.Lines, " ")
}

// TestRcptReplySession: the policy and the disclosure mode over SMTP,
// with two pipelined recipients and a canonical rewrite that the reply
// never shows.
func TestRcptReplySession(t *testing.T) {
	addrs, _, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", Entries: map[string][]string{"anna@example.test": {"u-anna"}}},
			"rw":  {Type: "static", Entries: map[string][]string{"old@example.test": {"gone@example.test"}}},
		}
		ic.InboundDomains[0].RecipientsMap = "dir"
		ic.UnknownRecipientReply = "address"
		ic.RejectPolicy = []config.RejectPolicy{{ReplyKey: "rcpt.unknown", Disposition: "temporary"}, {ReplyKey: "rcpt.relay_denied", Disposition: "temporary"}}
		ic.CanonicalClasses, ic.CanonicalRcptMap = []string{"envelope_recipient"}, "rw"
	})

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<sender@example.net>"), "250 ")

	if _, err := c.c.Write([]byte("RCPT TO:<carla@example.test>\r\nRCPT TO:<dora@example.test>\r\n")); err != nil {
		t.Fatal(err)
	}

	expect(t, c.reply(), "450 4.0.0 No such mailbox <carla@example.test>")
	expect(t, c.reply(), "450 4.0.0 No such mailbox <dora@example.test>")
	expect(t, c.cmd("RCPT TO:<old@example.test>"), "450 4.0.0 No such mailbox <old@example.test>")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "450 4.7.0 Relaying denied")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
}

// TestRcptDecisionLog: the decision log keeps the
// original and the effective codes and the steps between, never the
// address.
func TestRcptDecisionLog(t *testing.T) {
	var b bytes.Buffer

	s := testSession("address", true, nil)
	s.p.Rules = &rules{log: slog.New(slog.NewTextHandler(&b, nil))}
	_ = s.rcptReply(replyUnknownRecipient, smtp.RcptTo{Path: smtp.Path{Local: "anna", Domain: "example.org"}})

	l := b.String()
	for _, want := range []string{"key=rcpt.unknown", "original_code=550", "original_enhanced=5.1.1", `original_text="No such mailbox"`,
		"disposition=permanent", "source=catalog", "soft_bounce=true", "disclosure=address", "code=450", "enhanced=4.0.0"} {
		if !strings.Contains(l, want) {
			t.Errorf("log lacks %s: %s", want, l)
		}
	}

	if strings.Contains(l, "anna") {
		t.Errorf("log names the address: %s", l)
	}
}

// TestUnknownReasonMatrix (docs/status.md "Acceptance tests"): a peer never learns
// which of the four reasons applied, in no disclosure mode, hard and soft.
func TestUnknownReasonMatrix(t *testing.T) {
	to := smtp.RcptTo{Path: smtp.Path{Local: "anna", Domain: "example.org"}}

	for _, mode := range []string{"generic", "reason", "address"} {
		for _, soft := range []bool{false, true} {
			seen := map[string]bool{}

			for _, k := range unknownKeys {
				rp := testSession(mode, soft, nil).rcptReply(k.reply, to)
				seen[wire(rp)] = true

				if want := map[bool]int{false: 550, true: 450}[soft]; rp.Code != want || rp.Enhanced.Class != want/100 {
					t.Errorf("%s soft=%v %s: %q", mode, soft, k.key, wire(rp))
				}

				if shown := strings.Contains(wire(rp), "anna@example.org"); shown != (mode == "address") {
					t.Errorf("%s soft=%v %s: %q", mode, soft, k.key, wire(rp))
				}
			}

			if len(seen) != 1 {
				t.Errorf("%s soft=%v: the kind of address shows: %v", mode, soft, seen)
			}
		}
	}
}
