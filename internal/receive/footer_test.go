package receive

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// TestFooter (M3.5 WP-6c2): the exact key beats the wildcard, the
// wildcard covers only eligible keys, the generic disclosure has no
// footer, soft bounce keeps the original key, and an unavailable value
// or a line over 512 octets drops the whole footer with a diagnostic.
func TestFooter(t *testing.T) {
	now = func() time.Time { return time.Date(2026, 12, 20, 9, 30, 0, 0, time.FixedZone("x", 3600)) }

	t.Cleanup(func() { now = time.Now })

	var b bytes.Buffer

	s := testSession("reason", false, nil)
	s.p.Hostname = "mx.example.net"
	s.p.Rules = &rules{log: slog.New(slog.NewTextHandler(&b, nil))}
	s.p.Footers = map[string]string{"*": "Reference {session_id}", keyUnknown: "Contact {server_name} with reference {session_id}", "rcpt.denied": "At {timestamp_utc}"}
	to := smtp.RcptTo{Path: smtp.Path{Local: "anna", Domain: "example.org"}}

	for _, tc := range []struct {
		name string
		rp   smtp.Reply
		want string
	}{
		{"exact", replyUnknownRecipient, "550 5.1.1 No such mailbox - Contact mx.example.net with reference S1"},
		{"wildcard", replyRelayDenied, "550 5.7.1 Relaying denied - Reference S1"},
		{"lookup", replyLookup, "451 4.3.0 Recipient lookup unavailable - Reference S1"},
		{"timestamp", replyRcptDenied, "550 5.7.1 Recipient address rejected - At 2026-12-20T08:30:00Z"},
		{"not eligible", replyTooMany, "452 4.5.3 Too many recipients"},
	} {
		if got := wire(s.rcptReply(tc.rp, to)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}

	// Soft bounce keeps the key: the softened reply carries its footer.
	s.p.SoftBounce = true
	if got := wire(s.rcptReply(replyUnknownRecipient, to)); got != "450 4.0.0 No such mailbox - Contact mx.example.net with reference S1" {
		t.Errorf("soft: %q", got)
	}

	if got := wire(s.finish(phaseMail, replySenderDenied)); got != "451 4.7.0 Sender address not permitted - Reference S1" {
		t.Errorf("soft mail: %q", got)
	}

	// The same 421 is connect.deferred and hello.deferred.
	s.p.Footers = map[string]string{"hello.deferred": "H", "connect.deferred": "C"}
	if got := wire(s.finish(phaseHelo, replyConnectDefer)); !strings.HasSuffix(got, "connection - H") {
		t.Errorf("hello: %q", got)
	}

	if got := wire(s.finish(phaseConnect, replyConnectDefer)); !strings.HasSuffix(got, "connection - C") {
		t.Errorf("connect: %q", got)
	}

	// An empty or unsafe value drops the footer.
	s.p.Footers = map[string]string{"*": "At {server_name}"}
	for _, host := range []string{"", "mx\x7f.example"} {
		s.p.Hostname = host
		if got := wire(s.finish(phaseData, replyDataDenied)); got != "451 4.7.0 Transaction refused" {
			t.Errorf("host %q: %q", host, got)
		}
	}

	// No queue ID for a refusal: the footer is dropped, not the wildcard
	// tried.
	b.Reset()

	s.p.Footers = map[string]string{"*": "Reference {session_id}", "data.denied": "Queue {queue_id}"}
	if got := wire(s.finish(phaseData, replyDataDenied)); got != "451 4.7.0 Transaction refused" {
		t.Errorf("queue_id: %q", got)
	}

	if l := b.String(); !strings.Contains(l, "reject footer omitted") || !strings.Contains(l, "key=data.denied") || !strings.Contains(l, "queue_id") || strings.Contains(l, "Queue ") {
		t.Errorf("diagnostic: %s", l)
	}
}

// TestFooterGeneric: the generic disclosure sends one reply per class,
// whatever the footers say.
func TestFooterGeneric(t *testing.T) {
	to := smtp.RcptTo{Path: smtp.Path{Local: "anna", Domain: "example.org"}}

	// generic: one reply per class whatever the footers say.
	for _, soft := range []bool{false, true} {
		g := testSession("generic", soft, nil)
		g.p.Footers = map[string]string{"*": "Reference {session_id}", keyUnknown: "Contact us"}

		want := "550 5.0.0 Recipient unavailable"
		if soft {
			want = "450 4.0.0 Recipient unavailable"
		}

		if got := wire(g.rcptReply(replyUnknownRecipient, to)); got != want {
			t.Errorf("generic soft=%v: %q", soft, got)
		}
	}
}

// TestFooterDisconnect: a stage's disconnect at
// connect or hello equals the deferral but carries no footer; the mark
// holds for one reply only.
func TestFooterDisconnect(t *testing.T) {
	s := testSession("reason", false, nil)
	s.p.Footers = map[string]string{"*": "W"}

	for _, phase := range []string{phaseConnect, phaseHelo} {
		s.noFooterFor(stageResult{action: "disconnect"})

		if got := s.finish(phase, replyDisconnect); !sameReply(got, replyDisconnect) {
			t.Errorf("%s disconnect: %q", phase, got.Lines)
		}

		s.noFooterFor(stageResult{action: "defer"})

		if got := s.finish(phase, replyConnectDefer); sameReply(got, replyConnectDefer) {
			t.Errorf("%s defer without footer", phase)
		}
	}
}

// TestFooterLength: a footer that brings the line to 512 octets with CRLF
// is sent; one octet more drops it.
func TestFooterLength(t *testing.T) {
	var b bytes.Buffer

	s := testSession("reason", false, nil)
	s.p.Rules = &rules{log: slog.New(slog.NewTextHandler(&b, nil))}
	base := replyRcptDenied.Lines[0] + " - "
	n := maxReplyLine - smtp.RenderedLen(replyRcptDenied.Enhanced, base, true)

	s.p.Footers = map[string]string{"rcpt.denied": strings.Repeat("f", n)}
	got := s.footer(phaseRcpt, "rcpt.denied", replyRcptDenied)

	if smtp.RenderedLen(got.Enhanced, got.Lines[0], true) != maxReplyLine || !strings.HasSuffix(got.Lines[0], "f") {
		t.Errorf("512: %q", got.Lines[0])
	}

	s.p.Footers["rcpt.denied"] += "f"
	if got := s.footer(phaseRcpt, "rcpt.denied", replyRcptDenied); !sameReply(got, replyRcptDenied) {
		t.Errorf("513: %q", got.Lines[0])
	}

	if !strings.Contains(b.String(), "line too long") {
		t.Errorf("diagnostic: %s", b.String())
	}

	// A HELO session sends no enhanced code, so the same footer fits
	// there with room for the code's octets, and no more.
	s.verb = "HELO"
	s.p.Footers["rcpt.denied"] = strings.Repeat("f", maxReplyLine-smtp.RenderedLen(smtp.EnhancedCode{}, base, true))

	if got := s.footer(phaseRcpt, "rcpt.denied", replyRcptDenied); smtp.RenderedLen(smtp.EnhancedCode{}, got.Lines[0], true) != maxReplyLine {
		t.Errorf("plain 512: %q", got.Lines[0])
	}

	s.p.Footers["rcpt.denied"] += "f"
	if got := s.footer(phaseRcpt, "rcpt.denied", replyRcptDenied); !sameReply(got, replyRcptDenied) {
		t.Errorf("plain 513: %q", got.Lines[0])
	}

	// A hello reply is plain even in an EHLO session.
	s.verb = "EHLO"
	s.p.Footers = map[string]string{"hello.denied": strings.Repeat("h", maxReplyLine-smtp.RenderedLen(smtp.EnhancedCode{}, replyHeloDenied.Lines[0]+" - ", true))}

	if got := s.footer(phaseHelo, "hello.denied", replyHeloDenied); sameReply(got, replyHeloDenied) {
		t.Error("plain hello 512 dropped")
	}

	// The constant itself never changes.
	if replyRcptDenied.Lines[0] != "Recipient address rejected" {
		t.Fatal("footer wrote into the catalog reply")
	}
}

// TestFooterHeaderKey: a Lua header rule's refusal
// shares the message reply but keeps header.denied or header.deferred
// for the footer, once.
func TestFooterHeaderKey(t *testing.T) {
	s := testSession("reason", false, nil)
	s.p.Footers = map[string]string{"header.denied": "HD", "header.deferred": "HF", "message.denied": "MD", "message.deferred": "MF"}
	lua := &headerRule{ext: &extEntry{}}

	for _, action := range []string{"reject", "defer"} {
		rp, key := headerReply(lua, action)
		s.refusalKey = key

		want := map[string]string{"reject": "HD", "defer": "HF"}[action]
		if got := wire(s.finish(phaseMessage, rp)); !strings.HasSuffix(got, " - "+want) {
			t.Errorf("%s: %q", action, got)
		}

		if got := wire(s.finish(phaseMessage, rp)); strings.HasSuffix(got, " - "+want) {
			t.Errorf("%s: key reused: %q", action, got)
		}
	}

	for _, action := range []string{"reject", "defer"} {
		rp, key := headerReply(&headerRule{}, action)
		if want := map[string]string{"reject": "header.denied", "defer": "header.deferred"}[action]; key != want || catalogKey(phaseMessage, rp) != want {
			t.Errorf("sender rule %s: %q %q", action, key, catalogKey(phaseMessage, rp))
		}
	}
}

// TestFooterSession: footers over SMTP with pipelined RCPTs, and none on
// a success or a capacity reply.
func TestFooterSession(t *testing.T) {
	addrs, _, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"dir": {Type: "static", Entries: map[string][]string{"anna@example.test": {"u-anna"}}}}
		ic.InboundDomains[0].RecipientsMap = "dir"
		ic.UnknownRecipientReply = "reason"
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "rcpt.unknown", Text: "Ask {server_name}"}, {ReplyKey: "*", Text: "Reference {session_id}"}}
	})

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<sender@example.net>"), "250 ")

	if _, err := c.c.Write([]byte("RCPT TO:<carla@example.test>\r\nRCPT TO:<x@foreign.example>\r\n")); err != nil {
		t.Fatal(err)
	}

	expect(t, c.reply(), "550 5.1.1 No such mailbox - Ask ")
	expect(t, c.reply(), "550 5.7.1 Relaying denied - Reference ")

	if got := c.cmd("RCPT TO:<anna@example.test>"); strings.Contains(got, " - ") {
		t.Errorf("success with footer: %q", got)
	}
}
