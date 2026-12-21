package receive

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestAccessPrepend (Postfix access(5) PREPEND): a PREPEND value of an
// enforced access rule adds its header field below the Received field and
// the list goes on; a recipient the list then refuses adds nothing, an
// observed rule only logs, and one field returned twice appears once.
func TestAccessPrepend(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"sacc": {Type: "static", Entries: map[string][]string{"sender@example.org": {"PREPEND X-Sender-ID: s-1"}}},
			"racc": {Type: "static", Entries: map[string][]string{
				"user@example.test": {"PREPEND X-Account: u-1"}, "other@example.test": {"PREPEND X-Account: u-1"},
				"gone@example.test": {"PREPEND X-Account: gone"},
			}},
			"wacc": {Type: "static", Entries: map[string][]string{"watch@example.test": {"PREPEND X-Watched: yes"}}},
			"deny": {Type: "static", Entries: map[string][]string{"gone@example.test": {"REJECT"}}},
		}
		ic.MailFromRules = []config.MailFromRule{{ID: "sid", Use: "access_map", MapRef: "sacc"}}
		ic.RcptRules = []config.RcptRule{
			{ID: "acct", Use: "access_map", MapRef: "racc"},
			{ID: "watch", Mode: "observe", Use: "access_map", MapRef: "wacc"},
			{ID: "deny", Use: "access_map", MapRef: "deny"},
		}
		ic.RcptDefault = "permit"
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<gone@example.test>"), "550 ")
	expect(t, c.cmd("RCPT TO:<watch@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	head := b[:strings.Index(b, "\r\n\r\n")]

	if i := strings.Index(head, "\r\nX-Sender-ID: s-1\r\nX-Account: u-1\r\n"); i < 0 || !strings.HasPrefix(head, "Received: ") || strings.Count(head, "X-Account") != 1 || strings.Contains(head, "X-Watched") || strings.Contains(head, "gone") {
		t.Errorf("header:\n%s", head)
	}

	// The next transaction starts without them.
	expect(t, c.cmd("MAIL FROM:<next@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<watch@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got = c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	if b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as ")); strings.Contains(b, "X-Account") || strings.Contains(b, "X-Sender-ID") {
		t.Errorf("second message carries the first one's fields")
	}
}

// TestPrependLimit: one transaction keeps at most maxPrepends fields.
func TestPrependLimit(t *testing.T) {
	var logs strings.Builder

	p := &prependSet{log: slog.New(slog.NewTextHandler(&logs, nil))}

	for i := range maxPrepends + 3 {
		p.add([]string{fmt.Sprintf("X-N: %d", i)})
	}

	if len(p.list()) != maxPrepends || !strings.Contains(logs.String(), "limit reached") {
		t.Errorf("%d fields", len(p.list()))
	}

	var none *prependSet

	none.add([]string{"X-A: v"})

	if none.list() != nil {
		t.Error("nil set holds fields")
	}
}
