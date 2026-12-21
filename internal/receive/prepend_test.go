package receive

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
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
	// A refused first recipient keeps the sender's field.
	expect(t, c.cmd("RCPT TO:<gone@example.test>"), "550 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")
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

// TestPrependLimit: one transaction keeps at most maxPrepends fields
// and maxPrependBytes of their encoding; a listener that removes blind
// copies drops Bcc fields, and a refused command's fields are forgotten.
func TestPrependLimit(t *testing.T) {
	var logs strings.Builder

	p := &prependSet{log: slog.New(slog.NewTextHandler(&logs, nil))}

	for i := range maxPrepends + 3 {
		p.stage([]string{fmt.Sprintf("X-N: %d", i)})
		p.commit()
	}

	if len(p.list()) != maxPrepends || !strings.Contains(logs.String(), "limit reached") {
		t.Errorf("%d fields", len(p.list()))
	}

	// A quote encodes as two octets in JSON.
	p = &prependSet{log: p.log}
	wide := "X-W: " + strings.Repeat(`"`, 990)

	for i := range 20 {
		p.stage([]string{wide + strconv.Itoa(i)})
	}

	p.commit()

	if n := len(p.list()); n != 16 || p.size > maxPrependBytes {
		t.Errorf("%d wide fields, %d octets", n, p.size)
	}

	p = &prependSet{log: p.log, noBcc: true}
	p.stage([]string{"bcc: x@example.test", "Resent-BCC: y@example.test", "X-A: v"})
	p.commit()
	p.stage([]string{"X-Refused: v"})
	p.discard()
	p.commit()

	if got := p.list(); len(got) != 1 || got[0] != "X-A: v" {
		t.Errorf("fields %q", got)
	}

	var none *prependSet

	none.stage([]string{"X-A: v"})
	none.commit()
	none.discard()

	if none.list() != nil {
		t.Error("nil set holds fields")
	}
}

// TestPrependRefusedAlias: an alias whose expansion RCPT then refuses
// adds nothing, though its rule list passed.
func TestPrependRefusedAlias(t *testing.T) {
	addr, st := aliasPipeline(t, map[string][]string{
		"wide@example.test": {"user@example.test", "anna@example.test", "admin@example.test"},
	}, func(ic *config.Instance) {
		ic.MaxFinalRecipient = 2
		ic.Maps["racc"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"wide@example.test": {"PREPEND X-Wide: yes"}, "user@example.test": {"PREPEND X-User: yes"},
		}}
		ic.RcptRules = []config.RcptRule{{ID: "acct", Use: "access_map", MapRef: "racc"}}
	})

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<wide@example.test>"), "452 4.5.3")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	if b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as ")); strings.Contains(b, "X-Wide") || !strings.Contains(b, "X-User: yes") {
		t.Errorf("header:\n%s", b[:strings.Index(b, "\r\n\r\n")])
	}
}

// TestPrependFrame: with PREPEND fields every recipient batch goes in
// its own frame, so the fields never share Begin with a full batch; the
// most field octets still reach the queue.
func TestPrependFrame(t *testing.T) {
	batches := [][]cleanupwire.Recipient{{{Original: "a@example.test"}}, {{Original: "b@example.test"}}}

	if sep, in := splitBegin(cleanupwire.Begin{Prepend: []string{"X-A: b"}}, batches); len(sep) != 2 || in != nil {
		t.Errorf("with fields: %d separate, %d in Begin", len(sep), len(in))
	}

	if sep, in := splitBegin(cleanupwire.Begin{}, batches); len(sep) != 1 || len(in) != 1 || in[0].Original != "b@example.test" {
		t.Errorf("without fields: %d separate, %d in Begin", len(sep), len(in))
	}

	// A quote encodes as two octets: sixteen such fields fill the budget.
	var fields []string
	for i := range 16 {
		fields = append(fields, "PREPEND X-W"+strconv.Itoa(i)+": "+strings.Repeat(`"`, 990))
	}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{}

		for i, f := range fields {
			id := "s" + strconv.Itoa(i)
			ic.Maps[id] = config.LookupMap{Type: "static", Entries: map[string][]string{"sender@example.org": {f}}}
			ic.MailFromRules = append(ic.MailFromRules, config.MailFromRule{ID: id, Use: "access_map", MapRef: id})
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

	for i := range cleanupwire.MaxRecipientsPerFrame {
		expect(t, c.cmd("RCPT TO:<"+strings.Repeat("r", 60)+strconv.Itoa(i)+"@example.test>"), "250 ")
	}

	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	if n := strings.Count(b, "\r\nX-W"); n < 15 || n > 16 {
		t.Errorf("%d fields", n)
	}
}

// TestCrowdedBegin (M6.1): srsmail routes and return bindings, like
// PREPEND fields, send every recipient batch in its own frame, and the
// largest such Begin fits a control frame on its own.
func TestCrowdedBegin(t *testing.T) {
	if crowded(cleanupwire.Begin{}) {
		t.Fatal("plain Begin crowded")
	}

	b := cleanupwire.Begin{Deadline: time.Now()}

	for i := range queuewire.MaxSRSRoutes {
		r := fmt.Sprintf("%s%02d", strings.Repeat("r", 62), i)
		b.ReturnRoutes = append(b.ReturnRoutes, r)
		b.ForwardRoutes = append(b.ForwardRoutes, r)
		b.ReturnBindings = append(b.ReturnBindings, "route="+r+" "+strings.Repeat("x", queuewire.MaxBinding-len(r)-7))
	}

	for name, edit := range map[string]func(*cleanupwire.Begin){
		"return routes":   func(c *cleanupwire.Begin) { c.ReturnRoutes = b.ReturnRoutes },
		"forward routes":  func(c *cleanupwire.Begin) { c.ForwardRoutes = b.ForwardRoutes },
		"return bindings": func(c *cleanupwire.Begin) { c.ReturnBindings = b.ReturnBindings },
		"prepend":         func(c *cleanupwire.Begin) { c.Prepend = []string{"X-A: b"} },
	} {
		var c cleanupwire.Begin
		if edit(&c); !crowded(c) {
			t.Errorf("%s: not crowded", name)
		}

		if sep, in := splitBegin(c, [][]cleanupwire.Recipient{{{Original: "a@example.test"}}}); len(sep) != 1 || in != nil {
			t.Errorf("%s: a batch in Begin", name)
		}
	}

	raw, err := json.Marshal(b)
	if err != nil || len(raw) > ipc.MaxControl {
		t.Fatalf("largest srsmail Begin %d bytes: %v", len(raw), err)
	}
}
