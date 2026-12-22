//go:build unix

package receive

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
)

// TestTransactionLimits (M10.3): the recipient past the domain's share
// waits for the next transaction while another domain is still served, the
// target of Postmaster is the instance's own, and structure past a limit is
// refused at the end of DATA.
func TestTransactionLimits(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "other.test", Route: "mailbox"})
		ic.PostmasterTarget = "ops@example.test"
		l := &ic.Limits
		l.MaxPerDomain = 2
		l.MaxHeaderBytes, l.MaxHeaderFields, l.MaxMIMEDepth, l.MaxMIMEParts, l.MaxMIMEBoundary = 1<<20, 10, 2, 100, 70
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")

	for range 2 { // the count ends with the transaction
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<one@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<two@EXAMPLE.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<three@example.test>"), "452 4.5.3")
		expect(t, c.cmd("RCPT TO:<one@other.test>"), "250 ")
		expect(t, c.cmd("RSET"), "250 ")
	}

	for body, want := range map[string]string{
		strings.Repeat("X: y\r\n", 11) + "\r\nhi":                                    "552 5.3.4",
		strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 3) + "X: y\r\n\r\nhi": "554 5.6.0",
	} {
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<one@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354 ")
		expect(t, c.cmd(body+"\r\n."), want)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Postmaster>"), "250 ")
	expect(t, c.cmd("DATA"), "354 ")

	got := c.cmd("X: y\r\n\r\nhi\r\n.")
	expect(t, got, "250 2.0.0 Queued as ")

	j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if !ok || len(j.Env.Recipients) != 1 || j.Env.Recipients[0].Effective != "ops@example.test" {
		t.Errorf("Postmaster went to %+v", j.Env.Recipients)
	}
}

// TestHandshakeLimit (M10.3): while the only slot is in use STARTTLS waits
// with 454 and an implicit TLS connection is closed; the slot is free again
// after a handshake, a failed one and a client that left.
func TestHandshakeLimit(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		tlsListeners(ic)
		ic.MaxHandshakes = 1
		ic.Timeouts.Handshake = config.Duration(2 * time.Second)
	}, profiles)

	free := func() {
		t.Helper()

		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			c := dial(t, addrs["mx"])
			expect(t, c.cmd("EHLO client.example.test"), "250 ")

			if r := c.cmd("STARTTLS"); strings.HasPrefix(r, "220") {
				c.upgrade(ca, nil)
				expect(t, c.cmd("EHLO client.example.test"), "250 ")

				_ = c.c.Close()

				return
			} else if !strings.HasPrefix(r, "454 4.7.0") || time.Now().After(deadline) {
				t.Fatalf("the slot is not free: %q", r)
			}

			_ = c.c.Close()
		}
	}

	hold := dial(t, addrs["mx"])
	expect(t, hold.cmd("EHLO client.example.test"), "250 ")
	expect(t, hold.cmd("STARTTLS"), "220 ")

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("STARTTLS"), "454 4.7.0")

	if conn, err := tls.Dial("tcp", addrs["implicit"], &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12}); err == nil {
		_ = conn.Close()

		t.Fatal("implicit TLS completed without a slot")
	}

	// The holder leaves without a handshake.
	_ = hold.c.Close()

	free()

	// A handshake that never comes ends at smtpd.tls_handshake.
	stall, err := net.Dial("tcp", addrs["implicit"])
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = stall.Close() }()

	time.Sleep(100 * time.Millisecond)
	expect(t, c.cmd("STARTTLS"), "454 4.7.0")
	free()
	free()
}

// TestExtensionCeiling (M10.3): EHLO names no more than smtpd.extensions,
// and a parameter of an extension left out is refused.
func TestExtensionCeiling(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) { ic.Extensions = []string{"SIZE", "ENHANCEDSTATUSCODES", "8BITMIME"} }, nil)

	c := dial(t, addrs["mx"])

	if _, err := c.c.Write([]byte("EHLO client.example.test\r\n")); err != nil {
		t.Fatal(err)
	}

	r := ""

	for last := false; !last; {
		line, err := c.r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}

		r, last = r+line, line[3] == ' '
	}

	for _, x := range []string{"PIPELINING", "SMTPUTF8", "DSN", "LIMITS", "REQUIRETLS"} {
		if strings.Contains(r, x) {
			t.Errorf("%s offered: %q", x, r)
		}
	}

	if !strings.Contains(r, "SIZE") || !strings.Contains(r, "8BITMIME") {
		t.Errorf("ceiling not used: %q", r)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org> SMTPUTF8"), "555 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> BODY=8BITMIME"), "250 ")
}

// TestListBudget (M10.3): the external calls of one list share its time,
// also at MAIL and at the end of the headers.
func TestListBudget(t *testing.T) {
	r := &rules{stageTime: time.Minute}
	ctx := r.withBudget(t.Context(), "mail_from")

	if a, b := r.budgetOf(ctx, "mail_from"), r.budgetOf(ctx, "mail_from"); a != b {
		t.Error("each call has its own time")
	}

	// A lookup that hangs ends with the list and defers, also behind
	// another that used most of the time.
	short := &rules{stageTime: 300 * time.Millisecond, log: slog.New(slog.DiscardHandler)}
	short.mailRules = []mailRule{{id: "a", mode: "observe", use: "access_map", access: hangingMap{}}, {id: "b", mode: "enforce", use: "sender_login", logins: hangingMap{}}}
	start := time.Now()

	if rp := short.mail(t.Context(), sessionFacts{account: "a1", prepend: &prependSet{log: short.log}}, "a@example.org", nil); rp.Code != 451 {
		t.Errorf("hanging lookups: %+v", rp)
	}

	if took := time.Since(start); took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("the list took %s", took)
	}

	if a, b := r.budgetOf(t.Context(), "relay"), r.budgetOf(t.Context(), "relay"); a == b {
		t.Error("calls outside a list share a budget")
	}
}

// TestStageTimeouts (M10.3): the end of the message has its own limit, and
// rules built without timeouts keep the built-in one.
func TestStageTimeouts(t *testing.T) {
	r := &rules{stageTime: time.Second, messageTime: 2 * time.Second}
	if r.limit("rcpt") != time.Second || r.limit("end_of_message") != 2*time.Second || (&rules{}).limit("rcpt") != stageBudget {
		t.Error("wrong stage limit")
	}
}

type hangingMap struct{}

func (hangingMap) Lookup(ctx context.Context, _ string) lookup.Result {
	<-ctx.Done()

	return lookup.Result{Kind: lookup.Timeout}
}
