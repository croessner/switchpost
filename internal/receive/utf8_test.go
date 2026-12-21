package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
)

// TestSMTPUTF8 (RFC 6531, M3.6 WP-3b): receive offers SMTPUTF8; a UTF-8
// sender and recipients are accepted with the parameter, a U-label domain
// meets the configured A-label, and the queue records the parameter, the
// UTF-8 header and the RFC 6531 §4.3 with keyword. Without the parameter
// a UTF-8 path is refused.
func TestSMTPUTF8(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "xn--bcher-kva.test", Route: "mailbox"})
	}, nil)

	c := dial(t, addrs["mx"])
	if got := c.ehlo(); !strings.Contains(got, "250-SMTPUTF8\r\n") && !strings.Contains(got, "250 SMTPUTF8\r\n") {
		t.Fatalf("EHLO %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<j\u00f6rg@example.org>"), "553 5.6.7")
	expect(t, c.cmd("MAIL FROM:<j\u00f6rg@example.org> SMTPUTF8"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@B\u00dcCHER.test> ORCPT=utf-8;\u00fcser@b\u00fccher.test"), "250 ")
	expect(t, c.cmd("RCPT TO:<p\u00e4@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@unknown.test>"), "5")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd("Subject: Gr\u00fc\u00dfe\r\n\r\nsynthetic body\r\n.")
	expect(t, got, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")

	j, ok := st.Job(queue.QueueID(qid))
	if !ok || !j.Env.SMTPUTF8 || !j.Env.UTF8Header || j.Env.From != "j\u00f6rg@example.org" || len(j.Env.Recipients) != 2 {
		t.Fatalf("job %+v", j.Env)
	}

	// A native utf-8 ORCPT is stored in the ASCII form (RFC 6533 §3).
	if v := j.Env.Recipients[0].Via; len(v) == 0 || v[0].ORCPT != "utf-8;\\x{FC}ser@b\\x{FC}cher.test" {
		t.Fatalf("vias %+v", v)
	}

	if b := readStored(t, st, qid); !strings.Contains(strings.SplitN(b, "\r\n", 3)[1], "with UTF8SMTP id "+qid) {
		t.Fatalf("trace field %q", b)
	}

	// An ASCII message with the parameter keeps it, without a UTF-8
	// header: the Received field names two recipients, so no for clause.
	expect(t, c.cmd("MAIL FROM:<a@example.org> SMTPUTF8"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<postmaster@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got = c.cmd("Subject: plain\r\n\r\nbody\r\n.")
	expect(t, got, "250 2.0.0 Queued as ")

	if j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as "))); !ok || !j.Env.SMTPUTF8 || j.Env.UTF8Header {
		t.Fatalf("ASCII job %+v", j.Env)
	}

	expect(t, c.cmd("QUIT"), "221")
}
