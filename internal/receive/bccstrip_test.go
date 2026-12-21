package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
)

// bccMessage holds Bcc fields in several spellings, one folded, between
// other fields, and a "Bcc:" line in the body.
const bccMessage = "From: anna@example.test\r\nBcc: hidden@example.org\r\nTo: ben@example.org\r\n" +
	"bCC: second@example.org,\r\n third@example.org\r\nSubject: test\r\nResent-Bcc: resent@example.org\r\nBCC:\r\n\r\nBcc: in the body\r\n"

// TestRemoveBcc (RFC 8621 §7.5; M4.2 WP-1): a submission listener with
// smtpd.remove_bcc queues the copy without any Bcc field, continuation
// lines included, and keeps the body and the envelope as authorized; a
// listener without it keeps the fields. A PREPEND access action cannot
// add one back (M5).
func TestRemoveBcc(t *testing.T) {
	for _, remove := range []bool{true, false} {
		addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
			l := ic.Listeners["s587"]
			l.RemoveBcc = remove
			ic.Listeners["s587"] = l

			if ic.Maps == nil {
				ic.Maps = map[string]config.LookupMap{}
			}

			ic.Maps["pre"] = config.LookupMap{Type: "static", Entries: map[string][]string{"hidden@example.test": {"PREPEND Resent-Bcc: hidden@example.test"}}}
			ic.RcptRules = append([]config.RcptRule{{ID: "pre", Use: "access_map", MapRef: "pre"}}, ic.RcptRules...)
		})
		c := dial(t, addrs["s587"])
		c.ehlo()
		c.startTLS(ca, nil)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<hidden@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		got := c.cmd(bccMessage + ".")
		expect(t, got, "250 2.0.0 Queued as ")
		qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")

		b := readStored(t, st, qid)
		head, body, _ := strings.Cut(b, "\r\n\r\n")
		lower := strings.ToLower(head)

		if remove {
			if strings.Contains(lower, "bcc:") {
				t.Fatalf("blind copy field kept: %q", head)
			}

			// Everything below cleanup's Received field, byte for byte.
			if _, fields, _ := strings.Cut(head, "\r\nFrom: "); "From: "+fields != "From: anna@example.test\r\nTo: ben@example.org\r\nSubject: test" {
				t.Fatalf("header %q", head)
			}
		} else if strings.Count(lower, "bcc:") != 5 {
			t.Fatalf("fields removed without smtpd.remove_bcc: %q", head)
		}

		if body != "Bcc: in the body\r\n" {
			t.Fatalf("body %q", body)
		}

		if j, ok := st.Job(queue.QueueID(qid)); !ok || len(j.Rcpts) != 2 {
			t.Fatalf("envelope %+v", j.Rcpts)
		}
	}
}

// TestRemoveBccMalformedHeader: a line that is no field ends the
// header for SwitchPost, but a lenient reader may show a Bcc field below
// it, so the copy is refused.
func TestRemoveBccMalformedHeader(t *testing.T) {
	for _, add := range []bool{false, true} {
		removeBccMalformed(t, add)
	}
}

// removeBccMalformed runs TestRemoveBccMalformedHeader, with
// smtpd.add_missing_headers when add is set (M5): adding fields must not
// turn the line that is no field into the start of the body.
func removeBccMalformed(t *testing.T, add bool) {
	t.Helper()

	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		l.RemoveBcc, l.AddMissingHeaders = true, add
		ic.Listeners["s587"] = l
	})
	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

	for _, m := range []string{"From: anna@example.test\r\nthis is no field\r\nBcc: hidden@example.org\r\nSubject: x\r\n\r\nbody\r\n"} {
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")
		expect(t, c.cmd(m+"."), "554 5.6.0")
	}

	// All header, no body, and an empty header are well formed.
	for _, m := range []string{"Subject: x\r\nBcc: y@example.org\r\n", "\r\nbody\r\n"} {
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")
		expect(t, c.cmd(m+"."), "250 ")
	}

	if n := len(st.Candidates(10)); n != 2 {
		t.Fatalf("%d jobs", n)
	}
}

// TestRemoveBccHeaderTooLarge: a header section receive cannot parse is
// refused for good, never published with its Bcc fields.
func TestRemoveBccHeaderTooLarge(t *testing.T) {
	addrs, ca, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		l.RemoveBcc = true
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

	pad := "X-Pad: " + strings.Repeat("a", 900) + "\r\n"
	expect(t, c.cmd("Bcc: x@example.org\r\n"+strings.Repeat(pad, maxMilterHeader/len(pad)+2)+"\r\nbody\r\n."), "552 5.3.4")
}

// TestRemoveBccBegin: cleanup learns that the copy left receive without
// Bcc fields, so a before_queue change cannot add one back.
func TestRemoveBccBegin(t *testing.T) {
	s := &session{p: &Policy{}, removeBcc: true}
	if !s.beginFrame().NoBcc {
		t.Fatal("NoBcc not sent")
	}

	if s.removeBcc = false; s.beginFrame().NoBcc {
		t.Fatal("NoBcc without smtpd.remove_bcc")
	}
}
