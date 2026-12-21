package dsn

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

var now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func sample() Report {
	return Report{
		Hostname: "mx.example.test", To: "a@example.org", QueueID: "Q1", Arrival: now.Add(-time.Hour), EnvID: "QQ+2B1",
		Recipients: []Recipient{
			{Final: "b@example.net", ORCPT: "rfc822;b@example.net", Action: ActionFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
			{Final: "c@example.net", Action: ActionFailed, Code: 451, Enhanced: "4.4.1", Reason: "expired"},
		},
		Headers: []byte("Subject: hi\r\nFrom: a@example.org\r\n\r\n"),
		Now:     now,
	}
}

// parsed is a report split into its header and parts.
type parsed struct {
	header mail.Header
	types  []string
	bodies [][]byte
}

// parse checks that content is multipart/report; report-type=
// delivery-status and splits it.
func parse(t *testing.T, content []byte) parsed {
	t.Helper()

	m, err := mail.ReadMessage(bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}

	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/report" || params["report-type"] != "delivery-status" {
		t.Fatalf("content type %q %v %v", mt, params, err)
	}

	p := parsed{header: m.Header}
	r := multipart.NewReader(m.Body, params["boundary"])

	for {
		part, err := r.NextPart()
		if err == io.EOF {
			return p
		}

		if err != nil {
			t.Fatal(err)
		}

		body, _ := io.ReadAll(part)
		p.types, p.bodies = append(p.types, part.Header.Get("Content-Type")), append(p.bodies, body)
	}
}

// TestBuild (M3.5 WP-2): a failure report is multipart/report with a
// human part, message/delivery-status and the returned headers
// (RFC 3464 §2, RFC 6522), addressed to the envelope sender.
func TestBuild(t *testing.T) {
	b, err := Build(sample())
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(bytes.ReplaceAll(b.Content, []byte("\r\n"), nil), []byte("\n")) || b.EightBit {
		t.Fatalf("bare LF or 8bit: %v", b.EightBit)
	}

	p := parse(t, b.Content)

	if p.header.Get("To") != "<a@example.org>" || p.header.Get("Auto-Submitted") != "auto-replied" || !strings.HasPrefix(p.header.Get("From"), "Mail Delivery System <MAILER-DAEMON@mx.example.test>") {
		t.Errorf("headers %v", p.header)
	}

	if strings.Join(p.types, "|") != "text/plain; charset=us-ascii|message/delivery-status|text/rfc822-headers" {
		t.Fatalf("parts %q", p.types)
	}

	human := string(p.bodies[0])
	if !strings.Contains(human, "<b@example.net> could not be delivered") || !strings.Contains(human, "(5.1.1)") || !strings.Contains(human, "Reference: Q1") {
		t.Errorf("human part %q", human)
	}

	checkStatus(t, p.bodies[1])

	if string(p.bodies[2]) != "Subject: hi\r\nFrom: a@example.org\r\n\r\n" {
		t.Errorf("returned headers %q", p.bodies[2])
	}
}

// checkStatus checks the message/delivery-status fields of sample().
func checkStatus(t *testing.T, body []byte) {
	t.Helper()

	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(body)))

	msg, err := tp.ReadMIMEHeader()
	if err != nil || msg.Get("Reporting-MTA") != "dns; mx.example.test" || msg.Get("Original-Envelope-Id") != "QQ+1" || msg.Get("Arrival-Date") == "" {
		t.Fatalf("per-message fields %v %v", msg, err)
	}

	r1, err := tp.ReadMIMEHeader()
	if err != nil || r1.Get("Original-Recipient") != "rfc822;b@example.net" || r1.Get("Final-Recipient") != "rfc822; b@example.net" ||
		r1.Get("Action") != "failed" || r1.Get("Status") != "5.1.1" || r1.Get("Diagnostic-Code") != "smtp; 550 5.1.1" {
		t.Errorf("recipient 1 %v %v", r1, err)
	}

	r2, _ := tp.ReadMIMEHeader()
	if r2.Get("Original-Recipient") != "" || r2.Get("Status") != "5.4.7" || r2.Get("Diagnostic-Code") != "smtp; 451 4.4.1" || r2.Get("Final-Recipient") != "rfc822; c@example.net" {
		t.Errorf("recipient 2 %v", r2)
	}
}

// TestBuildRefuses: values that could inject header lines or name no
// recipient are refused, not rendered.
func TestBuildRefuses(t *testing.T) {
	for name, mod := range map[string]func(*Report){
		"crlf in To":       func(r *Report) { r.To = "a@x\r\nBcc: y@z" },
		"no recipients":    func(r *Report) { r.Recipients = nil },
		"angle in final":   func(r *Report) { r.Recipients[0].Final = "b>@x" },
		"unknown action":   func(r *Report) { r.Recipients[0].Action = "bounced" },
		"lf in envid":      func(r *Report) { r.EnvID = "a\nb" },
		"empty hostname":   func(r *Report) { r.Hostname = "" },
		"cr in final":      func(r *Report) { r.Recipients[0].Final = "a\rb@x" },
		"empty final addr": func(r *Report) { r.Recipients[1].Final = "" },
	} {
		r := sample()
		mod(&r)

		if _, err := Build(r); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

// TestStatus derives the status when no enhanced code was stored.
func TestStatus(t *testing.T) {
	for _, c := range []struct {
		rc   Recipient
		want string
	}{
		{Recipient{Action: ActionFailed, Code: 550}, "5.0.0"},
		{Recipient{Action: ActionFailed, Reason: "expired"}, "5.4.7"},
		// A local end after temporary failures fails with 5.4.7 whatever
		// the last reply was (M3.5 WP-6a).
		{Recipient{Action: ActionFailed, Code: 451, Reason: "expired"}, "5.4.7"},
		{Recipient{Action: ActionFailed, Code: 451, Enhanced: "4.4.1", Reason: "attempts.exhausted"}, "5.4.7"},
		{Recipient{Action: ActionDelayed, Code: 451, Enhanced: "4.4.1", Reason: "expired"}, "4.4.1"},
		// A possible handoff ended without a reply.
		{Recipient{Action: ActionFailed, Reason: "handoff.uncertain"}, "5.4.7"},
		{Recipient{Action: ActionFailed, Code: 451, Reason: "handoff.uncertain"}, "5.4.7"},
		// A peer's mismatched enhanced code is no expiry.
		{Recipient{Action: ActionFailed, Code: 550, Enhanced: "4.7.1", Reason: "smtp.rcpt"}, "5.0.0"},
		{Recipient{Action: ActionFailed, Code: 554, Enhanced: "2.0.0", Reason: "smtp.final"}, "5.0.0"},
		{Recipient{Action: ActionFailed, Enhanced: "5.7.1"}, "5.7.1"},
		{Recipient{Action: ActionFailed, Enhanced: "9.9"}, "5.0.0"},
		{Recipient{Action: ActionDelayed}, "4.0.0"},
		{Recipient{Action: ActionRelayed}, "2.0.0"},
	} {
		if got := Status(c.rc); got != c.want {
			t.Errorf("%+v: %s, want %s", c.rc, got, c.want)
		}
	}

	if Explain("smtp.rcpt", 550) != explanations["smtp.rcpt"] || Explain("dane.unusable", 0) != explanations["dane"] || Explain("x.y", 450) == "" {
		t.Error("explanations")
	}
}

// TestBuildEightBit (RFC 6533 §4, §4.5; M3.6 WP-3c): a UTF-8 header
// section is returned as message/global-headers, base64 encoded while the
// report itself is ASCII; an 8-bit body behind an ASCII header stays
// message/rfc822 in 8bit.
func TestBuildEightBit(t *testing.T) {
	r := sample()
	r.Headers = []byte("Subject: Grüße\n\n")

	b, err := Build(r)
	if err != nil || b.EightBit || b.UTF8 || !bytes.Contains(b.Content, []byte("Content-Type: message/global-headers\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ViamVjdDogR3LDvMOfZQ0KDQo=\r\n--")) {
		t.Errorf("UTF-8 headers: %v %v %q", b.EightBit, err, b.Content)
	}

	r.Headers, r.Original = nil, []byte("Subject: plain\r\n\r\nGrüße\r\n")

	b, err = Build(r)
	if err != nil || !b.EightBit || !bytes.Contains(b.Content, []byte("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n\r\nSubject: plain\r\n\r\nGrüße\r\n")) {
		t.Errorf("8-bit body: %v %v %q", b.EightBit, err, b.Content)
	}

	r.Original = []byte("Subject: Grüße\r\n\r\nbody\r\n")

	if b, _ := Build(r); !bytes.Contains(b.Content, []byte("Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n")) || b.EightBit || !ascii(b.Content) {
		t.Errorf("UTF-8 message: %q", b.Content)
	}

	// The whole message in an SMTPUTF8 report stays 8bit, and
	// message/global-headers never takes a charset (RFC 6533 §6.3).
	r.To = "j\u00f6rg@example.org"
	if b, _ := Build(r); !bytes.Contains(b.Content, []byte("Content-Type: message/global\r\nContent-Transfer-Encoding: 8bit\r\n\r\nSubject: Grüße\r\n")) {
		t.Errorf("UTF-8 message, UTF-8 sender: %q", b.Content)
	}

	// The queue's header boundary decides: a first line without a colon
	// ends the header section.
	r.To, r.Original, r.OriginalHeader = "a@example.org", []byte("Subject: a\r\nGrüße no colon\r\n"), []byte("Subject: a\r\n")
	if b, _ := Build(r); !bytes.Contains(b.Content, []byte("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n")) {
		t.Errorf("body line after the header: %q", b.Content)
	}

	r.OriginalHeader = nil

	r.To, r.Original, r.Headers = "a@example.org", nil, []byte("Subject: Grüße\r\n")
	if b, _ := Build(r); bytes.Contains(b.Content, []byte("message/global-headers;")) {
		t.Errorf("charset on global headers: %q", b.Content)
	}

	r.Headers = nil

	r.Original = nil

	if b, _ := Build(r); bytes.Contains(b.Content, []byte("text/rfc822-headers")) {
		t.Error("headers part without headers")
	}
}

// TestBuildUTF8 (RFC 6533 §3, §4; M3.6 WP-3c): a report to a UTF-8
// sender is an SMTPUTF8 message with a UTF-8 To field and 8bit global
// parts; a UTF-8 Final-Recipient uses the utf-8 type in xtext.
func TestBuildUTF8(t *testing.T) {
	r := sample()
	r.To = "j\u00f6rg@example.org"
	r.Recipients[0].Final = "\u00f6+x@example.net"
	r.Headers = []byte("Subject: Grüße\r\n")

	b, err := Build(r)
	if err != nil || !b.UTF8 || !b.EightBit {
		t.Fatalf("built %v %v %v", err, b.UTF8, b.EightBit)
	}

	for _, want := range []string{"To: <j\u00f6rg@example.org>\r\n", "Final-Recipient: utf-8; \\x{F6}\\x{2B}x@example.net\r\n",
		"Content-Type: message/global-headers\r\nContent-Transfer-Encoding: 8bit\r\n\r\nSubject: Grüße\r\n"} {
		if !bytes.Contains(b.Content, []byte(want)) {
			t.Errorf("missing %q in %q", want, b.Content)
		}
	}

	for _, bad := range []string{"a b@example.org", "a\u0085@example.org", "a<@example.org", "a\xff@example.org"} {
		r.To = bad
		if _, err := Build(r); err == nil {
			t.Errorf("To %q accepted", bad)
		}
	}
}

// TestBuildXtext: every ENVID
// and ORCPT the queue accepts renders, decoded from xtext.
func TestBuildXtext(t *testing.T) {
	envid := strings.Repeat("+2B", 99) + "+3D"
	if !queuewire.ValidDSN("", envid) {
		t.Fatal("the queue refuses the ENVID")
	}

	r := sample()
	r.EnvID = envid
	r.Recipients[0].ORCPT = "rfc822;a+2Bb<odd>@x.test"

	b, err := Build(r)
	if err != nil || !bytes.Contains(b.Content, []byte("Original-Envelope-Id: "+strings.Repeat("+", 99)+"=\r\n")) ||
		!bytes.Contains(b.Content, []byte("Original-Recipient: rfc822;a+b<odd>@x.test\r\n")) {
		t.Fatalf("%v\n%s", err, b.Content)
	}

	// A non-ASCII ORCPT address is written in RFC 6533 utf-8-addr-xtext.
	r.Recipients[0].ORCPT = "utf-8;a+C3+A4+2Bb@x.test"

	if b, err := Build(r); err != nil || !bytes.Contains(b.Content, []byte("Original-Recipient: utf-8;a\\x{E4}\\x{2B}b@x.test\r\n")) {
		t.Fatalf("non-ASCII ORCPT: %v\n%s", err, b.Content)
	}

	// The same address with the rfc822 type, written out too long, or
	// with a type that is no atom, is refused at admission; a value an older build stored leaves the field out and
	// the report still goes.
	for _, bad := range []string{"rfc822;a+C3+A4@x.test", "utf-8;" + strings.Repeat("\\", 170) + "+C3+A4@x.test", "rfc\r\n822;a@x.test", "r\xc3\xa4;a@x.test"} {
		r.Recipients[0].ORCPT = bad

		if b, err := Build(r); err != nil || bytes.Contains(b.Content, []byte("Original-Recipient:")) {
			t.Errorf("ORCPT %.30q: %v", bad, err)
		}
	}

	r.Recipients[0].ORCPT = "rfc822;a+2B09b@x.test"

	if b, err := Build(r); err != nil || !bytes.Contains(b.Content, []byte("Original-Recipient: rfc822;a+09b@x.test\r\n")) {
		t.Fatalf("encoded plus: %v", err)
	}

	for _, bad := range []string{envid + "+2B", "id+0D+0Ainjected", "a+2"} {
		r.EnvID = bad

		if _, err := Build(r); err == nil {
			t.Errorf("ENVID %q rendered", bad)
		}
	}
}

// TestBuildSuccess (M3.5 WP-3): a success report
// gives no failure reason and its own subject; a failure next to a
// success leads the subject.
func TestBuildSuccess(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{
		{Final: "b@example.net", Action: ActionDelivered, Code: 250, Reason: "smtp.final"},
		{Final: "c@example.net", Action: ActionRelayed, Code: 250, Reason: "smtp.final"},
	}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)
	human := string(p.bodies[0])

	if p.header.Get("Subject") != "Delivery Status Notification" || strings.Contains(human, "Reason:") || strings.Contains(human, "fail") ||
		!strings.Contains(human, "<b@example.net> was delivered (2.0.0)") || !strings.Contains(human, "<c@example.net> was relayed to a system that does not send delivery notifications") {
		t.Errorf("subject %q, human part %q", p.header.Get("Subject"), human)
	}

	r.Recipients[1] = sample().Recipients[0]

	b, err = Build(r)
	if err != nil {
		t.Fatal(err)
	}

	if s := parse(t, b.Content).header.Get("Subject"); s != "Undelivered Mail Returned to Sender" {
		t.Errorf("mixed subject %q", s)
	}
}

// TestBuildDelayed: a delay notice is class 4 and
// worded as a delay whatever the last reply was; a 4xx reply keeps its
// status and diagnostic, another reply neither.
func TestBuildDelayed(t *testing.T) {
	for _, tc := range []struct {
		rc     Recipient
		status string
		diag   bool
	}{
		{Recipient{Reason: "lease_expired"}, "4.0.0", false},
		{Recipient{Code: 250, Enhanced: "2.0.0", Reason: "handoff_unconfirmed"}, "4.0.0", false},
		{Recipient{Code: 451, Enhanced: "4.7.1", Reason: "smtp.rcpt"}, "4.7.1", true},
		{Recipient{Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}, "4.0.0", false},
		{Recipient{Enhanced: "4.4.1", Reason: "connect.refused"}, "4.4.1", false},
	} {
		r := sample()
		tc.rc.Final, tc.rc.Action = "b@example.net", ActionDelayed
		r.Recipients = []Recipient{tc.rc}

		b, err := Build(r)
		if err != nil {
			t.Fatal(err)
		}

		p := parse(t, b.Content)
		human, status := string(p.bodies[0]), string(p.bodies[1])

		if !strings.Contains(status, "Status: "+tc.status) || strings.Contains(status, "Diagnostic-Code:") != tc.diag ||
			strings.Contains(human, "failed") || strings.Contains(human, "rejected") {
			t.Errorf("%+v: human %q status %q", tc.rc, human, status)
		}

		if tc.rc.Reason == "connect.refused" && !strings.Contains(human, "so far, the destination server could not be reached") {
			t.Errorf("known delay cause not explained: %q", human)
		}

		if tc.rc.Code != 0 && tc.rc.Code/100 != 4 && !strings.Contains(human, "delivery has not succeeded yet") {
			t.Errorf("a non-temporary reply explains a delay: %q", human)
		}

		if tc.rc.Code == 451 && !strings.Contains(human, "so far, the destination server refused the recipient") {
			t.Errorf("temporary refusal not explained: %q", human)
		}
	}
}

// TestDelayDiagnostic: a class 5 enhanced code on a
// 4xx reply is not repeated in the Diagnostic-Code of a delay, and the
// reply alone explains it.
func TestDelayDiagnostic(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "b@example.net", Action: ActionDelayed, Code: 451, Enhanced: "5.1.1"}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)
	if st := string(p.bodies[1]); !strings.Contains(st, "Diagnostic-Code: smtp; 451\r\n") || !strings.Contains(st, "Status: 4.0.0") {
		t.Errorf("diagnostic %q", st)
	}

	if h := string(p.bodies[0]); !strings.Contains(h, "Reason: the destination server deferred the message") {
		t.Errorf("human %q", h)
	}
}

// TestBuildExpanded (M3.5 WP-3c): an expanded report is a success under
// the alias address.
func TestBuildExpanded(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "team@example.net", Action: ActionExpanded}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)
	if h := string(p.bodies[0]); !strings.Contains(h, "<team@example.net> was delivered to that address and forwarded to more than one recipient (2.0.0)") || strings.Contains(h, "Reason:") {
		t.Errorf("human %q", h)
	}

	if st := string(p.bodies[1]); !strings.Contains(st, "Action: expanded") || !strings.Contains(st, "Status: 2.0.0") {
		t.Errorf("status %q", st)
	}
}

// TestBuildOriginal (M3.5 WP-5a, RFC 3464 §2): the whole original goes
// as message/rfc822, 8bit when it carries octets above 127, ends in a
// line break even when the original does not, and wins over Headers.
func TestBuildOriginal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		orig  string
		eight bool
	}{
		{"ascii", "Subject: s\r\n\r\nbody\r\n", false},
		{"8bit", "Subject: s\r\n\r\nb\xc3\xa4dy\r\n", true},
		{"no final line break", "Subject: s\r\n\r\nbody", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sample()
			r.Original = []byte(tc.orig)

			b, err := Build(r)
			if err != nil {
				t.Fatal(err)
			}

			if b.EightBit != tc.eight {
				t.Fatalf("8bit %v", b.EightBit)
			}

			p := parse(t, b.Content)
			if cte := p.header.Get("Content-Transfer-Encoding"); (cte == "8bit") != tc.eight {
				t.Fatalf("outer Content-Transfer-Encoding %q", cte)
			}

			if strings.Join(p.types, "|") != "text/plain; charset=us-ascii|message/delivery-status|message/rfc822" {
				t.Fatalf("parts %q", p.types)
			}

			if got := strings.TrimSuffix(string(p.bodies[2]), "\r\n"); got != strings.TrimSuffix(tc.orig, "\r\n") {
				t.Fatalf("returned %q", got)
			}

			if strings.Contains(string(b.Content), "text/rfc822-headers") {
				t.Fatal("headers part next to the original")
			}
		})
	}
}

// TestBuildOriginalBoundary (M3.5 WP-5a, RFC 2046 §5.1.1): a returned
// message that contains the drawn delimiter gets a fresh boundary.
func TestBuildOriginalBoundary(t *testing.T) {
	draws := 0

	randRead = func(p []byte) (int, error) {
		for i := range p {
			p[i] = byte(min(draws, 1))
		}

		draws++

		return len(p), nil
	}

	t.Cleanup(func() { randRead = rand.Read })

	first := "--=_" + strings.Repeat("00", 16)
	r := sample()
	r.Original = []byte("Subject: s\r\n\r\n" + first + "\r\n")

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	if draws != 2 || strings.Contains(string(b.Content), "boundary=\""+first[2:]) {
		t.Fatalf("draws %d", draws)
	}

	if p := parse(t, b.Content); len(p.bodies) != 3 || !strings.Contains(string(p.bodies[2]), first) {
		t.Fatalf("parts %q", p.types)
	}
}

// TestExplainTermination (M3.5 WP-6a): both local ends have their own
// wording.
func TestExplainTermination(t *testing.T) {
	if got := Explain("attempts.exhausted", 451); got != "the message could not be delivered within the permitted number of attempts" {
		t.Fatalf("attempts: %q", got)
	}

	if got := Explain("expired", 451); got != "the message could not be delivered before its lifetime ended" {
		t.Fatalf("expired: %q", got)
	}

	if got := Explain("handoff.uncertain", 0); got != "the message may have been delivered, but the destination never confirmed it" {
		t.Fatalf("uncertain: %q", got)
	}
}

// TestBuildFailedPositiveReply: a failed recipient
// whose last reply was positive, a possible handoff ended by its
// lifetime, carries no Diagnostic-Code.
func TestBuildFailedPositiveReply(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "b@example.net", Action: ActionFailed, Code: 250, Enhanced: "2.0.0", Reason: "handoff_unconfirmed"}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	if st := string(parse(t, b.Content).bodies[1]); strings.Contains(st, "Diagnostic-Code:") || !strings.Contains(st, "Status: 5.0.0") {
		t.Fatalf("status part:\n%s", st)
	}
}

// TestBuildUncertainEnd: a possible handoff ended
// without confirmation is worded as unconfirmed, not as undelivered.
func TestBuildUncertainEnd(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "b@example.net", Action: ActionFailed, Reason: "handoff.uncertain"}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)
	if human := string(p.bodies[0]); !strings.Contains(human, "Delivery of your message to <b@example.net> could not be confirmed.") || strings.Contains(human, "could not be delivered.") || parse(t, b.Content).header.Get("Subject") != "Delivery Not Confirmed" {
		t.Fatalf("human part:\n%s", human)
	}

	if st := string(p.bodies[1]); !strings.Contains(st, "Status: 5.4.7") || strings.Contains(st, "Diagnostic-Code:") {
		t.Fatalf("status part:\n%s", st)
	}
}

// TestStatusOrder: the delivery-status fields follow the RFC 3464 §2.2
// and §2.3 grammar, the extension field last in its group, which the
// DKIM2 daemon's strict profile requires (M3.5 WP-7c4a).
func TestStatusOrder(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "b@example.net", ORCPT: "rfc822;b@example.net", Action: ActionDelayed, Code: 451, Enhanced: "4.7.1", Reason: "smtp.rcpt", RetryUntil: now.Add(time.Hour)}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)

	var names []string

	for _, l := range strings.Split(string(p.bodies[1]), "\r\n") {
		if name, _, ok := strings.Cut(l, ":"); ok {
			names = append(names, name)
		} else {
			names = append(names, "")
		}
	}

	want := []string{
		"Original-Envelope-Id", "Reporting-MTA", "Arrival-Date", "X-SwitchPost-Queue-ID", "",
		"Original-Recipient", "Final-Recipient", "Action", "Status", "Diagnostic-Code", "Will-Retry-Until", "",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("order %q", names)
	}
}

// TestBuildUnconfirmedRefusal: a refusal after a possible handoff keeps
// its reply but is reported as unconfirmed (WP-7c5a finding F1).
func TestBuildUnconfirmedRefusal(t *testing.T) {
	r := sample()
	r.Recipients = []Recipient{{Final: "b@example.net", Action: ActionFailed, Code: 550, Enhanced: "5.7.1", Reason: "smtp.data", Unconfirmed: true}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	p := parse(t, b.Content)
	if human := string(p.bodies[0]); !strings.Contains(human, "could not be confirmed.") || !strings.Contains(human, "an earlier attempt may have delivered the message") ||
		strings.Contains(human, "could not be delivered.") || p.header.Get("Subject") != "Delivery Not Confirmed" {
		t.Fatalf("human part:\n%s", human)
	}

	if st := string(p.bodies[1]); !strings.Contains(st, "Status: 5.7.1") {
		t.Fatalf("status part:\n%s", st)
	}
}

// TestBuildAlertUTF8 (M3.6 WP-3c): the alert names a UTF-8 report
// recipient in utf-8-addr-xtext and stays ASCII.
func TestBuildAlertUTF8(t *testing.T) {
	a := Alert{Hostname: "mx.example.test", To: "postmaster@example.test", QueueID: "Q2", Original: "Q1", Now: time.Unix(0, 0),
		Recipients: []Recipient{{Final: "j\u00f6rg@example.org", Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}}}

	b, err := BuildAlert(a)
	if err != nil || !ascii(b.Content) || !bytes.Contains(b.Content, []byte("Report recipient: <j\\x{F6}rg@example.org>\r\n")) {
		t.Fatalf("%v %q", err, b.Content)
	}
}
