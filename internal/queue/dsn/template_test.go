package dsn

import (
	"fmt"
	"mime"
	"strings"
	"testing"
)

// germanTemplate is a synthetic customer text with non-ASCII letters.
var germanTemplate = &Template{
	Failure: Text{Subject: "Zustellung fehlgeschlagen ({queue_id}) – bitte prüfen", Body: "Ihre Nachricht an {recipient} konnte nicht zugestellt werden.\nGrund: {reason} ({status_code})\nReferenz: {queue_id}"},
	Delay:   Text{Body: "Die Zustellung an {recipient} verzögert sich ({status_code})."},
}

// TestBuildTemplate (M3.5 WP-5b, ARCHITECTURE "Optional templates for
// failures and delays"): a template replaces the subject and each failed
// or delayed recipient's paragraph; non-ASCII text goes as UTF-8 in
// quoted-printable and an RFC 2047 subject.
func TestBuildTemplate(t *testing.T) {
	r := sample()
	r.Recipients = append(r.Recipients,
		Recipient{Final: "d@example.net", Action: ActionDelayed, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt"},
		Recipient{Final: "e@example.net", Action: ActionRelayed, Code: 250},
	)
	r.Template = germanTemplate

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	if b.EightBit {
		t.Fatal("a template text needs 8BITMIME")
	}

	p := parse(t, b.Content)

	subject, err := new(mime.WordDecoder).DecodeHeader(p.header.Get("Subject"))
	if err != nil || subject != "Zustellung fehlgeschlagen (Q1) – bitte prüfen" {
		t.Fatalf("subject %q %v", subject, err)
	}

	if p.types[0] != "text/plain; charset=utf-8" {
		t.Fatalf("text part %q", p.types[0])
	}

	human := string(p.bodies[0])
	for _, want := range []string{
		"Ihre Nachricht an b@example.net konnte nicht zugestellt werden.\r\nGrund: ", "(5.1.1)\r\nReferenz: Q1",
		"Ihre Nachricht an c@example.net", "Die Zustellung an d@example.net verzögert sich (4.2.1).",
		"Your message to <e@example.net> was relayed",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("text lacks %q:\n%s", want, human)
		}
	}

	// The template's own reference replaces the default footer.
	if strings.Contains(human, "Your message to <b@") || strings.Contains(human, "has been delayed") || strings.Contains(human, "Reference: Q1") {
		t.Errorf("default text next to the template:\n%s", human)
	}
}

// TestBuildTemplateDefaults (M3.5 WP-5b): a missing field or type keeps
// the English default, an ASCII template stays us-ascii, and a rendered
// line beyond the bound falls back to the default.
func TestBuildTemplateDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, subject string
		tmpl          *Template
		want, absent  []string
	}{
		{
			name: "body only", subject: "Undelivered Mail Returned to Sender",
			tmpl: &Template{Failure: Text{Body: "Failed: {recipient} {status_code}"}},
			want: []string{"Failed: b@example.net 5.1.1"}, absent: []string{"Your message to <b@", "Reference: Q1"},
		},
		{
			name: "subject only", subject: "Bounce Q1",
			tmpl: &Template{Failure: Text{Subject: "Bounce {queue_id}"}},
			want: []string{"Your message to <b@example.net> could not be delivered.", "Reference: Q1"},
		},
		{
			name: "delay text on a failure", subject: "Undelivered Mail Returned to Sender",
			tmpl: &Template{Delay: Text{Subject: "Delayed", Body: "Delayed: {recipient}"}},
			want: []string{"Your message to <b@example.net> could not be delivered."}, absent: []string{"Delayed:"},
		},
		{
			name: "overlong line", subject: "Undelivered Mail Returned to Sender",
			tmpl: &Template{Failure: Text{Body: strings.Repeat("{recipient}", 70)}},
			want: []string{"Your message to <b@example.net> could not be delivered."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sample()
			r.Template = tc.tmpl

			b, err := Build(r)
			if err != nil {
				t.Fatal(err)
			}

			p := parse(t, b.Content)
			if p.header.Get("Subject") != tc.subject || p.types[0] != "text/plain; charset=us-ascii" {
				t.Fatalf("subject %q, part %q", p.header.Get("Subject"), p.types[0])
			}

			for _, w := range tc.want {
				if !strings.Contains(string(p.bodies[0]), w) {
					t.Errorf("text lacks %q:\n%s", w, p.bodies[0])
				}
			}

			for _, a := range tc.absent {
				if strings.Contains(string(p.bodies[0]), a) {
					t.Errorf("text has %q:\n%s", a, p.bodies[0])
				}
			}
		})
	}
}

// TestRenderable: rendered text refuses control characters other than
// LF, invalid UTF-8 and overlong lines.
func TestRenderable(t *testing.T) {
	for s, want := range map[string]bool{
		"a\nb": true, "a\rb": false, "a\tb": false, "\xff": false, strings.Repeat("x", maxRendered): true, strings.Repeat("x", maxRendered+1): false,
	} {
		if renderable(s) != want {
			t.Errorf("renderable(%q) = %v", s, !want)
		}
	}
}

// TestTemplateSubjectLines (RFC 2047 §2): every header
// line of a long UTF-8 subject stays within 76 characters and the
// subject decodes to the rendered text.
func TestTemplateSubjectLines(t *testing.T) {
	r := sample()
	r.Template = &Template{Failure: Text{Subject: strings.Repeat("Zustellung über ", 9) + "{queue_id}"}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	head, _, _ := strings.Cut(string(b.Content), "\r\n\r\n")
	_, subject, _ := strings.Cut(head, "Subject:")
	subject, _, _ = strings.Cut(subject, "\r\nDate:")

	for l := range strings.SplitSeq("Subject:"+subject, "\r\n") {
		if len(l) > 76 {
			t.Fatalf("header line of %d characters: %q", len(l), l)
		}
	}

	got, err := new(mime.WordDecoder).DecodeHeader(parse(t, b.Content).header.Get("Subject"))
	if want := strings.Repeat("Zustellung über ", 9) + "Q1"; err != nil || got != want {
		t.Fatalf("subject %q %v", got, err)
	}
}

// TestTemplateBudget: template paragraphs stop at
// maxTemplateText; further recipients keep the default text.
func TestTemplateBudget(t *testing.T) {
	r := sample()
	r.Recipients = nil

	for i := range 100 {
		r.Recipients = append(r.Recipients, Recipient{Final: fmt.Sprintf("r%d@example.net", i), Action: ActionFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"})
	}

	r.Template = &Template{Failure: Text{Body: "Nachricht an {recipient}: " + strings.Repeat("ä", 400)}}

	b, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}

	human := string(parse(t, b.Content).bodies[0])
	if n := strings.Count(human, "Nachricht an "); n == 0 || n*(len(r.Template.Failure.Body)) > maxTemplateText+len(r.Template.Failure.Body)*2 || !strings.Contains(human, "Your message to <r99@example.net> could not be delivered.") {
		t.Fatalf("%d template paragraphs, %d octets", n, len(b.Content))
	}

	if len(b.Content) > 4*maxTemplateText+64<<10 {
		t.Fatalf("report of %d octets", len(b.Content))
	}
}

// TestTemplateUnconfirmed: a possible handoff never
// gets the failure template or the failure subject.
func TestTemplateUnconfirmed(t *testing.T) {
	tmpl := &Template{
		Failure: Text{Subject: "Delivery failed", Body: "Your message to {recipient} could not be delivered."},
		Delay:   Text{Subject: "Still retrying"},
	}
	unsure := Recipient{Final: "u@example.net", Action: ActionFailed, Reason: "handoff.uncertain"}
	failed := Recipient{Final: "b@example.net", Action: ActionFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}

	for _, tc := range []struct {
		name    string
		rcpts   []Recipient
		subject string
	}{
		{"unconfirmed only", []Recipient{unsure}, "Delivery Not Confirmed"},
		{"with a failure", []Recipient{failed, unsure}, "Delivery failed"},
		{"with a delay", []Recipient{unsure, {Final: "d@example.net", Action: ActionDelayed, Code: 451, Enhanced: "4.2.1"}}, "Delivery Not Confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sample()
			r.Recipients, r.Template = tc.rcpts, tmpl

			b, err := Build(r)
			if err != nil {
				t.Fatal(err)
			}

			p := parse(t, b.Content)
			human := string(p.bodies[0])

			if p.header.Get("Subject") != tc.subject || strings.Contains(human, "u@example.net> could not be delivered") || strings.Contains(human, "u@example.net could not be delivered") ||
				!strings.Contains(human, "Delivery of your message to <u@example.net> could not be confirmed.") {
				t.Fatalf("subject %q:\n%s", p.header.Get("Subject"), human)
			}
		})
	}
}
