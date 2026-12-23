package receive

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/smtp"
)

// TestReceiveTelemetry (M4.5 WP-4b): connections count and the active
// gauge returns to zero; replies count by command and class with
// unknown verbs as other; accepted sizes only; AUTH by result with
// unknown mechanisms as other.
func TestReceiveTelemetry(t *testing.T) {
	reg := metrics.New(0)
	tel := NewTelemetry(reg)

	done1 := tel.connected("MX-In")
	done2 := tel.connected("MX-In")

	tel.reply(t.Context(), "MX-In", "CONNECT", 220, time.Millisecond)
	tel.reply(t.Context(), "MX-In", "RCPT", 550, time.Millisecond)
	tel.reply(t.Context(), "MX-In", "XYZZY", 500, time.Millisecond)
	tel.data("MX-In", 2*time.Second, 250, 5000)
	tel.data("MX-In", time.Second, 554, 9000)
	tel.authChecked("submit", "PLAIN", nauthilus.Invalid)
	tel.authChecked("submit", "OAUTHBEARER", nauthilus.OK)
	tel.authChecked("submit", "CRAM-MD5", nauthilus.Unavailable)

	text := func() string {
		var b bytes.Buffer
		if err := reg.WriteText(&b); err != nil {
			t.Fatal(err)
		}

		return b.String()
	}

	done1()

	out := text()
	for _, l := range []string{
		`switchpost_connections_total{listener="mx-in"} 2`,
		`switchpost_connections_active{listener="mx-in"} 1`,
		`switchpost_smtp_replies_total{listener="mx-in",command="connect",class="2xx"} 1`,
		`switchpost_smtp_replies_total{listener="mx-in",command="rcpt",class="5xx"} 1`,
		`switchpost_smtp_replies_total{listener="mx-in",command="other",class="5xx"} 1`,
		`switchpost_submission_seconds_count{listener="mx-in",class="2xx"} 1`,
		`switchpost_submission_seconds_count{listener="mx-in",class="5xx"} 1`,
		`switchpost_message_bytes_count{listener="mx-in"} 1`,
		`switchpost_message_bytes_sum{listener="mx-in"} 5000`,
		`switchpost_auth_checks_total{listener="submit",mechanism="plain",result="invalid"} 1`,
		`switchpost_auth_checks_total{listener="submit",mechanism="oauthbearer",result="ok"} 1`,
		`switchpost_auth_checks_total{listener="submit",mechanism="other",result="unavailable"} 1`,
	} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s", l)
		}
	}

	done2()

	if !strings.Contains(text(), `switchpost_connections_active{listener="mx-in"} 0`+"\n") {
		t.Error("active gauge not back to zero")
	}

	var nilTel *Telemetry
	nilTel.connected("x")()
	nilTel.reply(t.Context(), "x", "MAIL", 250, 0)
	nilTel.data("x", 0, 250, 1)
	nilTel.authChecked("x", "PLAIN", nauthilus.OK)
}

// TestReplied: the submission metrics take the final
// reply as written, once per message, after the SMTP layer's own
// content checks; a DATA refused before 354 records none.
func TestReplied(t *testing.T) {
	reg := metrics.New(0)
	s := &session{tel: NewTelemetry(reg), listener: "in", p: &Policy{}}

	s.replied(smtp.Answered{Verb: "DATA", Reply: smtp.Reply{Code: 503}, Took: time.Millisecond})
	s.dataStart, s.dataBytes = time.Now(), 70000
	s.replied(smtp.Answered{Verb: "DATA", Reply: smtp.Reply{Code: 354}, Took: time.Millisecond})
	s.replied(smtp.Answered{Verb: "DATA", Reply: smtp.Reply{Code: 552}, Took: time.Millisecond}) // the SMTP layer's size refusal
	s.replied(smtp.Answered{Verb: "DATA", Reply: smtp.Reply{Code: 250}, Took: time.Millisecond}) // a second LMTP reply records nothing more

	var b bytes.Buffer
	if err := reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	out := b.String()
	for _, l := range []string{
		`switchpost_submission_seconds_count{listener="in",class="5xx"} 1`,
		`switchpost_smtp_replies_total{listener="in",command="data",class="5xx"} 2`,
		`switchpost_smtp_replies_total{listener="in",command="data",class="2xx"} 1`,
	} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s", l)
		}
	}

	if strings.Contains(out, `switchpost_submission_seconds_count{listener="in",class="2xx"}`) || strings.Contains(out, `switchpost_message_bytes_count{listener="in"}`) {
		t.Errorf("recorded twice or a refused size:\n%s", out)
	}
}
