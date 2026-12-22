package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// TestMailArgument: an envelope reads back from the SMTP parser as it was
// handed over.
func TestMailArgument(t *testing.T) {
	arg := mailArgument(&relayv1.Begin{ReversePath: `"a> b"@example.org`, Ret: "HDRS", Envid: "e+20x", Size: 1234, EightBit: true, RequireTls: true})

	from, err := smtp.ParseMailFrom(arg, smtp.MailOptions{SMTPUTF8Offered: true})
	if err != nil {
		t.Fatalf("%q: %v", arg, err)
	}

	if got := from.Path.Local + "@" + from.Path.Domain; got != `"a> b"@example.org` {
		t.Errorf("path %q", got)
	}

	var params []string
	for _, p := range from.Params {
		params = append(params, p.Keyword+"="+p.Value)
	}

	if got := strings.Join(params, " "); got != "RET=HDRS ENVID=e+20x SIZE=1234 BODY=8BITMIME REQUIRETLS=" {
		t.Errorf("parameters %q", got)
	}

	if from, err = smtp.ParseMailFrom(mailArgument(&relayv1.Begin{}), smtp.MailOptions{}); err != nil || !from.Path.Null || len(from.Params) != 0 {
		t.Errorf("null path: %+v %v", from, err)
	}
}
