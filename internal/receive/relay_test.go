package receive

import (
	"slices"
	"testing"

	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// TestMailParams: an envelope gives the parameters its MAIL command would
// have had.
func TestMailParams(t *testing.T) {
	got := mailParams(&relayv1.Begin{Ret: "HDRS", Envid: "e+20x", Size: 1234, EightBit: true, RequireTls: true})

	want, err := smtp.ParseMailFrom("FROM:<a@b.test> RET=HDRS ENVID=e+20x SIZE=1234 BODY=8BITMIME REQUIRETLS", smtp.MailOptions{})
	if err != nil || !slices.Equal(got, want.Params) {
		t.Errorf("parameters %+v, want %+v %v", got, want.Params, err)
	}

	if got := mailParams(&relayv1.Begin{}); len(got) != 0 {
		t.Errorf("empty envelope: %+v", got)
	}
}
