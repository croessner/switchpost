package receive

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestClientNotIn (M5, like a Postfix smtpd_milter_maps DISABLE entry):
// smtpd.client_ip_not_in skips a stage, MAIL or RCPT rule for clients in
// the prefixes, IPv4-mapped addresses included, and applies it to all
// others.
func TestClientNotIn(t *testing.T) {
	inside, mapped, outside := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("::ffff:192.0.2.9"), netip.MustParseAddr("198.51.100.1")
	// The mapped form of the prefix is the same exclusion.
	not := []string{"::ffff:192.0.2.0/120"}

	r := &rules{log: slog.New(slog.NewTextHandler(io.Discard, nil)), obs: newObserver()}
	defer r.obs.close()

	st := compileStage("before_data", "permit", []config.StageRule{
		{ID: "x", Mode: "enforce", When: config.StageCondition{ClientIPsNot: not, AcceptedRcptGT: -1}, Action: "reject"},
	}, config.Instance{}, &lookups{})

	rr, _ := testRules(t, func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "m", Mode: "enforce", When: config.MailCondition{ClientIPsNot: not}, Action: "reject"}}
		ic.RcptRules = []config.RcptRule{{ID: "r", Mode: "enforce", When: config.RcptCondition{ClientIPsNot: not}, Action: "reject"}}
		ic.RcptDefault = "permit"
	})

	if got := prefixes([]string{"::ffff:192.0.2.0/120", "::ffff:0:0/80", "192.0.2.0/24"}); got[0].String() != "192.0.2.0/24" || got[1].String() != "::/80" || got[2].String() != "192.0.2.0/24" {
		t.Errorf("prefixes %v", got)
	}

	for addr, skipped := range map[netip.Addr]bool{inside: true, mapped: true, outside: false} {
		f := sessionFacts{listener: "mx", ingress: "smtp", client: addr}

		stage := st.decide(context.Background(), r, stageFacts{sessionFacts: f, inMail: true}, extRequest{}).action
		mail := replyText(rr.mail(context.Background(), f, "a@example.org", nil))
		rcpt := recipientReply(rr, f, "x@else.example", false)

		if (stage == "permit") != skipped || (mail == "") != skipped || (rcpt == "") != skipped {
			t.Errorf("%s: stage %q, mail %q, rcpt %q", addr, stage, mail, rcpt)
		}
	}
}
