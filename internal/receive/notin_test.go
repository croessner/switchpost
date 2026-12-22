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

// TestSenderNotIn (M5): smtpd.sender_address_not_in keeps a later
// sender_login rule away from an address an earlier one serves, also
// behind a permit, where sender_login checks are required.
func TestSenderNotIn(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["fixed"] = config.LookupMap{Type: "static", Entries: map[string][]string{"lists@example.org": {"a1", "a2"}}}
		ic.Maps["dir"] = config.LookupMap{Type: "static", Entries: map[string][]string{"anna@example.org": {"a1"}}}
		ic.Maps["ok"] = config.LookupMap{Type: "static", Entries: map[string][]string{"lists@example.org": {"OK"}}}
		list := []string{"lists@Example.ORG"}
		ic.MailFromRules = []config.MailFromRule{
			{ID: "fixed", Mode: "enforce", Use: "sender_login", MapRef: "fixed", When: config.MailCondition{SenderAddresses: list}},
			{ID: "ok", Mode: "enforce", Use: "access_map", MapRef: "ok", When: config.MailCondition{SenderAddresses: list}},
			{ID: "dir", Mode: "enforce", Use: "sender_login", MapRef: "dir", When: config.MailCondition{SenderAddressesNot: list}},
		}
	})

	for _, c := range []struct{ account, sender, want string }{
		{"a2", "lists@example.org", ""},
		{"a3", "lists@example.org", "553 5.7.1"},
		{"a1", "anna@example.org", ""},
		{"a2", "anna@example.org", "553 5.7.1"},
	} {
		f := sessionFacts{listener: "mx", ingress: "smtp", account: c.account}
		if got := replyText(r.mail(context.Background(), f, c.sender, nil)); got != c.want {
			t.Errorf("%s as %s: %q, want %q", c.account, c.sender, got, c.want)
		}
	}
}

// TestMailSenderNotNull (M5.3, like Postfix
// reject_authenticated_sender_login_mismatch): with
// smtpd.sender_is_not_null and smtpd.authenticated a sender_login rule
// skips the null reverse-path and a session without a login, also behind
// a permit; without them both are refused or deferred.
func TestMailSenderNotNull(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		r, _ := testRules(t, func(ic *config.Instance) {
			ic.Maps["dir"] = config.LookupMap{Type: "static", Entries: map[string][]string{"anna@example.org": {"a1"}}}
			ic.MailFromRules = []config.MailFromRule{
				{ID: "first", Mode: "enforce", Action: "permit", When: config.MailCondition{SenderDomains: []string{"example.net"}}},
				{ID: "dir", Mode: "enforce", Use: "sender_login", MapRef: "dir", When: config.MailCondition{SenderIsNotNull: guarded, Authenticated: guarded}},
			}
		})

		for _, c := range []struct{ account, sender, want, unguarded string }{
			{"a1", "", "", "553 5.7.1"},
			{"", "", "", "451 4.7.1"},
			{"", "anna@example.org", "", "451 4.7.1"},
			{"a1", "anna@example.org", "", ""},
			{"a2", "anna@example.org", "553 5.7.1", "553 5.7.1"},
			{"a2", "x@example.net", "553 5.7.1", "553 5.7.1"},
		} {
			want := c.want
			if !guarded {
				want = c.unguarded
			}

			f := sessionFacts{listener: "mx", ingress: "smtp", account: c.account, nullSender: c.sender == ""}
			if got := replyText(r.mail(context.Background(), f, c.sender, nil)); got != want {
				t.Errorf("guarded %v, %q as <%s>: %q, want %q", guarded, c.account, c.sender, got, want)
			}
		}
	}
}

// TestRcptSenderNull (M5, like the Postfix restriction class of a
// delivery status notification address): smtpd.sender_is_not_null
// applies a RCPT rule only to a transaction with a sender, and
// smtpd.sender_is_null only to one with the null reverse-path.
func TestRcptSenderNull(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["dsn"] = config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^dsn-relay(\+[^@]*)?@`, Values: []string{"REJECT 5.7.1 notifications only"}}}}
		ic.RcptRules = []config.RcptRule{
			{ID: "dsn", Mode: "enforce", Use: "access_map", MapRef: "dsn", When: config.RcptCondition{SenderIsNotNull: true}},
			{ID: "bounce", Mode: "enforce", Action: "reject", When: config.RcptCondition{SenderIsNull: true, RecipientDomains: []string{"nobounce.example"}}},
		}
		ic.RcptDefault = "permit"
	})

	for _, c := range []struct {
		null       bool
		rcpt, want string
	}{
		{false, "dsn-relay+x@srs.example", "550 5.7.1"},
		{true, "dsn-relay+x@srs.example", ""},
		{false, "other@srs.example", ""},
		{true, "a@nobounce.example", "550 5.7.1"},
		{false, "a@nobounce.example", ""},
	} {
		f := sessionFacts{listener: "mx", ingress: "smtp", nullSender: c.null}
		if got := recipientReply(r, f, c.rcpt, false); got != c.want {
			t.Errorf("null %v, %s: %q, want %q", c.null, c.rcpt, got, c.want)
		}
	}

	// The session reports the null reverse-path only inside a
	// transaction.
	for _, s := range []struct {
		s    session
		want bool
	}{{session{inMail: true}, true}, {session{inMail: true, from: "a@example.org"}, false}, {session{}, false}} {
		if got := s.s.facts().nullSender; got != s.want {
			t.Errorf("session %+v: null sender %v", s.s.from, got)
		}
	}
}
