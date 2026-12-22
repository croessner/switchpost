package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// TestRewriteFields (M10.5): only the addresses of the class change, and
// everything around them stays byte for byte.
func TestRewriteFields(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"senders": {Type: "static", Entries: map[string][]string{"anna@old.example": {"a.smith@example.test"}, "@old.example": {"@example.test"}, "@bücher.test": {"@books.test"}}},
			"rcpts":   {Type: "static", Entries: map[string][]string{"desk@old.example": {"support@example.test"}}},
		}
		ic.CanonicalClasses = []string{"header_sender", "header_recipient"}
		ic.CanonicalSenderMap, ic.CanonicalRcptMap = "senders", "rcpts"
	})

	for in, want := range map[string]string{
		"From: anna@old.example\r\n":                                             "From: a.smith@example.test\r\n",
		"From: Anna <anna@OLD.example>\r\n":                                      "From: Anna <a.smith@example.test>\r\n",
		"FROM:\"anna@old.example\" (or anna@old.example) <anna@old.example>\r\n": "FROM:\"anna@old.example\" (or anna@old.example) <a.smith@example.test>\r\n",
		"Sender: =?utf-8?q?J=C3=BCrgen?= <Jurgen+x@old.example>\r\n":             "Sender: =?utf-8?q?J=C3=BCrgen?= <Jurgen+x@example.test>\r\n",
		"Reply-To: \"a b\"@old.example,\r\n\tBen <ben@other.test>\r\n":           "Reply-To: \"a b\"@example.test,\r\n\tBen <ben@other.test>\r\n",
		"From: x@bücher.test, y@xn--bcher-kva.test\r\n":                          "From: x@books.test, y@books.test\r\n",
		"To: Team: desk@old.example, \"Desk, 2\" <desk@old.example>;\r\n":        "To: Team: support@example.test, \"Desk, 2\" <support@example.test>;\r\n",
		"Cc: anna@old.example\r\n":                                               "", // no recipient mapping
		"Bcc: desk@old.example\r\n":                                              "",
		"Subject: anna@old.example\r\n":                                          "",
		"From: anna@old.example <anna@old.example\r\n":                           "", // no address list
		"From: anna (x) @ old.example\r\n":                                       "", // obsolete syntax is left alone
		"To: undisclosed-recipients:;\r\n":                                       "",
		"From: " + strings.Repeat("x", 970) + " <b@old.example>\r\n":             "", // the line would grow too long
	} {
		if want == "" {
			want = in
		}

		name, _, _ := strings.Cut(in, ":")

		out, changed, ok := r.rewriteFields(t.Context(), []headerField{{name: name, raw: []byte(in)}})
		if !ok || changed != (want != in) || string(out[0].raw) != want {
			t.Errorf("%q: %q changed %t ok %t", in, out[0].raw, changed, ok)
		}
	}

	r.canonical.senderMaps = []namedMap{{"down", failingMap{}}}
	if _, _, ok := r.rewriteFields(t.Context(), []headerField{{name: "From", raw: []byte("From: a@b.test\r\n")}}); ok {
		t.Error("a failed lookup left the message unchanged")
	}

	many := "To: " + strings.Repeat("x@a.test,", 3) + "x@a.test\r\n"
	r.canonical.rcptMaps = []namedMap{{"m", lookup.Static{}}}

	if _, changed, ok := r.rewriteFields(t.Context(), []headerField{{name: "To", raw: []byte(many)}}); !ok || changed {
		t.Error("repeated addresses")
	}
}

// TestCanonicalHeaders (M10.5): a submission is rewritten in the header too,
// both forms pass the visible sender check, and a signed message, one from
// the public MX, a redirect and a prepared copy keep theirs.
func TestCanonicalHeaders(t *testing.T) {
	message := "From: Anna <anna@old.example>\r\nTo: desk@old.example\r\nSubject: s\r\n\r\nFrom: anna@old.example\r\n"

	for name, tc := range map[string]struct {
		listener, msg, logins, reply string
		redirect                     bool
		rewritten                    bool
	}{
		"submission":       {"s587", message, "both", "250 ", false, true},
		"new form foreign": {"s587", message, "old", "550 5.7.1", false, false},
		"old form foreign": {"s587", message, "new", "550 5.7.1", false, false},
		"header only":      {"s587", "From: Anna <anna@old.example>\r\nTo: desk@old.example\r\n", "both", "250 ", false, true},
		"signed":           {"s587", "DKIM-Signature: v=1\r\n" + message, "both", "250 ", false, false},
		"public MX":        {"mx", message, "both", "250 ", false, false},
		"redirect":         {"s587", message, "both", "250 ", true, false},
	} {
		addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
			logins := map[string][]string{}
			if tc.logins != "new" {
				logins["anna@old.example"] = []string{"u-anna"}
			}

			if tc.logins != "old" {
				logins["a.smith@example.test"] = []string{"u-anna"}
			}

			ic.Maps = map[string]config.LookupMap{
				"names":  {Type: "static", Entries: map[string][]string{"anna@old.example": {"a.smith@example.test"}, "desk@old.example": {"support@example.test"}}},
				"logins": {Type: "static", Entries: logins},
			}
			ic.CanonicalClasses, ic.CanonicalMap = []string{"header_sender", "header_recipient"}, "names"
			ic.EndOfHeadersRules = []config.HeaderRule{{ID: "visible", Mode: "enforce", Use: "header_sender_login", MapRef: "logins", When: config.HeaderCondition{Authenticated: true}}}

			if tc.redirect {
				l := ic.Listeners["s587"]
				l.RedirectAccounts = []string{"u-anna"}
				ic.RoutingDefaults.RelayHost = "srs-out"
				ic.Listeners["s587"] = l
			}
		})

		c := dial(t, addrs[tc.listener])
		c.ehlo()

		if tc.listener != "mx" {
			c.startTLS(ca, nil)
			c.ehlo()
			expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
		}

		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		got := c.cmd(tc.msg + ".")
		if !strings.HasPrefix(got, tc.reply) {
			t.Errorf("%s: %q, want %s", name, got, tc.reply)

			continue
		}

		if tc.reply != "250 " {
			continue
		}

		b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
		if want := strings.Contains(b, "From: Anna <a.smith@example.test>\r\nTo: support@example.test\r\n"); want != tc.rewritten || !strings.HasSuffix(b, "\r\n\r\nFrom: anna@old.example\r\n") && name != "header only" || name == "header only" && strings.Contains(b, "\r\n\r\n") {
			t.Errorf("%s: rewritten %t\n%s", name, want, b)
		}
	}
}

// FuzzReplaceAddresses: whatever the value, a replacement that is taken
// changes nothing but the mapped address.
func FuzzReplaceAddresses(f *testing.F) {
	for _, s := range []string{"a@b.test", "\"x@y\" <a@b.test>", "(a@b.test) a@b.test", "g: a@b.test;", "\"a\\\"\"@b.test", "=?u?q?a@b.test?= <c@d>", "<a@b.test", "a@b.test@c"} {
		f.Add(s)
	}

	done := map[string]string{"a@b.test": "new@c.test"}

	f.Fuzz(func(t *testing.T, value string) {
		list, err := parseAddresses(value)
		if err != nil {
			return
		}

		next := replaceAddresses(value, done)
		if next == value {
			return
		}

		full := map[string]string{}

		for _, a := range list {
			key := config.CanonicalKey(a.Address)
			full[key] = a.Address

			if to, ok := done[key]; ok {
				full[key] = to
			}
		}

		if !sameList(list, next, full) {
			t.Skip() // refused, the field stays
		}

		if strings.ReplaceAll(next, "new@c.test", "") == strings.ReplaceAll(value, "a@b.test", "") {
			return
		}

		// Another spelling of the address was replaced.
		if len(next) > len(value)+len("new@c.test")*len(list) {
			t.Errorf("%q became %q", value, next)
		}
	})
}
