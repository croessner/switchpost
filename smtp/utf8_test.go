package smtp

import (
	"errors"
	"strings"
	"testing"
)

// fakeIDNA maps the one test U-label to its A-label.
func fakeIDNA(d string) (string, error) {
	if d == "b\u00fccher.test" {
		return "xn--bcher-kva.test", nil
	}

	return "", errors.New("idna")
}

// TestClientSMTPUTF8 (RFC 6531 §3.2, §3.4): the parameter goes to a peer
// that offers SMTPUTF8; to one that does not, an ASCII local part goes
// with an A-label domain, a non-ASCII local part fails its recipient or
// every recipient for the sender, and a UTF-8 header fails all.
func TestClientSMTPUTF8(t *testing.T) {
	const (
		offer = "250-peer.test\r\n250-PIPELINING\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n"
		plain = "250-peer.test\r\n250-PIPELINING\r\n250 8BITMIME\r\n"
	)

	for _, tc := range []struct {
		name, ehlo, from string
		to               []string
		header           bool
		replies, want    string
		sent             string
	}{
		{"offered", offer, "\u00e4@x.test", []string{"\u00f6@b\u00fccher.test"}, true, "250 OK\r\n250 OK\r\n",
			"accepted@final", "MAIL FROM:<\u00e4@x.test> SMTPUTF8\r\nRCPT TO:<\u00f6@b\u00fccher.test>\r\n"},
		{"downgraded", plain, "a@b\u00fccher.test", []string{"o@b\u00fccher.test", "\u00f6@x.test"}, false, "250 OK\r\n250 OK\r\n",
			"accepted@final,permanent@rcpt", "MAIL FROM:<a@xn--bcher-kva.test>\r\nRCPT TO:<o@xn--bcher-kva.test>\r\nDATA"},
		{"sender", plain, "\u00e4@x.test", []string{"o@x.test"}, false, "", "permanent@mail", "EHLO out.example.test\r\nQUIT"},
		{"header", plain, "a@x.test", []string{"o@x.test"}, true, "", "permanent@mail", "EHLO out.example.test\r\nQUIT"},
		{"legacy header upgraded", offer, "a@x.test", []string{"o@x.test"}, true, "250 OK\r\n250 OK\r\n", "accepted@final", "MAIL FROM:<a@x.test> SMTPUTF8\r\n"},
		{"legacy header plain", plain, "a@x.test", []string{"o@x.test"}, true, "250 OK\r\n250 OK\r\n", "accepted@final", "MAIL FROM:<a@x.test>\r\n"},
		{"all recipients", plain, "a@x.test", []string{"\u00f6@x.test"}, false, "", "permanent@rcpt", "EHLO out.example.test\r\nQUIT"},
	} {
		env := envelope(tc.from, tc.to...)
		env.SMTPUTF8, env.UTF8Header = !strings.HasPrefix(tc.name, "legacy"), tc.header

		steps := []string{"220 peer.test ESMTP\r\n", tc.ehlo}
		if tc.replies != "" {
			steps = append(steps, tc.replies, "354 go\r\n", "250 2.0.0 queued\r\n")
		}

		cfg := clientConfig()
		cfg.ToASCII = fakeIDNA

		res, c := send(t, cfg, env, "Hi\r\n", Hooks{}, chunks(append(steps, "221 bye\r\n")...))
		if got := outcomes(res); got != tc.want {
			t.Fatalf("%s: %s %v", tc.name, got, res.Err)
		}

		if !strings.Contains(c.out.String(), tc.sent) {
			t.Fatalf("%s: sent %q", tc.name, c.out.String())
		}

		for i, r := range res.Recipients {
			if r.Outcome == OutcomePermanent && (!r.Local || r.Reply.Enhanced.Class != 5 || r.Reply.Enhanced.Subject != 6) {
				t.Fatalf("%s: recipient %d %+v", tc.name, i, r)
			}
		}
	}
}

// TestServerSMTPUTF8Length (RFC 6531 §3.2): with
// SMTPUTF8 offered, a MAIL line may be 10 octets longer before the length
// check refuses it; the line is then judged by its content.
func TestServerSMTPUTF8Length(t *testing.T) {
	// 545 octets with CRLF: beyond 512 plus SIZE's 26, within SMTPUTF8's
	// further 10.
	line := "MAIL FROM:<" + strings.Repeat("a", 515) + "@a.test> SMTPUTF8"
	if n := len(line) + 2; n != 545 {
		t.Fatalf("line length %d", n)
	}

	for _, offer := range []bool{true, false} {
		cfg := testConfig()
		cfg.EightBitMIME, cfg.SMTPUTF8 = true, offer

		out, _, _ := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", line, "QUIT")))
		if tooLong := strings.Contains(out, "500 5.5.2 Line too long"); tooLong == offer || (offer && !strings.Contains(out, "501 5.1.7")) {
			t.Fatalf("offer %v: %q", offer, out)
		}
	}
}

// TestClientUTF8ORCPT (RFC 6533 §3):
// every stored form of a utf-8 ORCPT goes in the ASCII utf-8-addr-xtext
// form, also to a peer without SMTPUTF8.
func TestClientUTF8ORCPT(t *testing.T) {
	for _, stored := range []string{"utf-8;\u00f6\\x{2B}@x.test", "utf-8;+C3+B6\\x{2B}@x.test", "utf-8;\\x{F6}\\x{2B}@x.test"} {
		for _, ehlo := range []string{"250-peer.test\r\n250-DSN\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n", "250-peer.test\r\n250-DSN\r\n250 8BITMIME\r\n"} {
			env := envelope("a@x.test", "o@x.test")
			env.SMTPUTF8 = true
			env.DSN = []RecipientDSN{{ORCPT: stored}}

			res, c := send(t, clientConfig(), env, "Hi\r\n", Hooks{}, chunks("220 peer.test ESMTP\r\n", ehlo, "250 OK\r\n", "250 OK\r\n", "354 go\r\n", "250 2.0.0 queued\r\n", "221 bye\r\n"))
			if outcomes(res) != "accepted@final" || !strings.Contains(c.out.String(), "ORCPT=utf-8;\\x{F6}\\x{2B}@x.test\r\n") {
				t.Fatalf("%q: %s %v: sent %q", stored, outcomes(res), res.Err, c.out.String())
			}
		}
	}
}

// TestNormalizeORCPT (RFC 6533 §3): a utf-8 ORCPT
// in raw UTF-8, RFC 3461 octets or EmbeddedUnicodeChar is stored in one
// ASCII form; another type is kept; malformed escapes are refused.
func TestNormalizeORCPT(t *testing.T) {
	for in, want := range map[string]string{
		"utf-8;j\u00f6rg@example.org":  "utf-8;j\\x{F6}rg@example.org",
		"UTF-8;j+C3+B6rg@example.org":  "UTF-8;j\\x{F6}rg@example.org",
		"utf-8;j\\x{f6}rg@example.org": "utf-8;j\\x{F6}rg@example.org",
		"utf-8;a\\x{5C}b@example.org":  "utf-8;a\\x{5C}b@example.org",
		"rfc822;a+2Bb@example.org":     "rfc822;a+2Bb@example.org",
		"utf-8;plain@example.org":      "utf-8;plain@example.org",
	} {
		if got, ok := NormalizeORCPT(in); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}

	// A value within MaxORCPT whose stored form would exceed it is
	// accepted and dropped.
	long := "utf-8;" + strings.Repeat("\u00f6", 85) + "@x.test"
	if len(long) > MaxORCPT {
		t.Fatal("fixture too long")
	}

	if got, ok := NormalizeORCPT(long); !ok || got != "" {
		t.Errorf("expanded value: %q %v", got, ok)
	}

	for _, bad := range []string{"utf-8;a\\b@example.org", "utf-8;a\\x{D800}@x.test", "utf-8;a\\x{110000}@x.test", "utf-8;a\\x{F}@x.test",
		"utf-8;a+FF@x.test", "rfc822;j\u00f6rg@example.org", "utf-8;a b@x.test", "utf-8;a=b@x.test", "x y;a@x.test"} {
		if got, ok := NormalizeORCPT(bad); ok {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

// TestServerUTF8ORCPT (RFC 6533 §3): a server
// offering SMTPUTF8 and DSN accepts a utf-8 ORCPT with UTF-8 characters
// in an SMTPUTF8 transaction; without the MAIL parameter it is refused.
func TestServerUTF8ORCPT(t *testing.T) {
	cfg := testConfig()
	cfg.EightBitMIME, cfg.SMTPUTF8, cfg.DSN = true, true, true

	out, _, _ := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@a.test> SMTPUTF8", "RCPT TO:<b@a.test> ORCPT=utf-8;j\u00f6rg@a.test", "RSET",
		"MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test> ORCPT=utf-8;j\u00f6rg@a.test", "QUIT")))
	if !strings.Contains(out, "250 2.1.5") || !strings.Contains(out, "553 5.6.7") {
		t.Fatalf("%q", out)
	}
}

// TestServerLongUTF8ORCPT (RFC 6533 §3): a valid
// utf-8 ORCPT whose ASCII form would be too long keeps its recipient.
func TestServerLongUTF8ORCPT(t *testing.T) {
	cfg := testConfig()
	cfg.EightBitMIME, cfg.SMTPUTF8, cfg.DSN = true, true, true

	out, _, _ := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@a.test> SMTPUTF8",
		"RCPT TO:<b@a.test> ORCPT=utf-8;"+strings.Repeat("\u4e2d", 110)+"@a.test", "QUIT")))
	if !strings.Contains(out, "250 2.1.5") {
		t.Fatalf("%q", out)
	}
}
