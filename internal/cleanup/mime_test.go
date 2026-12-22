package cleanup

import (
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// TestMIMEScanner (RFC 6532 §3.7): a non-ASCII octet in the header of a
// body part or of an encapsulated message makes the message
// internationalized; one in a body, a preamble or the message's own
// header does not (headerScanner judges that).
func TestMIMEScanner(t *testing.T) {
	const ü = "\xc3\xbc"

	multipart := func(partHeader, body string) string {
		return "From: a@example.test\r\nContent-Type: multipart/mixed;\r\n boundary=\"b1 x\"\r\n\r\n" +
			"preamble " + ü + "\r\n--b1 x\r\n" + partHeader + "\r\n" + body + "\r\n--b1 x--\r\nepilogue " + ü + "\r\n"
	}

	cases := map[string]struct {
		msg  string
		want bool
	}{
		"plain body":                    {"Subject: x\r\n\r\nb" + ü + "dy\r\n", false},
		"own header":                    {"Subject: " + ü + "\r\n\r\nbody\r\n", false},
		"ascii parts":                   {multipart("Content-Type: text/plain", "b"+ü+"dy"), false},
		"part header":                   {multipart("Content-Disposition: attachment; filename=\""+ü+".txt\"", "body"), true},
		"part continuation":             {multipart("Content-Disposition: attachment;\r\n filename=\""+ü+".txt\"", "body"), true},
		"nested part header":            {multipart("Content-Type: multipart/alternative; boundary=b2", "--b2\r\nContent-Description: "+ü+"\r\n\r\nx\r\n--b2--"), true},
		"after inner end":               {multipart("Content-Type: multipart/alternative; boundary=b2", "--b2\r\n\r\nx\r\n--b2--\r\n--b1 x\r\nX-N: "+ü+"\r\n"), true},
		"closed inner boundary":         {multipart("Content-Type: multipart/alternative; boundary=b2", "--b2\r\n\r\nx\r\n--b2--\r\n--b2\r\nX-N: "+ü), false},
		"outer delimiter ends inner":    {multipart("Content-Type: multipart/alternative; boundary=b2", "--b2\r\n\r\nx\r\n--b1 x\r\nContent-Type: text/plain\r\n\r\n--b2\r\nX-N: "+ü), false},
		"padded delimiter":              {strings.Replace(multipart("X-N: "+ü, "body"), "--b1 x\r\nX-N", "--b1 x \t\r\nX-N", 1), true},
		"not a delimiter":               {multipart("Content-Type: text/plain", "--b1 xy\r\nX-N: "+ü), false},
		"unknown boundary":              {"Content-Type: text/plain\r\n\r\n--b1 x\r\nX-N: " + ü + "\r\n", false},
		"encapsulated message":          {multipart("Content-Type: message/global", "Subject: "+ü+"\r\n\r\nbody"), true},
		"encapsulated rfc822":           {multipart("Content-Type: Message/RFC822", "From: "+ü+"@example.test\r\n\r\nbody"), true},
		"encapsulated body":             {multipart("Content-Type: message/rfc822", "Subject: x\r\n\r\nb"+ü+"dy"), false},
		"bare LF lines":                 {strings.ReplaceAll(multipart("X-N: "+ü, "body"), "\r\n", "\n"), true},
		"no separator in part":          {multipart("Content-Type: text/plain", "") + "", false},
		"boundary over 70":              {"Content-Type: multipart/mixed; boundary=" + strings.Repeat("b", 71) + "\r\n\r\n--" + strings.Repeat("b", 71) + "\r\nX-N: " + ü + "\r\n", true}, // unreadable: counted as internationalized
		"quoted semicolon":              {"Content-Type: multipart/mixed; boundary=\"a;b\"\r\n\r\n--a;b\r\nX-N: " + ü + "\r\n", true},
		"boundary with comment":         {"Content-Type: multipart/mixed; boundary=b (a comment)\r\n\r\n--b\r\nX-N: " + ü + "\r\n", true},
		"comment before parameter":      {"Content-Type: multipart/mixed (x; boundary=no); boundary=b\r\n\r\n--b\r\nX-N: " + ü + "\r\n", true},
		"quoted pair in boundary":       {"Content-Type: multipart/mixed; boundary=\"a\\\"b\"\r\n\r\n--a\"b\r\nX-N: y\r\n", false},
		"nested comment":                {"Content-Type: multipart/mixed; boundary=b (x (y); boundary=c)\r\n\r\n--b\r\nX-N: " + ü + "\r\n", true},
		"RFC 2231 beside plain":         {"Content-Type: multipart/mixed; boundary=b; boundary*=utf-8''c\r\n\r\n--b\r\nX: y\r\n", true},
		"quoted parameter name":         {"Content-Type: multipart/mixed; \"boundary\"=b\r\n\r\n--b\r\nX: y\r\n", true},
		"RFC 2231 file name":            {multipart("Content-Type: application/pdf; name*=UTF-8''report.pdf", "body"), false},
		"RFC 2231 continued name":       {multipart("Content-Type: application/pdf; name*0=\"long\"; name*1=\"name.pdf\"", "body"), false},
		"quoted name outside multipart": {multipart("Content-Type: text/plain; \"charset\"=utf-8", "body"), false},
		"obsolete field name":           {multipart("X-A : 1\r\nContent-Description: "+ü, "body"), true},
		"encoded message/global":        {multipart("Content-Type: message/global\r\nContent-Transfer-Encoding: base64", "U3ViamVjdDogw7wNCg0K"), true},
		"encoded multipart":             {multipart("Content-Type: multipart/mixed; boundary=c\r\nContent-Transfer-Encoding: quoted-printable", "--c\r\nX: y\r\n"), true},
		"encoding with a comment":       {"Content-Type: multipart/mixed; boundary=c\r\nContent-Transfer-Encoding: 7bit (default)\r\n\r\n--c\r\nX: y\r\n\r\nb\r\n--c--\r\n", false},
		"unreadable encoding":           {multipart("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 7bit; x", "Subject: x\r\n\r\nb"), true},
		"identity message/rfc822":       {multipart("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 7BIT", "Subject: x\r\n\r\nb"), false},
		"two content types":             {multipart("Content-Type: multipart/mixed; boundary=c\r\nContent-Type: text/plain", "--c\r\nX: "+ü+"\r\n"), true},
		"quoted name beside boundary":   {"Content-Type: multipart/mixed; \"boundary\"=b; boundary=c\r\n\r\n--c\r\nX: y\r\n", true},
		"oversized encoding":            {multipart("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 7bit"+strings.Repeat("\r\n ", 4200), "Subject: x\r\n\r\nb"), true},
		"RFC 2231 boundary":             {"Content-Type: multipart/mixed; boundary*0=a; boundary*1=b\r\n\r\nbody\r\n", true},
		"unterminated comment":          {"Content-Type: multipart/mixed; boundary=b (x\r\n\r\nbody\r\n", true},
		"multipart without boundary":    {"Content-Type: multipart/mixed\r\n\r\nbody\r\n", true},
		"oversized Content-Type":        {"Content-Type: text/plain;" + strings.Repeat("\r\n x=y;", 900) + "\r\n\r\nbody\r\n", true},
		"digest default message":        {"Content-Type: multipart/digest; boundary=d\r\n\r\n--d\r\n\r\nSubject: " + ü + "\r\n\r\nx\r\n--d--\r\n", true},
		"digest explicit text":          {"Content-Type: multipart/digest; boundary=d\r\n\r\n--d\r\nContent-Type: text/plain\r\n\r\nSubject: " + ü + "\r\n--d--\r\n", false},
		"mixed has no default":          {"Content-Type: multipart/mixed; boundary=d\r\n\r\n--d\r\n\r\nSubject: " + ü + "\r\n--d--\r\n", false},
		"top header multi line":         {"Content-Type: multipart/mixed;\r\n\tboundary=q\r\nSubject: " + ü + "\r\n\r\n--q\r\nX: y\r\n\r\nb" + ü + "\r\n--q--\r\n", false},
	}

	for name, c := range cases {
		for _, size := range []int{1, 7, 1 << 20} {
			m := newMIMEScanner(cleanupwire.DefaultParse)

			for p := c.msg; p != ""; {
				n := min(size, len(p))
				m.scan([]byte(p[:n]))
				p = p[n:]
			}

			m.finish()

			if m.eight != c.want {
				t.Errorf("%s (chunks of %d): eight=%v, want %v", name, size, m.eight, c.want)
			}
		}
	}
}

// TestMIMEScannerDepth: structure beyond the bounds counts as
// internationalized, never as clean.
func TestMIMEScannerDepth(t *testing.T) {
	deep := func(levels int) string {
		var s strings.Builder

		s.WriteString("Content-Type: multipart/mixed; boundary=b0\r\n\r\n")

		for i := range levels {
			s.WriteString("--b" + strconv.Itoa(i) + "\r\nContent-Type: multipart/mixed; boundary=b" + strconv.Itoa(i+1) + "\r\n\r\n")
		}

		return s.String()
	}

	for levels, want := range map[int]bool{maxMIMEDepth - 2: false, maxMIMEDepth - 1: false, maxMIMEDepth: true} {
		m := newMIMEScanner(cleanupwire.DefaultParse)
		m.scan([]byte(deep(levels)))

		if m.eight != want {
			t.Errorf("%d nested parts: eight=%v, want %v", levels, m.eight, want)
		}
	}

	// Sibling messages are no nesting.
	siblings := "Content-Type: multipart/mixed; boundary=s\r\n\r\n" +
		strings.Repeat("--s\r\nContent-Type: message/rfc822\r\n\r\nSubject: x\r\n\r\nbody\r\n", 3*maxMIMEDepth) + "--s--\r\n"
	sib := newMIMEScanner(cleanupwire.DefaultParse)
	sib.scan([]byte(siblings))
	sib.finish()

	if sib.eight {
		t.Error("sibling messages counted as nested")
	}

	msgs := strings.Repeat("Content-Type: message/rfc822\r\n\r\n", maxMIMEDepth+1)
	m := newMIMEScanner(cleanupwire.DefaultParse)
	m.scan([]byte(msgs))

	if !m.eight {
		t.Error("nested messages beyond the bound counted as clean")
	}
}

// TestTLSRequiredTag (RFC 8689 §3, §4.1): exactly one TLS-Required field
// of the message's own header reading No, in any case and folded, tags
// the message; a second field, another value or the field in a body part
// does not.
func TestTLSRequiredTag(t *testing.T) {
	cases := map[string]bool{
		"TLS-Required: No\r\n\r\nbody\r\n":                                  true,
		"Subject: x\r\ntls-required:no\r\n\r\n":                             true,
		"TLS-Required:\r\n  NO \r\nSubject: x\r\n\r\n":                      true,
		"TLS-Required: No\r\nTLS-Required: No\r\n\r\n":                      false,
		"TLS-Required: Yes\r\n\r\n":                                         false,
		"TLS-Required: No thanks\r\n\r\n":                                   false,
		"X-TLS-Required: No\r\n\r\n":                                        false,
		"Subject: x\r\n\r\nTLS-Required: No\r\n":                            false,
		"Content-Type: message/rfc822\r\n\r\nTLS-Required: No\r\n\r\nx\r\n": false,
		// A field without a separator at the end of the
		// content counts, and an incomplete value never grants the tag.
		"TLS-Required: No\r\n":                                           true,
		"TLS-Required: No\r\nTLS-Required: No\r\n":                       false,
		"TLS-Required: No\r\nTLS-Required: No":                           false,
		"TLS-Required: No" + strings.Repeat("\r\n ", 4200) + "x\r\n\r\n": false,
		"TLS-Required: No" + strings.Repeat(" ", 1100) + "x\r\n\r\n":     false,
	}

	for msg, want := range cases {
		m := newMIMEScanner(cleanupwire.DefaultParse)
		m.scan([]byte(msg))
		m.finish()

		if m.tlsOptional() != want {
			t.Errorf("%q: %v, want %v", msg, m.tlsOptional(), want)
		}
	}
}
