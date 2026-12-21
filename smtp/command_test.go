package smtp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestParseCommand(t *testing.T) {
	good := map[string]Command{
		"QUIT":                 {Verb: "QUIT"},
		"quit":                 {Verb: "QUIT"},
		"EHLO mx.example":      {Verb: "EHLO", Arg: "mx.example", HasArg: true},
		"MAIL FROM:<a@b>":      {Verb: "MAIL", Arg: "FROM:<a@b>", HasArg: true},
		"MAIL FROM:<\xc3\xbc>": {Verb: "MAIL", Arg: "FROM:<\xc3\xbc>", HasArg: true},
		"NOOP  x":              {Verb: "NOOP", Arg: " x", HasArg: true},
	}

	for in, want := range good {
		got, err := ParseCommand([]byte(in))
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}

	for _, in := range []string{"", " QUIT", "QUIT ", "NOOP x ", "QU1T", "QUIT\t", "MAIL\x00FROM", "RSET\x7f", "HELO a\x1bb", "DATA\r"} {
		if _, err := ParseCommand([]byte(in)); KindOf(err) != KindSyntax {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestNoArgument(t *testing.T) {
	data, _ := ParseCommand([]byte("DATA"))
	dataX, _ := ParseCommand([]byte("DATA x"))

	if NoArgument(data) != nil || KindOf(NoArgument(dataX)) != KindUnexpectedArgument {
		t.Fatal("NoArgument")
	}
}

func TestCheckCommandLength(t *testing.T) {
	cases := []struct {
		verb string
		n    int
		ext  Extensions
		ok   bool
	}{
		{"NOOP", 512, Extensions{}, true},
		{"NOOP", 513, Extensions{Size: true, SMTPUTF8: true}, false},
		{"MAIL", 513, Extensions{}, false},
		{"MAIL", 538, Extensions{Size: true}, true},
		{"MAIL", 539, Extensions{Size: true}, false},
		{"MAIL", 548, Extensions{Size: true, SMTPUTF8: true}, true},
		{"MAIL", 549, Extensions{Size: true, SMTPUTF8: true}, false},
		{"RCPT", 513, Extensions{Size: true, SMTPUTF8: true}, false},
	}

	for _, tc := range cases {
		if err := CheckCommandLength(tc.verb, tc.n, tc.ext); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestParseMailFrom(t *testing.T) {
	local64 := strings.Repeat("l", 64)
	label := strings.Repeat("d", 63)
	domain255 := label + "." + label + "." + label + "." + label // 255
	domain252 := domain255[:252]

	good := []struct {
		arg  string
		utf8 bool
		path string
		n    int // number of parameters
	}{
		{"FROM:<>", false, "<>", 0},
		{"from:<a@b.example>", false, "<a@b.example>", 0},
		{"FROM:<a.b+c@x-y.example> SIZE=100 BODY=8BITMIME", false, "<a.b+c@x-y.example>", 2},
		{"FROM:<@r1.example,@r2.example:user@d.example>", false, "<user@d.example>", 0},
		{`FROM:<"a b\"c"@d.example>`, false, `<"a b\"c"@d.example>`, 0},
		{"FROM:<a@[192.0.2.1]>", false, "<a@[192.0.2.1]>", 0},
		{"FROM:<a@[IPv6:2001:db8::1]>", false, "<a@[IPv6:2001:db8::1]>", 0},
		{"FROM:<a@[x-tag:content]>", false, "<a@[x-tag:content]>", 0},
		{"FROM:<" + local64 + "@b.example>", false, "", 0},
		{"FROM:<a@" + domain252 + ">", false, "", 0},
		{"FROM:<\xc3\xbc@b\xc3\xa4r.example> SMTPUTF8", true, "<\xc3\xbc@b\xc3\xa4r.example>", 1},
		{"FROM:<a@b.example> SMTPUTF8", true, "<a@b.example>", 1},
		{"FROM:<a@b.example> X-OPT=caf\xc3\xa9 SMTPUTF8", true, "<a@b.example>", 2},
		{"FROM:<a@1.example>", false, "<a@1.example>", 0},
	}

	for _, tc := range good {
		m, err := ParseMailFrom(tc.arg, MailOptions{SMTPUTF8Offered: tc.utf8})
		if err != nil || (tc.path != "" && m.Path.String() != tc.path) || len(m.Params) != tc.n {
			t.Errorf("%q: %+v %v", tc.arg, m, err)
		}
	}

	bad := []struct {
		arg  string
		utf8 bool
		kind Kind
	}{
		{"FROM: <a@b.example>", false, KindSyntax},
		{"FROM:a@b.example", false, KindSyntax},
		{"FROM:<a@b.example", false, KindSyntax},
		{"FROM:<a@b.example>x", false, KindSyntax},
		{"FROM:<a@b.example>  SIZE=1", false, KindSyntax},
		{"FROM:<a@b.example> SIZE=1 size=2", false, KindDuplicateParameter},
		{"FROM:<a@b.example> -X", false, KindSyntax},
		{"FROM:<a@b.example> X=", false, KindSyntax},
		{"FROM:<a@b.example> X=a=b", false, KindSyntax},
		{"FROM:<a@-b.example>", false, KindSyntax},
		{"FROM:<a@b-.example>", false, KindSyntax},
		{"FROM:<a@b..example>", false, KindSyntax},
		{"FROM:<a@b.example.>", false, KindSyntax},
		{"FROM:<.a@b.example>", false, KindSyntax},
		{"FROM:<a.@b.example>", false, KindSyntax},
		{"FROM:<a..b@b.example>", false, KindSyntax},
		{"FROM:<@b.example>", false, KindSyntax},
		{"FROM:<a>", false, KindSyntax},
		{"FROM:<a@[256.0.0.1]>", false, KindSyntax},
		{"FROM:<a@[IPv6:fe80::1%eth0]>", false, KindSyntax},
		{"FROM:<a@[IPv6:192.0.2.1]>", false, KindSyntax},
		{"FROM:<a@[x-:y]>", false, KindSyntax},
		{"FROM:<@r1.example:>", false, KindSyntax},
		{"FROM:<@r1.example,user@d.example>", false, KindSyntax},
		{"FROM:<" + local64 + "l@d.example>", false, KindLocalPartTooLong},
		{"FROM:<a@" + domain255[:254] + ".d>", false, KindDomainTooLong},
		{"FROM:<a@" + strings.Repeat("l", 64) + ".example>", false, KindSyntax},
		{"FROM:<a@" + domain252 + "d>", false, KindPathTooLong},
		{"FROM:<\xc3\xbc@b.example>", false, KindNonASCII},
		{"FROM:<\xc3\xbc@b.example>", true, KindSMTPUTF8Required},
		{"FROM:<a@b.example> SMTPUTF8", false, KindSMTPUTF8NotOffered},
		{"FROM:<a@b.example> SMTPUTF8=1", true, KindSyntax},
		{"FROM:<\xff@b.example> SMTPUTF8", true, KindSyntax},
		{"FROM:<a@b.example> X=caf\xc3\xa9", true, KindSMTPUTF8Required},
		{"FROM:<a@b.example> X=caf\xc3\xa9", false, KindNonASCII},
		{"FROM:<\xff@b.example>", false, KindSyntax},
		{"TO:<a@b.example>", false, KindSyntax},
	}

	for _, tc := range bad {
		if _, err := ParseMailFrom(tc.arg, MailOptions{SMTPUTF8Offered: tc.utf8}); KindOf(err) != tc.kind {
			t.Errorf("%q (utf8 %v): %v, want %v", tc.arg, tc.utf8, err, tc.kind)
		}
	}
}

func TestPathLengthLimit(t *testing.T) {
	// <@r.example:local@domain> with the total at exactly 256 octets.
	route := "@" + strings.Repeat("r", 60) + ".example:"
	local := strings.Repeat("l", 64)
	domain := func(n int) string { return strings.Repeat("d", 60) + "." + strings.Repeat("e", n) }
	fixed := 2 + len(route) + len(local) + 1 + 61

	at := "FROM:<" + route + local + "@" + domain(256-fixed) + ">"
	if _, err := ParseMailFrom(at, MailOptions{}); err != nil {
		t.Fatalf("256-octet path: %v", err)
	}

	past := "FROM:<" + route + local + "@" + domain(257-fixed) + ">"
	if _, err := ParseMailFrom(past, MailOptions{}); KindOf(err) != KindPathTooLong {
		t.Fatalf("257-octet path: %v", err)
	}
}

func TestParseRcptTo(t *testing.T) {
	good := []struct {
		arg        string
		utf8       bool
		path       string
		postmaster bool
	}{
		{"TO:<Postmaster>", false, "<Postmaster>", true},
		{"to:<postmaster>", false, "<postmaster>", true},
		{"TO:<POSTMASTER@mx.example>", false, "<POSTMASTER@mx.example>", true},
		{"TO:<b@c.example> NOTIFY=NEVER", false, "<b@c.example>", false},
		{"TO:<\xc3\xbc@c.example>", true, "<\xc3\xbc@c.example>", false},
	}

	for _, tc := range good {
		r, err := ParseRcptTo(tc.arg, RcptOptions{SMTPUTF8: tc.utf8})
		if err != nil || r.Path.String() != tc.path || r.Path.Postmaster != tc.postmaster {
			t.Errorf("%q: %+v %v", tc.arg, r, err)
		}
	}

	bad := map[string]Kind{
		"TO:<>":                   KindNullPathNotAllowed,
		"TO: <b@c.example>":       KindSyntax,
		"TO:<\xc3\xbc@c.example>": KindNonASCII,
		"TO:<\xff@c.example>":     KindSyntax,
		"FROM:<b@c.example>":      KindSyntax,
		"TO:<Postmaster> X=1 x=2": KindDuplicateParameter,
		"TO:<Postmaster>x":        KindSyntax,
	}

	for arg, kind := range bad {
		if _, err := ParseRcptTo(arg, RcptOptions{}); KindOf(err) != kind {
			t.Errorf("%q: %v, want %v", arg, err, kind)
		}
	}
}

func TestParseSize(t *testing.T) {
	for v, want := range map[string]uint64{"0": 0, "1000": 1000, "18446744073709551615": 1<<64 - 1} {
		if got, err := ParseSize(v); err != nil || got != want {
			t.Errorf("%q: %d %v", v, got, err)
		}
	}

	for _, v := range []string{"", "-1", "1e3", "18446744073709551616", "000000000000000000000", "99999999999999999999"} {
		if _, err := ParseSize(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestEncoders(t *testing.T) {
	var b bytes.Buffer

	from := Path{Local: "a", Domain: "b.example"}
	if err := encMail(&b, from, []Param{{Keyword: "SIZE", Value: "10", HasValue: true}}); err != nil {
		t.Fatal(err)
	}

	if err := encRcpt(&b, Path{Local: "Postmaster", Postmaster: true}, nil, false); err != nil {
		t.Fatal(err)
	}

	if err := encMail(&b, Path{Null: true}, nil); err != nil {
		t.Fatal(err)
	}

	if err := encCmd(&b, "DATA", ""); err != nil {
		t.Fatal(err)
	}

	want := "MAIL FROM:<a@b.example> SIZE=10\r\nRCPT TO:<Postmaster>\r\nMAIL FROM:<>\r\nDATA\r\n"
	if b.String() != want {
		t.Fatalf("wrote %q", b.String())
	}

	b.Reset()

	injections := []func() error{
		func() error { return encMail(&b, Path{Local: "a\r\nRSET", Domain: "b.example"}, nil) },
		func() error { return encMail(&b, Path{Local: "a", Domain: "b.example>\r\nRSET"}, nil) },
		func() error { return encMail(&b, Path{Local: `"x>y"`, Domain: "b.example"}, nil) },
		func() error {
			return encMail(&b, from, []Param{{Keyword: "SIZE", Value: "1\r\nRSET", HasValue: true}})
		},
		func() error { return encMail(&b, from, []Param{{Keyword: "A B"}}) },
		func() error { return encMail(&b, Path{Local: "\xc3\xbc", Domain: "b.example"}, nil) },
		func() error { return encRcpt(&b, Path{Null: true}, nil, false) },
		func() error { return encRcpt(&b, Path{Local: "\xc3\xbc", Domain: "b.example"}, nil, false) },
		func() error { return encCmd(&b, "NOOP", "x\r\nRSET") },
		func() error { return encCmd(&b, "NO OP", "") },
		func() error { return encCmd(&b, "NOOP", "x ") },
	}

	for i, f := range injections {
		if err := f(); err == nil {
			t.Errorf("injection %d accepted", i)
		}
	}

	if b.Len() != 0 {
		t.Fatalf("bytes written on error: %q", b.String())
	}

	utf8From := Path{Local: "\xc3\xbc", Domain: "b.example"}
	if err := encMail(&b, utf8From, []Param{{Keyword: "SMTPUTF8"}}); err != nil {
		t.Fatalf("SMTPUTF8 MAIL: %v", err)
	}
}

func FuzzParseCommandAndAddresses(f *testing.F) {
	for _, s := range []string{"MAIL FROM:<a@b.example> SIZE=1", "RCPT TO:<Postmaster>", "MAIL FROM:<@a,@b:c@d>", `RCPT TO:<"a\"b"@[IPv6:::1]>`, "DATA"} {
		f.Add([]byte(s), true)
	}

	f.Fuzz(func(t *testing.T, line []byte, utf8 bool) {
		cmd, err := ParseCommand(line)
		if err != nil {
			return
		}

		var path Path

		switch cmd.Verb {
		case "MAIL":
			m, err := ParseMailFrom(cmd.Arg, MailOptions{SMTPUTF8Offered: utf8})
			if err != nil {
				checkErrorText(t, err)

				return
			}

			path = m.Path
		case "RCPT":
			r, err := ParseRcptTo(cmd.Arg, RcptOptions{SMTPUTF8: utf8})
			if err != nil {
				checkErrorText(t, err)

				return
			}

			path = r.Path
		default:
			return
		}

		if len(path.Local) > MaxLocalPart || len(path.Domain) > MaxDomain || len(path.String()) > MaxPath {
			t.Fatalf("limits not enforced: %q", path.String())
		}

		if strings.ContainsAny(path.String(), "\r\n\x00 ") && !strings.HasPrefix(path.Local, `"`) {
			t.Fatalf("unsafe octet in accepted path %q", path.String())
		}
	})
}

// checkErrorText asserts that a parser error consists of its kind and
// offset only, so it cannot carry input octets.
func checkErrorText(t *testing.T, err error) {
	t.Helper()

	var pe *ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("unclassified error %v", err)
	}

	if want := fmt.Sprintf("smtp: %s at octet %d", pe.Kind, pe.Offset); err.Error() != want {
		t.Fatalf("error text %q carries more than kind and offset", err.Error())
	}
}

func encMail(w io.Writer, p Path, params []Param) error {
	return EncodeMail(w, p, params, Extensions{})
}

func encRcpt(w io.Writer, p Path, params []Param, utf8 bool) error {
	return EncodeRcpt(w, p, params, utf8, Extensions{})
}

func encCmd(w io.Writer, verb, arg string) error { return EncodeCommand(w, verb, arg, Extensions{}) }

// TestCanonicalLocal: equivalent quoted spellings of a local part compare
// equal; a quoted dot-string loses its quotes (RFC 5321 §4.1.2).
func TestCanonicalLocal(t *testing.T) {
	for in, want := range map[string]string{
		"anna": "anna", `"anna"`: "anna", `"an\na"`: "anna", `"sales team"`: `"sales team"`, `"sales\ team"`: `"sales team"`,
		`"a\"b"`: `"a\"b"`, `"a\\b"`: `"a\\b"`, `"a..b"`: `"a..b"`, `".a"`: `".a"`, `"a.b"`: "a.b", `""`: `""`, `"ü"`: "ü",
	} {
		if got := CanonicalLocal(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
