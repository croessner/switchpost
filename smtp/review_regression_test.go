package smtp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// Regression tests for the first code review of the codecs.

// TestDataReaderDifferential compares DataReader with a reference for every
// input of up to 9 octets over {CR, LF, '.', 'a'}: the genuine terminator is
// the first CRLF "." CRLF in CRLF+input. Adopted from the reviewer's probe.
func TestDataReaderDifferential(t *testing.T) {
	if testing.Short() {
		t.Skip("exhaustive enumeration")
	}

	alphabet := []byte{'\r', '\n', '.', 'a'}

	var gen func(n int, cur []byte)

	gen = func(n int, cur []byte) {
		checkDifferential(t, cur)

		if n == 0 {
			return
		}

		for _, c := range alphabet {
			gen(n-1, append(cur[:len(cur):len(cur)], c))
		}
	}

	gen(9, nil)
}

func checkDifferential(t *testing.T, in []byte) {
	full := append([]byte("\r\n"), in...)
	k := bytes.Index(full, []byte("\r\n.\r\n"))

	input := in
	if k >= 0 {
		input = append(append([]byte{}, in[:k+3]...), "QUIT\r\n"...)
	}

	r := NewReader(bytes.NewReader(input), 16)

	d, err := r.DataReader(DataOptions{MaxSize: 1 << 20, DiscardBudget: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}

	got, rerr := io.ReadAll(d)

	if k < 0 {
		if !errors.Is(rerr, ErrSyncLost) || d.Terminated() {
			t.Fatalf("%q: no terminator but err=%v terminated=%v", in, rerr, d.Terminated())
		}

		return
	}

	if !d.Terminated() || r.Offset() != int64(k+3) {
		t.Fatalf("%q: terminated=%v consumed %d, want %d", in, d.Terminated(), r.Offset(), k+3)
	}

	if line, err := r.ReadLine(MaxCommandLine, 0); err != nil || string(line) != "QUIT" {
		t.Fatalf("%q: next line %q %v", in, line, err)
	}

	content := full[2 : k+2]
	clean := canonicalCRLF(content)

	if clean != (rerr == nil) || errors.Is(rerr, ErrSyncLost) {
		t.Fatalf("%q: clean=%v err=%v", in, clean, rerr)
	}

	if want := unstuff(content); clean && (!bytes.Equal(got, want) || d.N() != int64(len(want))) {
		t.Fatalf("%q: got %q want %q N=%d", in, got, want, d.N())
	}
}

// canonicalCRLF reports whether every CR is followed by LF and every LF is
// preceded by CR.
func canonicalCRLF(b []byte) bool {
	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			return false
		}

		if c == '\r' && (i+1 >= len(b) || b[i+1] != '\n') {
			return false
		}
	}

	return true
}

// unstuff removes one leading dot per CRLF line, the reference for
// RFC 5321 §4.5.2.
func unstuff(content []byte) []byte {
	var want []byte

	for _, l := range bytes.SplitAfter(content, []byte("\r\n")) {
		if len(l) > 0 && l[0] == '.' {
			l = l[1:]
		}

		want = append(want, l...)
	}

	return want
}

func TestDataReaderReturnsAvailableContent(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	go func() { _, _ = pw.Write([]byte("abc\r\n")) }()

	d, err := NewReader(pr, 0).DataReader(defaultData())
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)

	go func() {
		n, _ := d.Read(make([]byte, 64))
		done <- n
	}()

	select {
	case n := <-done:
		if n != 5 {
			t.Fatalf("n = %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read waited for a full buffer")
	}
}

type failingWriter struct{ after int }

var errWrite = errors.New("write failed")

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errWrite
	}

	f.after--

	return len(p), nil
}

func TestWriteFailuresLoseSync(t *testing.T) {
	check := func(name string, err error) {
		t.Helper()

		if !errors.Is(err, ErrSyncLost) || !errors.Is(err, errWrite) {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, err := Reply{Code: 250}.Encode(&failingWriter{})
	check("Encode", err)

	check("EncodeCommand", EncodeCommand(&failingWriter{}, "NOOP", "", Extensions{}))

	w := NewDataWriter(&failingWriter{})
	_, err = w.Write([]byte("a\r\n"))
	check("DataWriter.Write", err)
	check("DataWriter.Close after failure", w.Close())

	w = NewDataWriter(&failingWriter{after: 1})
	if _, err := w.Write([]byte("a\r\n")); err != nil {
		t.Fatal(err)
	}

	check("DataWriter.Close", w.Close())
}

func TestDataReaderIOErrorIsStickyAndBusy(t *testing.T) {
	r := NewReader(io.MultiReader(strings.NewReader("a\r\n"), &errReader{}), 0)

	d, err := r.DataReader(defaultData())
	if err != nil {
		t.Fatal(err)
	}

	_, err = io.ReadAll(d)
	if KindOf(err) != KindIO || !errors.Is(err, ErrSyncLost) {
		t.Fatalf("err = %v", err)
	}

	if _, again := d.Read(make([]byte, 4)); KindOf(again) != KindIO {
		t.Fatalf("not sticky: %v", again)
	}

	if _, err := r.ReadLine(MaxCommandLine, 0); KindOf(err) != KindReaderBusy {
		t.Fatalf("command read after a broken DATA: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errWrite }

func TestEncodersEnforceLineLimits(t *testing.T) {
	var b bytes.Buffer

	if err := EncodeCommand(&b, "NOOP", strings.Repeat("x", 505), Extensions{}); err != nil {
		t.Fatalf("512-octet line: %v", err)
	}

	if err := EncodeCommand(&b, "NOOP", strings.Repeat("x", 506), Extensions{}); KindOf(err) != KindLineTooLong {
		t.Fatalf("513-octet line: %v", err)
	}

	long := Path{Local: strings.Repeat("l", 64), Domain: strings.Repeat("d", 60) + "." + strings.Repeat("e", 60) + "." + strings.Repeat("f", 60)}
	params := []Param{{Keyword: "SIZE", Value: "12345678901234567890", HasValue: true}, {Keyword: "X-PAD", Value: strings.Repeat("p", 236), HasValue: true}}

	b.Reset()

	if err := EncodeMail(&b, long, params, Extensions{}); KindOf(err) != KindLineTooLong || b.Len() != 0 {
		t.Fatalf("MAIL over 512 without SIZE: %v", err)
	}

	if err := EncodeMail(&b, long, params, Extensions{Size: true}); err != nil {
		t.Fatalf("MAIL within 538 with SIZE: %v (%d octets)", err, b.Len())
	}
}

func TestParseCommandRefuses8BitOutsideAddresses(t *testing.T) {
	for _, verb := range []string{"EHLO", "HELO", "AUTH", "VRFY", "EXPN", "NOOP", "HELP", "BDAT"} {
		if _, err := ParseCommand([]byte(verb + " caf\xc3\xa9")); KindOf(err) != KindNonASCII {
			t.Errorf("%s: %v", verb, err)
		}
	}

	for _, verb := range []string{"MAIL", "RCPT", "mail"} {
		if _, err := ParseCommand([]byte(verb + " FROM:<\xc3\xbc@x>")); err != nil {
			t.Errorf("%s: %v", verb, err)
		}
	}
}

func TestRenderedLenEmptyLines(t *testing.T) {
	for _, tc := range []struct {
		e    EnhancedCode
		text string
		last bool
		want string
	}{
		{EnhancedCode{}, "", true, "250\r\n"},
		{EnhancedCode{}, "", false, "250-\r\n"},
		{EnhancedCode{}, "x", false, "250-x\r\n"},
		{EnhancedCode{2, 0, 0}, "", false, "250-2.0.0\r\n"},
		{EnhancedCode{2, 0, 0}, "", true, "250 2.0.0\r\n"},
	} {
		if got := RenderedLen(tc.e, tc.text, tc.last); got != len(tc.want) {
			t.Errorf("%q: %d", tc.want, got)
		}
	}
}

func TestReadReplySmallMaxLine(t *testing.T) {
	rp, err := NewReader(strings.NewReader("250 "+strings.Repeat("a", 500)+"\r\n"), 0).ReadReply(ReplyOptions{MaxLine: 1})
	if err != nil || rp.Code != 250 {
		t.Fatalf("%+v %v", rp, err)
	}
}

func TestLongULabelAccepted(t *testing.T) {
	ulabel := strings.Repeat("\xe4\xb8\xad", 22) // 66 octets, 22 CJK characters
	if _, err := ParseMailFrom("FROM:<a@"+ulabel+".example> SMTPUTF8", MailOptions{SMTPUTF8Offered: true}); err != nil {
		t.Fatalf("long U-label: %v", err)
	}
}

func TestAddressGrammarRejects(t *testing.T) {
	for _, arg := range []string{
		`FROM:<"a\`, `FROM:<"a\` + "\x01" + `"@b.example>`, `FROM:<"ab@b.example>`, `FROM:<"a"b@b.example>`,
		"FROM:<\"a\x7f\"@b.example>", "FROM:<@>", "FROM:<@,@b:c@d>", "FROM:<@b,c@d>", "FROM:<@b:>",
		"FROM:<a@[1.2.3]>", "FROM:<a@[1.2.3.4.5]>", "FROM:<a@[1.2.3.a]>", "FROM:<a@[1.2.3.1234]>", "FROM:<a@[]>",
		"FROM:<a@[1.2.3.4>", "FROM:<a@[tag:]>", "FROM:<a@[tag:a]b]>", "FROM:<a@[IPv6:zz::1]>", "FROM:<a@[-tag:x]>",
		"FROM:<a@b-c-.example>", "FROM:<a@-.example>", "FROM:<a@.example>", "FROM:<a@b.example> =x", "FROM:<a@b.example> ",
		"FROM:<a b@c.example>", "FROM:<a@b_c.example>", "FROM:", "FROM:<",
	} {
		if _, err := ParseMailFrom(arg, MailOptions{SMTPUTF8Offered: true}); err == nil {
			t.Errorf("%q accepted", arg)
		}
	}
}
