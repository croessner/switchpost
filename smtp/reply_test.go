package smtp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParseEnhanced(t *testing.T) {
	good := map[string]EnhancedCode{
		"2.0.0":     {2, 0, 0},
		"5.1.1":     {5, 1, 1},
		"4.7.999":   {4, 7, 999},
		"5.999.0":   {5, 999, 0},
		"2.10.123":  {2, 10, 123},
		"4.4.7":     {4, 4, 7},
		"5.7.26":    {5, 7, 26},
		"2.6.0":     {2, 6, 0},
		"5.5.2":     {5, 5, 2},
		"4.3.0":     {4, 3, 0},
		"5.3.4":     {5, 3, 4},
		"2.1.5":     {2, 1, 5},
		"5.6.7":     {5, 6, 7},
		"4.2.2":     {4, 2, 2},
		"5.2.3":     {5, 2, 3},
		"4.5.3":     {4, 5, 3},
		"5.4.4":     {5, 4, 4},
		"2.7.0":     {2, 7, 0},
		"5.7.1":     {5, 7, 1},
		"4.7.0":     {4, 7, 0},
		"5.1.10":    {5, 1, 10},
		"4.1.8":     {4, 1, 8},
		"2.0.999":   {2, 0, 999},
		"5.999.999": {5, 999, 999},
	}

	for s, want := range good {
		got, err := ParseEnhanced(s)
		if err != nil || got != want || got.String() != s {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}

	for _, s := range []string{"", "3.0.0", "1.0.0", "6.0.0", "2.01.0", "2.0.00", "2.1000.0", "2.0", "2.0.0.0", "02.0.0", "2.a.0", "2..0", "x.y.z", "2.0.-1"} {
		if _, err := ParseEnhanced(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestEncodeFixtures(t *testing.T) {
	cases := []struct {
		reply Reply
		want  string
	}{
		{Reply{Code: 250}, "250\r\n"},
		{Reply{Code: 250, Lines: []string{"OK"}}, "250 OK\r\n"},
		{Reply{Code: 250, Enhanced: EnhancedCode{2, 1, 5}, Lines: []string{"ok"}}, "250 2.1.5 ok\r\n"},
		{Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}}, "250 2.0.0\r\n"},
		{Reply{Code: 250, Lines: []string{"mx.example", "PIPELINING", "8BITMIME"}}, "250-mx.example\r\n250-PIPELINING\r\n250 8BITMIME\r\n"},
		{Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"denied", "see\tpolicy"}}, "550-5.7.1 denied\r\n550 5.7.1 see\tpolicy\r\n"},
		{Reply{Code: 354, Lines: []string{"End data with <CR><LF>.<CR><LF>"}}, "354 End data with <CR><LF>.<CR><LF>\r\n"},
		{Reply{Code: 220, Lines: []string{"", "x"}}, "220-\r\n220 x\r\n"},
	}

	for _, tc := range cases {
		var b bytes.Buffer

		n, err := tc.reply.Encode(&b)
		if err != nil || b.String() != tc.want || n != int64(len(tc.want)) {
			t.Errorf("%+v: %q n=%d err=%v", tc.reply, b.String(), n, err)
		}
	}
}

func TestEncodeRejectsAndWritesNothing(t *testing.T) {
	cases := map[string]struct {
		reply Reply
		kind  Kind
	}{
		"code 199":           {Reply{Code: 199}, KindReplyCode},
		"code 560":           {Reply{Code: 560}, KindReplyCode},
		"code 260":           {Reply{Code: 260}, KindReplyCode},
		"code 600":           {Reply{Code: 600}, KindReplyCode},
		"CR in text":         {Reply{Code: 250, Lines: []string{"a\rb"}}, KindReplyText},
		"LF in text":         {Reply{Code: 250, Lines: []string{"ok", "a\nRSET"}}, KindReplyText},
		"NUL in text":        {Reply{Code: 250, Lines: []string{"a\x00"}}, KindReplyText},
		"8-bit text":         {Reply{Code: 250, Lines: []string{"caf\xe9"}}, KindReplyText},
		"DEL":                {Reply{Code: 250, Lines: []string{"\x7f"}}, KindReplyText},
		"enhanced on 3xx":    {Reply{Code: 354, Enhanced: EnhancedCode{2, 0, 0}}, KindEnhancedCode},
		"class mismatch":     {Reply{Code: 550, Enhanced: EnhancedCode{4, 1, 1}}, KindEnhancedCode},
		"invalid enhanced":   {Reply{Code: 250, Enhanced: EnhancedCode{2, 1000, 0}}, KindEnhancedCode},
		"line one past 512":  {Reply{Code: 250, Lines: []string{strings.Repeat("a", 508)}}, KindReplyTooLong},
		"enhanced past 512":  {Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{strings.Repeat("a", 502)}}, KindReplyTooLong},
		"second line bad":    {Reply{Code: 250, Lines: []string{"ok", strings.Repeat("a", 600)}}, KindReplyTooLong},
		"negative enhanced":  {Reply{Code: 250, Enhanced: EnhancedCode{2, -1, 0}}, KindEnhancedCode},
		"class 3 enhanced 2": {Reply{Code: 334, Enhanced: EnhancedCode{3, 0, 0}}, KindEnhancedCode},
	}

	for name, tc := range cases {
		var b bytes.Buffer

		_, err := tc.reply.Encode(&b)
		if KindOf(err) != tc.kind || b.Len() != 0 {
			t.Errorf("%s: err=%v written=%q", name, err, b.String())
		}
	}
}

func TestRenderedLenMatchesEncodeAtLimit(t *testing.T) {
	for _, e := range []EnhancedCode{{}, {2, 0, 0}, {5, 7, 26}} {
		text := strings.Repeat("a", MaxReplyLine-RenderedLen(e, "", true))
		if e.IsZero() {
			text = text[:len(text)-1] // the SP separator appears with text
		} else {
			text = text[:len(text)-1]
		}

		var b bytes.Buffer

		code := 250
		if !e.IsZero() {
			code = e.Class*100 + 50
		}

		rp := Reply{Code: code, Enhanced: e, Lines: []string{text}}
		if _, err := rp.Encode(&b); err != nil || b.Len() != MaxReplyLine || RenderedLen(e, text, true) != MaxReplyLine {
			t.Fatalf("%v: len=%d rendered=%d err=%v", e, b.Len(), RenderedLen(e, text, true), err)
		}

		rp.Lines = []string{text + "a"}
		if _, err := rp.Encode(io.Discard); KindOf(err) != KindReplyTooLong {
			t.Fatalf("%v: one past the limit: %v", e, err)
		}
	}
}

func readReply(t *testing.T, in string, o ReplyOptions) (Reply, error) {
	t.Helper()

	var (
		first    Reply
		firstErr error
	)

	for name, src := range readers(in) {
		rp, err := NewReader(src, 16).ReadReply(o)
		if name == "whole" {
			first, firstErr = rp, err
		}

		if KindOf(err) != KindOf(firstErr) && firstErr != nil {
			t.Fatalf("%s: chunking changed the error: %v vs %v", name, err, firstErr)
		}
	}

	return first, firstErr
}

func TestReadReplyFixtures(t *testing.T) {
	cases := []struct {
		in       string
		enhanced bool
		want     Reply
	}{
		{"250 OK\r\n", false, Reply{Code: 250, Lines: []string{"OK"}}},
		{"250\r\n", false, Reply{Code: 250, Lines: []string{""}}},
		{"250-mx.example\r\n250-8BITMIME\r\n250 SIZE 1000\r\n", false, Reply{Code: 250, Lines: []string{"mx.example", "8BITMIME", "SIZE 1000"}}},
		{"250\tok\r\n", false, Reply{}}, // HT is not a separator
		{"250 caf\xe9\r\n", false, Reply{Code: 250, Lines: []string{"caf\xe9"}}},
		{"571 x\r\n", false, Reply{Code: 571, Lines: []string{"x"}}},
		{"599 x\r\n", false, Reply{Code: 599, Lines: []string{"x"}}},
		{"250 2.1.5 ok\r\n", true, Reply{Code: 250, Enhanced: EnhancedCode{2, 1, 5}, Lines: []string{"2.1.5 ok"}}},
		{"250 2.1.5 ok\r\n", false, Reply{Code: 250, Lines: []string{"2.1.5 ok"}}},
		{"220 2.0.0.example ESMTP\r\n", true, Reply{Code: 220, Lines: []string{"2.0.0.example ESMTP"}}},
		{"354 2.0.0 go\r\n", true, Reply{Code: 354, Lines: []string{"2.0.0 go"}}},
		{"550 4.1.1 x\r\n", true, Reply{Code: 550, Enhanced: EnhancedCode{4, 1, 1}, Lines: []string{"4.1.1 x"}, EnhancedMismatch: true}},
		{"250-2.1.0 a\r\n250 2.1.5 b\r\n", true, Reply{Code: 250, Enhanced: EnhancedCode{2, 1, 0}, Lines: []string{"2.1.0 a", "2.1.5 b"}, EnhancedMismatch: true}},
		{"250-8BITMIME\r\n250 2.0.0 ok\r\n", true, Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"8BITMIME", "2.0.0 ok"}}},
	}

	for _, tc := range cases {
		rp, err := readReply(t, tc.in, ReplyOptions{Enhanced: tc.enhanced})
		if tc.want.Code == 0 {
			if !errors.Is(err, ErrReplySyncLost) {
				t.Errorf("%q: err=%v", tc.in, err)
			}

			continue
		}

		if err != nil || rp.Code != tc.want.Code || rp.Enhanced != tc.want.Enhanced ||
			rp.EnhancedMismatch != tc.want.EnhancedMismatch || strings.Join(rp.Lines, "|") != strings.Join(tc.want.Lines, "|") {
			t.Errorf("%q: got %+v err=%v, want %+v", tc.in, rp, err, tc.want)
		}
	}
}

func TestReadReplyFailuresAreUncertain(t *testing.T) {
	cases := map[string]io.Reader{
		"empty":            strings.NewReader(""),
		"partial code":     strings.NewReader("25"),
		"partial line":     strings.NewReader("250 ok"),
		"deadline":         iotest.ErrReader(os.ErrDeadlineExceeded),
		"bare LF":          strings.NewReader("250 ok\n"),
		"150":              strings.NewReader("150 x\r\n"),
		"code change":      strings.NewReader("250-a\r\n251 b\r\n"),
		"letters":          strings.NewReader("2x0 a\r\n"),
		"bad separator":    strings.NewReader("250_ok\r\n"),
		"continuation EOF": strings.NewReader("250-a\r\n"),
		"too long":         strings.NewReader("250 " + strings.Repeat("a", 3000) + "\r\n"),
		"too many lines":   strings.NewReader(strings.Repeat("250-a\r\n", 129) + "250 b\r\n"),
	}

	for name, src := range cases {
		_, err := NewReader(src, 0).ReadReply(ReplyOptions{})
		if !errors.Is(err, ErrReplySyncLost) || !errors.Is(err, ErrSyncLost) || errors.Is(err, io.EOF) {
			t.Errorf("%s: err=%v", name, err)
		}
	}

	_, err := NewReader(iotest.ErrReader(os.ErrDeadlineExceeded), 0).ReadReply(ReplyOptions{})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("deadline not wrapped: %v", err)
	}
}

func TestReadReplyLeavesNextReplyBuffered(t *testing.T) {
	r := NewReader(strings.NewReader("250 a\r\n354 go\r\n"), 0)

	if rp, err := r.ReadReply(ReplyOptions{}); err != nil || rp.Code != 250 {
		t.Fatalf("%+v %v", rp, err)
	}

	if rp, err := r.ReadReply(ReplyOptions{}); err != nil || rp.Code != 354 {
		t.Fatalf("%+v %v", rp, err)
	}
}

func TestEncodeReadRoundTrip(t *testing.T) {
	rp := Reply{Code: 451, Enhanced: EnhancedCode{4, 3, 0}, Lines: []string{"try", "again later"}}

	var b bytes.Buffer
	if _, err := rp.Encode(&b); err != nil {
		t.Fatal(err)
	}

	got, err := NewReader(&b, 0).ReadReply(ReplyOptions{Enhanced: true})
	if err != nil || got.Code != 451 || got.Enhanced != rp.Enhanced || got.EnhancedMismatch || got.Lines[1] != "4.3.0 again later" {
		t.Fatalf("%+v %v", got, err)
	}
}

func FuzzReadReply(f *testing.F) {
	for _, s := range []string{"250 OK\r\n", "250-a\r\n250 b\r\n", "550 5.1.1 x\r\n", "25", "250\n"} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		a, errA := NewReader(bytes.NewReader(in), 0).ReadReply(ReplyOptions{Enhanced: true})
		b, errB := NewReader(iotest.OneByteReader(bytes.NewReader(in)), 16).ReadReply(ReplyOptions{Enhanced: true})

		if KindOf(errA) != KindOf(errB) || a.Code != b.Code || strings.Join(a.Lines, "\x00") != strings.Join(b.Lines, "\x00") {
			t.Fatalf("chunking changed the result")
		}

		if errA != nil && !errors.Is(errA, ErrReplySyncLost) {
			t.Fatalf("unclassified error %v", errA)
		}

		if errA == nil && (a.Code < 200 || a.Code > 599) {
			t.Fatalf("code %d", a.Code)
		}
	})
}

func FuzzEncode(f *testing.F) {
	f.Add(250, 2, 0, 0, "ok", "more")
	f.Add(550, 5, 7, 1, "a\r\nRSET", "")

	f.Fuzz(func(t *testing.T, code, class, subject, detail int, l1, l2 string) {
		rp := Reply{Code: code, Enhanced: EnhancedCode{class, subject, detail}, Lines: []string{l1, l2}}

		var b bytes.Buffer

		if _, err := rp.Encode(&b); err != nil {
			if b.Len() != 0 {
				t.Fatal("bytes written on error")
			}

			return
		}

		got, err := NewReader(&b, 0).ReadReply(ReplyOptions{MaxLine: MaxReplyLine})
		if err != nil || got.Code != code || len(got.Lines) != 2 {
			t.Fatalf("encoded reply does not read back: %+v %v", got, err)
		}
	})
}
