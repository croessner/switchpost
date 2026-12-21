package smtp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// readers returns the input through differently chunked readers so that
// every test also checks chunking invariance.
func readers(in string) map[string]io.Reader {
	return map[string]io.Reader{
		"whole":    strings.NewReader(in),
		"one byte": iotest.OneByteReader(strings.NewReader(in)),
		"half":     iotest.HalfReader(strings.NewReader(in)),
	}
}

type lineCase struct {
	name     string
	in       string
	max      int
	discard  int
	want     []string // successfully read lines, in order
	kind     Kind     // kind of the terminating error, KindUnknown for io.EOF
	fatal    bool
	leftover string // octets left unconsumed after the terminating error
}

func TestReadLine(t *testing.T) {
	long := strings.Repeat("a", 510)

	cases := []lineCase{
		{name: "two lines", in: "EHLO a\r\nQUIT\r\n", max: 512, want: []string{"EHLO a", "QUIT"}},
		{name: "empty line", in: "\r\n", max: 512, want: []string{""}},
		{name: "at limit", in: long + "\r\n", max: 512, want: []string{long}},
		{name: "one past limit recovers", in: long + "b\r\nNOOP\r\n", max: 512, discard: 10, want: nil, kind: KindLineTooLong, leftover: "NOOP\r\n"},
		{name: "discard exhausted", in: long + "bcd\r\nNOOP\r\n", max: 512, discard: 2, kind: KindDiscardExhausted, fatal: true},
		{name: "bare LF", in: "NOOP\nQUIT\r\n", max: 512, kind: KindBareLF, fatal: true, leftover: "QUIT\r\n"},
		{name: "bare CR", in: "NO\rOP\r\n", max: 512, kind: KindBareCR, fatal: true, leftover: "P\r\n"},
		{name: "bare LF while discarding", in: long + "xx\nQUIT\r\n", max: 512, discard: 100, kind: KindBareLF, fatal: true},
		{name: "CR at end of input", in: "NOOP\r", max: 512, kind: KindUnexpectedEOF, fatal: true},
		{name: "partial line at EOF", in: "NOOP", max: 512, kind: KindUnexpectedEOF, fatal: true},
		{name: "clean EOF", in: "", max: 512},
		{name: "pipelined smuggling attempt", in: "DATA\r\n.\nMAIL FROM:<x>\r\n", max: 512, want: []string{"DATA"}, kind: KindBareLF, fatal: true, leftover: "MAIL FROM:<x>\r\n"},
	}

	for _, tc := range cases {
		for rname, src := range readers(tc.in) {
			t.Run(tc.name+"/"+rname, func(t *testing.T) { checkLines(t, tc, src) })
		}
	}
}

func checkLines(t *testing.T, tc lineCase, src io.Reader) {
	t.Helper()

	r := NewReader(src, 16)

	var got []string

	for {
		line, err := r.ReadLine(tc.max, tc.discard)
		if err == nil {
			got = append(got, string(line))

			continue
		}

		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Fatalf("lines = %q, want %q", got, tc.want)
		}

		if tc.kind == KindUnknown {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("err = %v, want io.EOF", err)
			}

			return
		}

		if KindOf(err) != tc.kind || errors.Is(err, ErrSyncLost) != tc.fatal {
			t.Fatalf("err = %v, want kind %v fatal %v", err, tc.kind, tc.fatal)
		}

		if tc.kind == KindUnexpectedEOF && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("unexpected EOF not wrapped: %v", err)
		}

		if tc.leftover != "" {
			rest, _ := io.ReadAll(r.br)
			if string(rest) != tc.leftover {
				t.Fatalf("leftover = %q, want %q", rest, tc.leftover)
			}
		}

		return
	}
}

func TestReadLineSmallLimit(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("limit 2 accepted")
		}
	}()

	_, _ = NewReader(strings.NewReader("x\r\n"), 0).ReadLine(2, 0)
}

func TestReadLineIOError(t *testing.T) {
	r := NewReader(iotest.TimeoutReader(strings.NewReader("NOOP\r\n")), 16)
	if _, err := r.ReadLine(512, 0); err != nil {
		t.Fatal(err)
	}

	_, err := r.ReadLine(512, 0)
	if KindOf(err) != KindIO || !errors.Is(err, ErrSyncLost) || !errors.Is(err, iotest.ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
}

func TestBufferedShowsPipelinedBytes(t *testing.T) {
	r := NewReader(strings.NewReader("STARTTLS\r\nEHLO x\r\n"), 0)

	line, err := r.ReadLine(MaxCommandLine, 0)
	if err != nil || string(line) != "STARTTLS" {
		t.Fatalf("line %q err %v", line, err)
	}

	if r.Buffered() != len("EHLO x\r\n") {
		t.Fatalf("Buffered = %d", r.Buffered())
	}

	if r.Offset() != int64(len("STARTTLS\r\n")) {
		t.Fatalf("Offset = %d", r.Offset())
	}
}

func TestReadLineAuthLimitWithSmallBuffer(t *testing.T) {
	resp := strings.Repeat("A", MaxAuthLine-2)
	r := NewReader(strings.NewReader(resp+"\r\n*\r\n"), 16)

	line, err := r.ReadLine(MaxAuthLine, 0)
	if err != nil || len(line) != MaxAuthLine-2 {
		t.Fatalf("len %d err %v", len(line), err)
	}

	line, err = r.ReadLine(MaxAuthLine, 0)
	if err != nil || !IsAuthCancel(line) || IsAuthCancel([]byte("**")) {
		t.Fatalf("cancel line %q err %v", line, err)
	}
}

func TestErrorsNeverContainInput(t *testing.T) {
	secretLine := "AUTH PLAIN AHVzZXIAc2VjcmV0" + strings.Repeat("Z", 600) + "\n"
	r := NewReader(strings.NewReader(secretLine), 0)

	_, err := r.ReadLine(MaxCommandLine, 1000)
	if err == nil {
		t.Fatal("no error")
	}

	if bytes.Contains([]byte(err.Error()), []byte("c2Vj")) || strings.Contains(err.Error(), "ZZZZ") {
		t.Fatalf("error text leaks input: %v", err)
	}
}

func FuzzReadLine(f *testing.F) {
	for _, s := range []string{"EHLO a\r\n", "a\nb\r\n", "\r\r\n", "x\r", strings.Repeat("a", 600) + "\r\n",
		"DATA\r\n.\nMAIL FROM:<x>\r\n", "NOOP\r\nQUIT\n", "a\rb\r\n"} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		whole := collectLines(NewReader(bytes.NewReader(in), 0))
		split := collectLines(NewReader(iotest.OneByteReader(bytes.NewReader(in)), 16))

		if whole != split {
			t.Fatalf("chunking changed the result: %q vs %q", whole, split)
		}
	})
}

func collectLines(r *Reader) string {
	var b strings.Builder

	for {
		line, err := r.ReadLine(64, 32)
		if err != nil {
			b.WriteString("|err:" + KindOf(err).String())

			if errors.Is(err, ErrSyncLost) || errors.Is(err, io.EOF) {
				return b.String()
			}

			continue
		}

		if bytes.ContainsAny(line, "\r\n") {
			panic("line contains CR or LF")
		}

		b.WriteString("|" + string(line))
	}
}
