package smtp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

type dataResult struct {
	content    string
	kind       Kind // KindUnknown: clean end
	fatal      bool
	terminated bool
	n          int64
	longest    int
	rest       string // unconsumed octets left in the reader
}

func readData(t *testing.T, src io.Reader, o DataOptions) dataResult {
	t.Helper()

	r := NewReader(src, 16)

	d, err := r.DataReader(o)
	if err != nil {
		t.Fatal(err)
	}

	content, err := io.ReadAll(d)

	res := dataResult{content: string(content), terminated: d.Terminated(), n: d.N(), longest: d.Longest()}

	if err != nil {
		res.kind = KindOf(err)
		res.fatal = errors.Is(err, ErrSyncLost)
	}

	if errors.Is(err, io.EOF) {
		t.Fatalf("ReadAll returned io.EOF as an error")
	}

	// io.ReadAll swallows io.EOF; check the sticky terminal error directly.
	if _, again := d.Read(make([]byte, 1)); err == nil && !errors.Is(again, io.EOF) {
		t.Fatalf("clean end not sticky: %v", again)
	}

	if !res.fatal {
		rest, _ := io.ReadAll(r.br)
		res.rest = string(rest)
	}

	return res
}

func defaultData() DataOptions { return DataOptions{MaxSize: 1 << 20, DiscardBudget: 1 << 20} }

func TestDataReaderFixtures(t *testing.T) {
	cases := []struct {
		name string
		in   string
		opts DataOptions
		want dataResult
	}{
		{"empty message", ".\r\nQUIT\r\n", defaultData(), dataResult{terminated: true, rest: "QUIT\r\n"}},
		{"simple", "a\r\nb\r\n.\r\nQUIT\r\n", defaultData(), dataResult{content: "a\r\nb\r\n", terminated: true, n: 6, longest: 3, rest: "QUIT\r\n"}},
		{"dot stuffing removed once", "..a\r\n...\r\n.\r\n", defaultData(), dataResult{content: ".a\r\n..\r\n", terminated: true, n: 8, longest: 4}},
		{"dot inside line kept", "a.\r\n.b\r\n.\r\n", defaultData(), dataResult{content: "a.\r\nb\r\n", terminated: true, n: 7, longest: 4}},
		{"empty lines", "\r\n\r\n.\r\n", defaultData(), dataResult{content: "\r\n\r\n", terminated: true, n: 4, longest: 2}},

		// SMTP smuggling: none of these end the message.
		{"LF dot LF", "a\n.\nMAIL FROM:<x>\r\n.\r\nQUIT\r\n", defaultData(), dataResult{content: "a", kind: KindBareLF, terminated: true, n: 19, longest: 15, rest: "QUIT\r\n"}},
		{"CRLF dot LF", "a\r\n.\nRSET\r\n.\r\nQUIT\r\n", defaultData(), dataResult{content: "a\r\n", kind: KindBareLF, terminated: true, n: 10, longest: 6, rest: "QUIT\r\n"}},
		{"LF dot CRLF", "a\n.\r\nRSET\r\n.\r\n", defaultData(), dataResult{kind: KindBareLF, terminated: true}},
		{"CR dot CR", "a\r.\rRSET\r\n.\r\n", defaultData(), dataResult{kind: KindBareCR, terminated: true}},
		{"dot CR CR LF", "a\r\n.\r\r\n.\r\n", defaultData(), dataResult{content: "a\r\n\r", kind: KindBareCR, terminated: true}},
		{"bare CR in text", "a\rb\r\n.\r\n", defaultData(), dataResult{kind: KindBareCR, terminated: true}},

		{"size at limit", "abc\r\n.\r\n", DataOptions{MaxSize: 5}, dataResult{content: "abc\r\n", terminated: true, n: 5, longest: 5}},
		{"size one past", "abcd\r\n.\r\nQUIT\r\n", DataOptions{MaxSize: 5, DiscardBudget: 10}, dataResult{content: "abcd\r", kind: KindMessageTooLarge, terminated: true, n: 6, longest: 6, rest: "QUIT\r\n"}},
		{"size counts unstuffed", "..a\r\n.\r\n", DataOptions{MaxSize: 4}, dataResult{content: ".a\r\n", terminated: true, n: 4, longest: 4}},
		{"line cap", "abc\r\n..d\r\n.\r\n", DataOptions{MaxSize: 100, MaxLineLength: 5, DiscardBudget: 10}, dataResult{content: "abc\r\n.d\r\n", terminated: true, n: 9, longest: 5}},
		{"line cap one past", "abcd\r\n.\r\n", DataOptions{MaxSize: 100, MaxLineLength: 5, DiscardBudget: 10}, dataResult{content: "abcd\r", kind: KindDataLineTooLong, terminated: true, n: 6, longest: 6}},

		{"discard budget exhausted", "a\nbcdefgh\r\n.\r\n", DataOptions{MaxSize: 100, DiscardBudget: 3}, dataResult{kind: KindDiscardExhausted, fatal: true}},
		{"EOF inside content", "a\r\nb", defaultData(), dataResult{content: "a\r\nb", kind: KindUnexpectedEOF, fatal: true}},
		{"EOF after dot", "a\r\n.", defaultData(), dataResult{content: "a\r\n", kind: KindUnexpectedEOF, fatal: true}},
		{"EOF after dot CR", "a\r\n.\r", defaultData(), dataResult{content: "a\r\n", kind: KindUnexpectedEOF, fatal: true}},
		{"EOF immediately", "", defaultData(), dataResult{kind: KindUnexpectedEOF, fatal: true}},
	}

	for _, tc := range cases {
		for rname, src := range readers(tc.in) {
			t.Run(tc.name+"/"+rname, func(t *testing.T) {
				got := readData(t, src, tc.opts)

				w := tc.want
				if got.kind != w.kind || got.fatal != w.fatal || got.terminated != w.terminated || got.rest != w.rest {
					t.Fatalf("got %+v, want %+v", got, w)
				}

				// Content, count and line length are pinned only where given.
				if (w.content != "" || w.kind == KindUnknown) && got.content != w.content {
					t.Fatalf("content %q, want %q", got.content, w.content)
				}

				if w.n != 0 && (got.n != w.n || got.longest != w.longest) {
					t.Fatalf("n=%d longest=%d, want %d %d", got.n, got.longest, w.n, w.longest)
				}
			})
		}
	}
}

func TestDataReaderBlocksCommandReads(t *testing.T) {
	r := NewReader(strings.NewReader("a\r\n.\r\nQUIT\r\n"), 0)

	d, err := r.DataReader(defaultData())
	if err != nil {
		t.Fatal(err)
	}

	offset := r.Offset()

	if _, err := r.ReadLine(MaxCommandLine, 0); KindOf(err) != KindReaderBusy || !errors.Is(err, ErrSyncLost) {
		t.Fatalf("ReadLine during DATA: %v", err)
	}

	if _, err := r.ReadReply(ReplyOptions{}); !errors.Is(err, ErrReplySyncLost) {
		t.Fatalf("ReadReply during DATA: %v", err)
	}

	if _, err := r.DataReader(defaultData()); KindOf(err) != KindReaderBusy {
		t.Fatalf("second DataReader: %v", err)
	}

	if r.Offset() != offset {
		t.Fatal("refused reads consumed input")
	}

	if _, err := io.ReadAll(d); err != nil {
		t.Fatal(err)
	}

	line, err := r.ReadLine(MaxCommandLine, 0)
	if err != nil || string(line) != "QUIT" {
		t.Fatalf("after DATA: %q %v", line, err)
	}
}

func TestDataReaderOptions(t *testing.T) {
	for _, o := range []DataOptions{{}, {MaxSize: -1}, {MaxSize: 1, MaxLineLength: -1}, {MaxSize: 1, DiscardBudget: -1}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%+v accepted", o)
				}
			}()

			_, _ = NewReader(strings.NewReader(""), 0).DataReader(o)
		}()
	}
}

func TestDataReaderTinyBuffers(t *testing.T) {
	r := NewReader(strings.NewReader("..\r\n.x\r\n.\r\n"), 0)

	d, err := r.DataReader(defaultData())
	if err != nil {
		t.Fatal(err)
	}

	var got []byte

	buf := make([]byte, 1)

	for {
		n, err := d.Read(buf)
		got = append(got, buf[:n]...)

		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}

			break
		}
	}

	if string(got) != ".\r\nx\r\n" {
		t.Fatalf("content %q", got)
	}
}

func TestDataReaderDotCRPendingOctet(t *testing.T) {
	// ".\r" followed by a non-LF yields a delivered CR and a bare-CR error;
	// a one-octet buffer must not break that.
	r := NewReader(strings.NewReader(".\rx\r\n.\r\n"), 0)

	d, err := r.DataReader(DataOptions{MaxSize: 100, DiscardBudget: 100})
	if err != nil {
		t.Fatal(err)
	}

	_, err = io.ReadAll(iotest.OneByteReader(d))
	if KindOf(err) != KindBareCR || !d.Terminated() {
		t.Fatalf("err=%v terminated=%v", err, d.Terminated())
	}
}

func TestDataWriterFixtures(t *testing.T) {
	cases := map[string]string{
		"":                   ".\r\n",
		".\r\n":              "..\r\n.\r\n",
		"a\r\n..b\r\n":       "a\r\n...b\r\n.\r\n",
		"a.b\r\n\r\n":        "a.b\r\n\r\n.\r\n",
		"x\r\n.\r\nRSET\r\n": "x\r\n..\r\nRSET\r\n.\r\n",
	}

	for in, want := range cases {
		for _, chunks := range [][]string{{in}, strings.SplitAfter(in, "")} {
			var b bytes.Buffer

			w := NewDataWriter(&b)
			for _, c := range chunks {
				if _, err := w.Write([]byte(c)); err != nil {
					t.Fatalf("%q: %v", in, err)
				}
			}

			if err := w.Close(); err != nil || b.String() != want || w.N() != int64(len(in)) {
				t.Errorf("%q: wrote %q err=%v", in, b.String(), err)
			}
		}
	}
}

func TestDataWriterRefusesNonCanonicalContent(t *testing.T) {
	cases := map[string]Kind{
		"a\nb\r\n":   KindBareLF,
		"a\rb\r\n":   KindBareCR,
		"a\r\n.\n":   KindBareLF,
		"no newline": KindMissingFinalCRLF,
		"a\r\nb\r":   KindMissingFinalCRLF,
	}

	for in, kind := range cases {
		var b bytes.Buffer

		w := NewDataWriter(&b)
		_, werr := w.Write([]byte(in))
		cerr := w.Close()

		err := werr
		if err == nil {
			err = cerr
		}

		if KindOf(err) != kind || !errors.Is(err, ErrSyncLost) || cerr == nil {
			t.Errorf("%q: write=%v close=%v", in, werr, cerr)
		}

		if strings.Contains(b.String(), "\r\n.\r\n") || strings.HasSuffix(b.String(), ".\r\n") {
			t.Errorf("%q: terminator written: %q", in, b.String())
		}

		if _, err := w.Write([]byte("ok\r\n")); err == nil {
			t.Errorf("%q: writer recovered", in)
		}
	}
}

func FuzzDataRoundTrip(f *testing.F) {
	for _, s := range []string{"", "a\r\n", ".\r\n", "..\r\n.x\r\n", "\r\n.\r\n\r\n"} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		var wire bytes.Buffer

		w := NewDataWriter(&wire)
		_, werr := w.Write(in)
		cerr := w.Close()

		if werr != nil || cerr != nil {
			return
		}

		wire.WriteString("QUIT\r\n")

		r := NewReader(iotest.OneByteReader(&wire), 16)

		d, err := r.DataReader(DataOptions{MaxSize: int64(len(in)) + 1})
		if err != nil {
			t.Fatal(err)
		}

		got, err := io.ReadAll(d)
		if err != nil || !bytes.Equal(got, in) || d.N() != int64(len(in)) {
			t.Fatalf("round trip: %q -> %q (%v)", in, got, err)
		}

		if line, err := r.ReadLine(MaxCommandLine, 0); err != nil || string(line) != "QUIT" {
			t.Fatalf("consumed past the terminator: %q %v", line, err)
		}
	})
}

func FuzzDataReader(f *testing.F) {
	for _, s := range []string{".\r\n", "a\n.\n.\r\n", "a\r.\r\n.\r\n", "..\r\n.\r\n", "a\r\n.",
		"a\r\n.\nRSET\r\n.\r\n", "a\n.\r\nQUIT\r\n", "a\r.\rRSET\r\n.\r\n", "a\r\n.\r\r\n.\r\n"} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		run := func(src io.Reader) (string, Kind, bool, int64, int) {
			r := NewReader(src, 16)

			d, err := r.DataReader(DataOptions{MaxSize: 64, MaxLineLength: 20, DiscardBudget: 32})
			if err != nil {
				t.Fatal(err)
			}

			got, err := io.ReadAll(d)
			if err != nil && !errors.Is(err, ErrSyncLost) && !d.Terminated() {
				t.Fatalf("recoverable error without terminator: %v", err)
			}

			if strings.Contains(err2s(err), "\x00") {
				t.Fatal("error text contains input")
			}

			return string(got), KindOf(err), d.Terminated(), d.N(), r.Buffered()
		}

		c1, k1, t1, n1, _ := run(bytes.NewReader(in))
		c2, k2, t2, n2, _ := run(iotest.OneByteReader(bytes.NewReader(in)))

		if c1 != c2 || k1 != k2 || t1 != t2 || n1 != n2 {
			t.Fatalf("chunking changed the result")
		}
	})
}

func err2s(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}
