package smtp

import (
	"context"
	cryptotls "crypto/tls"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
)

const bdatStart = "EHLO c.test\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<x@y.test>\r\n"

func bdat(content string, last bool) string {
	out := "BDAT " + strconv.Itoa(len(content))
	if last {
		out += " LAST"
	}

	return out + "\r\n" + content
}

func bdatConfig() ServerConfig {
	cfg := testConfig()
	cfg.Chunking = true

	return cfg
}

// codes are the reply codes behind the hello, in order.
func codes(out string) string {
	var got []string

	for i, l := range strings.Split(strings.TrimSuffix(out, "\r\n"), "\r\n") {
		if i > 0 && len(l) > 3 && l[3] == ' ' {
			got = append(got, l[:3])
		}
	}

	return strings.Join(got[min(1, len(got)):], " ")
}

// TestServerBdat (RFC 3030, M11.1): chunk boundaries anywhere give the
// message of DATA; every refusal is answered behind its chunk, whose octets
// are never commands; a chunk behind a refused one is out of sequence.
func TestServerBdat(t *testing.T) {
	const message = "Subject: t\r\n\r\n.dot\r\nbody\r\n"

	pieces := func(n int) string {
		var b strings.Builder

		for m := message; m != ""; {
			k := min(n, len(m))
			b.WriteString(bdat(m[:k], k == len(m)))
			m = m[k:]
		}

		return b.String()
	}

	for name, tc := range map[string]struct {
		in, codes string
		bodies    []string
	}{
		"one chunk":           {bdat(message, true) + "QUIT\r\n", "250 250 250 221", []string{message}},
		"empty last chunk":    {bdat(message, false) + "BDAT 0 LAST\r\nQUIT\r\n", "250 250 250 250 221", []string{message}},
		"lower case":          {strings.ToLower(bdat("x\r\n", true)) + "QUIT\r\n", "250 250 250 221", []string{"x\r\n"}},
		"empty message":       {"BDAT 0 LAST\r\nQUIT\r\n", "250 250 250 221", []string{""}},
		"no final line end":   {bdat("Subject: t\r\n\r\nend", true) + "QUIT\r\n", "250 250 250 221", []string{"Subject: t\r\n\r\nend\r\n"}},
		"a dot alone":         {bdat("a\r\n.\r\nQUIT\r\n", true) + "QUIT\r\n", "250 250 250 221", []string{"a\r\n.\r\nQUIT\r\n"}},
		"commands between":    {bdat("a\r\n", false) + "NOOP\r\nVRFY x\r\nRCPT TO:<z@y.test>\r\nDATA\r\nMAIL FROM:<>\r\nXYZZY\r\n" + bdat("b\r\n", true) + "QUIT\r\n", "250 250 250 250 252 503 503 503 503 250 221", []string{"a\r\nb\r\n"}},
		"two messages":        {bdat("a\r\n", true) + "MAIL FROM:<>\r\nRCPT TO:<x@y.test>\r\n" + bdat("b\r\n", true) + "QUIT\r\n", "250 250 250 250 250 250 221", []string{"a\r\n", "b\r\n"}},
		"reset":               {bdat("a\r\n", false) + "RSET\r\n" + bdat("QUIT\r\n", true) + "QUIT\r\n", "250 250 250 250 503 221", nil},
		"quit":                {bdat("a\r\n", false) + "QUIT\r\n", "250 250 250 221", nil},
		"chunk after last":    {bdat("a\r\n", true) + bdat("QUIT\r\n", false) + "QUIT\r\n", "250 250 250 503 221", []string{"a\r\n"}},
		"bare LF":             {bdat("a\nRSET\r\n", false) + bdat("QUIT\r\n", false) + bdat("x\r\n", true) + "QUIT\r\n", "250 250 554 503 503 221", nil},
		"CR at the last end":  {bdat("a\r", true) + "QUIT\r\n", "250 250 554 221", nil},
		"line end split":      {bdat("a\r", false) + bdat("\nb\r\n", true) + "QUIT\r\n", "250 250 250 250 221", []string{"a\r\nb\r\n"}},
		"bare CR at the seam": {bdat("a\r", false) + bdat("b\r\n", true) + "QUIT\r\n", "250 250 250 554 221", nil},
		"too large":           {bdat(strings.Repeat("x\r\n", 200), false) + bdat(strings.Repeat("x\r\n", 200), false) + bdat("x\r\n", true) + "QUIT\r\n", "250 250 250 552 503 221", nil},
		"exactly the limit":   {bdat(strings.Repeat("12345678\r\n", 100), true) + "QUIT\r\n", "250 250 250 221", []string{strings.Repeat("12345678\r\n", 100)}},
		"pieces of one octet": {pieces(1) + "QUIT\r\n", "250 250 " + strings.Repeat("250 ", len(message)) + "221", []string{message}},
		"pieces of five":      {pieces(5) + "QUIT\r\n", "250 250 " + strings.Repeat("250 ", (len(message)+4)/5) + "221", []string{message}},
		"no size":             {"BDAT\r\nQUIT\r\n", "250 250 421", nil},
		"negative size":       {"BDAT -1 LAST\r\nQUIT\r\n", "250 250 421", nil},
		"size too long":       {"BDAT 99999999999999999999 LAST\r\nQUIT\r\n", "250 250 421", nil},
		"another word":        {"BDAT 1 FIRST\r\nxQUIT\r\n", "250 250 421", nil},
		// RFC 5321 §4.1.1: trailing white space is ignored, and the size stays unambiguous.
		"trailing space":          {"BDAT 6 \r\nQUIT\r\nBDAT 0 LAST \r\nQUIT\r\n", "250 250 250 250 221", []string{"QUIT\r\n"}},
		"trailing space too long": {"BDAT 6 LAST" + strings.Repeat(" ", 510) + "\r\nQUIT\r\n", "250 250 500", nil},
		"beyond the discard":      {"RSET\r\nBDAT 99999999 LAST\r\nQUIT\r\n", "250 250 250 503", nil},
		"bad size in the next":    {bdat("a\r\n", false) + "BDAT x\r\nQUIT\r\n", "250 250 250 421", nil},
	} {
		for _, split := range []bool{false, true} {
			cfg := bdatConfig()
			cfg.MaxNonProgress = 100
			h := &recHandler{}

			steps := chunks(bdatStart + tc.in)
			if split {
				steps = nil
				for i := range len(bdatStart + tc.in) {
					steps = append(steps, step{data: (bdatStart + tc.in)[i : i+1]})
				}
			}

			out, _, _ := run(t, cfg, h, steps)
			if got := codes(out); got != tc.codes {
				t.Errorf("%s (split %t): %s, want %s\n%s", name, split, got, tc.codes, out)
			}

			if strings.Join(h.bodies, "|") != strings.Join(tc.bodies, "|") || len(h.bodies) != len(tc.bodies) {
				t.Errorf("%s (split %t): bodies %q", name, split, h.bodies)
			}
		}
	}
}

// TestServerBdatRefusals: a chunk before MAIL, before TLS, behind a refused
// DataStart, in a HELO session and in a refused one.
func TestServerBdatRefusals(t *testing.T) {
	h := &recHandler{}
	if out, _, err := run(t, bdatConfig(), h, chunks("EHLO c.test\r\n"+bdat("QUIT\r\n", true)+"NOOP\r\nQUIT\r\n")); err != nil || codes(out) != "503 250 221" || !strings.Contains(out, "\r\n250-CHUNKING\r\n") {
		t.Errorf("before MAIL: %v %s", err, out)
	}

	tls := bdatConfig()
	tls.TLS, tls.TLSRequired = &cryptotls.Config{MinVersion: cryptotls.VersionTLS12}, true

	if out, _, _ := run(t, tls, h, chunks("EHLO c.test\r\n"+bdat("QUIT\r\n", true)+"QUIT\r\n")); codes(out) != "530 221" {
		t.Errorf("before TLS: %s", out)
	}

	h = &recHandler{dataStart: func() Reply { return Reply{Code: 452, Enhanced: EnhancedCode{4, 3, 1}, Lines: []string{"Full"}} }}
	if out, _, _ := run(t, bdatConfig(), h, chunks(bdatStart+bdat("QUIT\r\n", false)+bdat("QUIT\r\n", true)+"QUIT\r\n")); codes(out) != "250 250 452 503 221" || h.resets != 1 {
		t.Errorf("refused start: %s, %d resets", out, h.resets)
	}

	if out, _, err := run(t, bdatConfig(), h, chunks("HELO c.test\r\n"+bdat("QUIT\r\n", true))); !errors.Is(err, ErrPipelinedData) || !strings.HasSuffix(out, "closing connection\r\n") {
		t.Errorf("after HELO: %v %s", err, out)
	}

	refused := bdatConfig()
	refused.Refuse = Reply{Code: 554, Lines: []string{"No"}}

	if out, _, err := run(t, refused, h, chunks(bdat("QUIT\r\n", true))); !errors.Is(err, ErrSessionLimit) || strings.Contains(out, "221") {
		t.Errorf("refused session: %v %s", err, out)
	}

	strict := bdatConfig()
	strict.ForbidUnauthPipelining = true
	h = &recHandler{}

	if out, _, err := run(t, strict, h, chunks("EHLO c.test\r\n", strings.TrimPrefix(bdatStart, "EHLO c.test\r\n")+bdat("a\r\n", false)+bdat("b\r\n", true)+"RSET\r\n", "QUIT\r\n")); err != nil || len(h.bodies) != 1 {
		t.Errorf("pipelined chunks: %v %s", err, out)
	}
}

// TestServerBdatHandler: a handler that decides early is answered at the end
// of the chunk it read, a positive answer without the whole message ends the
// session, and an abandoned message is an error to it.
func TestServerBdatHandler(t *testing.T) {
	refuse := Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"No"}}
	early := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = r.Read(make([]byte, 1))

		return DataResult{Replies: []Reply{refuse}}
	}}

	if out, _, _ := run(t, bdatConfig(), early, chunks(bdatStart+bdat("QUIT\r\n", false)+bdat("QUIT\r\n", true)+"QUIT\r\n")); codes(out) != "250 250 550 503 221" {
		t.Errorf("early refusal: %s", out)
	}

	hasty := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = r.Read(make([]byte, 1))

		return DataResult{Replies: []Reply{replyOK}}
	}}

	if out, _, err := run(t, bdatConfig(), hasty, chunks(bdatStart+bdat("a\r\n", true)+"QUIT\r\n")); !errors.Is(err, ErrHandlerReply) || codes(out) != "" {
		t.Errorf("accepted unread: %v %s", err, out)
	}

	var got error

	left := &recHandler{data: func(r io.Reader) DataResult {
		_, got = io.ReadAll(r)

		return DataResult{Close: true}
	}}

	if out, _, err := run(t, bdatConfig(), left, chunks(bdatStart+bdat("a\r\n", false)+"RSET\r\nQUIT\r\n")); err != nil || !errors.Is(got, ErrAbandoned) || codes(out) != "250 250 250 250 221" {
		t.Errorf("abandoned: %v, handler read %v, %s", err, got, out)
	}

	// A connection that ends inside a chunk or between two is no message.
	for _, in := range []string{"BDAT 10 LAST\r\nabc", bdat("a\r\n", false)} {
		h := &recHandler{}
		if out, _, _ := run(t, bdatConfig(), h, chunks(bdatStart+in)); len(h.bodies) != 0 || strings.Contains(out, "Queued") {
			t.Errorf("%q: %s", in, out)
		}
	}
}

// TestServerBdatLMTP: one reply per chunk, and one per recipient behind the
// last (RFC 2033 §4.2).
func TestServerBdatLMTP(t *testing.T) {
	cfg := bdatConfig()
	cfg.LMTP = true
	h := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = io.ReadAll(r)

		return DataResult{Replies: []Reply{replyOK, {Code: 450, Enhanced: EnhancedCode{4, 2, 0}, Lines: []string{"Later"}}}}
	}}

	in := strings.Replace(bdatStart, "EHLO", "LHLO", 1) + "RCPT TO:<z@y.test>\r\n" + bdat("a\r\n", false) + bdat("b\r\n", true) + "QUIT\r\n"
	if out, _, err := run(t, cfg, h, chunks(in)); err != nil || codes(out) != "250 250 250 250 250 450 221" {
		t.Errorf("%v %s", err, out)
	}
}

// FuzzServerBdat: whatever the input, a session ends, and the text of a chunk
// of known size never runs as a command.
func FuzzServerBdat(f *testing.F) {
	f.Add("BDAT 6\r\nRSET\r\nBDAT 6 LAST\r\nQUIT\r\n")
	f.Add("BDAT 0\r\nBDAT 3 LAST\r\na\r\n")
	f.Add("BDAT 2\r\na\nRSET\r\n")

	f.Fuzz(func(t *testing.T, in string) {
		h := &recHandler{}
		_, _, _ = run(t, bdatConfig(), h, chunks(bdatStart+in+"\r\nQUIT\r\n"))

		for _, b := range h.bodies {
			if strings.Contains(strings.ReplaceAll(b, "\r\n", ""), "\r") || strings.Contains(strings.ReplaceAll(b, "\r\n", ""), "\n") || len(b) > 1002 {
				t.Errorf("body %q", b)
			}
		}
	})
}

// TestServerBdatRefusedCommand: a command that is refused between two chunks
// changes nothing (RFC 5321 §4.1.4); a hello the handler refuses loses the
// content, so no later chunk passes for the whole message.
func TestServerBdatRefusedCommand(t *testing.T) {
	for _, cmd := range []string{"EHLO\r\n", "LHLO x.test\r\n", "RSET now\r\n", "QUIT now\r\n", "XFORWARD NAME=a\r\n", "MAIL FROM:<z@z.test>\r\n"} {
		h := &recHandler{}

		_, _, err := run(t, bdatConfig(), h, chunks(bdatStart+bdat("first\r\n", false)+cmd+bdat("second\r\n", true)+"QUIT\r\n"))
		if err != nil || len(h.bodies) != 1 || h.bodies[0] != "first\r\nsecond\r\n" {
			t.Errorf("%q: messages %q", cmd, h.bodies)
		}
	}

	h := &helloRefuser{}
	out, _, _ := run(t, bdatConfig(), h, chunks(bdatStart+bdat("first\r\n", false)+"EHLO bad.test\r\n"+bdat("second\r\n", true)+"DATA\r\n", "RSET\r\nQUIT\r\n"))

	if len(h.bodies) != 0 || codes(out) != "250 250 250 550 503 503 250 221" {
		t.Errorf("%s, messages %q", codes(out), h.bodies)
	}
}

type helloRefuser struct{ recHandler }

func (h *helloRefuser) Hello(_ context.Context, hl Hello) Reply {
	if hl.Name == "bad.test" {
		return Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"No"}}
	}

	return Reply{}
}

// TestServerBdatLMTPRefusals: LMTP answers for every recipient at the last
// chunk only (RFC 2033 §4.3).
func TestServerBdatLMTPRefusals(t *testing.T) {
	cfg := bdatConfig()
	cfg.LMTP = true
	start := strings.Replace(bdatStart, "EHLO", "LHLO", 1) + "RCPT TO:<z@y.test>\r\n"
	busy := func() Reply { return Reply{Code: 451, Enhanced: EnhancedCode{4, 3, 0}, Lines: []string{"Later"}} }

	for name, tc := range map[string]struct {
		in, want string
		start    func() Reply
	}{
		"bad content, more to come": {bdat("a\n", false), "554", nil},
		"bad content, last":         {bdat("a\n", true), "554 554", nil},
		"refused start, last":       {bdat("a\r\n", true), "451 451", busy},
		"refused start":             {bdat("a\r\n", false), "451", busy},
	} {
		if out, _, _ := run(t, cfg, &recHandler{dataStart: tc.start}, chunks(start+tc.in+"QUIT\r\n")); codes(out) != "250 250 250 "+tc.want+" 221" {
			t.Errorf("%s: %s", name, codes(out))
		}
	}
}

// TestServerBdatLimits: content behind BDAT is no pipelined command, a
// command behind it is; an added line end counts; empty chunks do not
// extend the time the rate allows.
func TestServerBdatLimits(t *testing.T) {
	cfg := bdatConfig()
	cfg.NoPipelining, cfg.ForbidUnauthPipelining = true, true
	h := &recHandler{}

	out, _, _ := run(t, cfg, h, chunks("EHLO c.test\r\n", "MAIL FROM:<a@b.test>\r\n", "RCPT TO:<x@y.test>\r\n", bdat("a\r\n", false), bdat("b\r\n", true), "QUIT\r\n"))
	if len(h.bodies) != 1 {
		t.Errorf("content taken for a command: %s", out)
	}

	h = &recHandler{}
	if out, _, err := run(t, cfg, h, chunks("EHLO c.test\r\n", "MAIL FROM:<a@b.test>\r\n", "RCPT TO:<x@y.test>\r\n", bdat("a\r\n", false)+bdat("b\r\n", true))); !errors.Is(err, ErrUnauthPipeline) || len(h.bodies) != 0 {
		t.Errorf("pipelined chunk: %v %s", err, out)
	}

	cfg = bdatConfig()
	cfg.MaxMessageBytes, cfg.MaxDataLine = 10, 6

	for in, want := range map[string]string{"aaaa": "250", "aaaaa": "554", "aaaa\r\naa": "250", "aaaa\r\naaa": "552"} {
		if out, _, _ := run(t, cfg, &recHandler{}, chunks(bdatStart+bdat(in, true)+"QUIT\r\n")); codes(out) != "250 250 "+want+" 221" {
			t.Errorf("%q: %s", in, codes(out))
		}
	}

	now := testNow
	cfg = bdatConfig()
	cfg.Now = func() time.Time {
		now = now.Add(time.Second)

		return now
	}
	cfg.MinDataRate, cfg.ProgressGrace, cfg.SessionTimeout = 100, 20*time.Second, 24*time.Hour

	if _, _, err := run(t, cfg, &recHandler{}, chunks(bdatStart+strings.Repeat("BDAT 0\r\n", 500)+"BDAT 0 LAST\r\n")); !errors.Is(err, ErrSlowData) {
		t.Errorf("empty chunks: %v", err)
	}
}
