package smtp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// step is one scripted read of fakeConn: data, or a deadline expiry.
type step struct {
	data    string
	timeout bool
}

// fakeConn replays scripted reads and records writes and deadlines.
type fakeConn struct {
	steps     []step
	cur       string
	out       bytes.Buffer
	writes    int
	mu        sync.Mutex // deadlines are set concurrently on cancellation
	deadline  time.Time
	deadlines []time.Time
}

func chunks(parts ...string) []step {
	out := make([]step, len(parts))
	for i, p := range parts {
		out[i] = step{data: p}
	}

	return out
}

// script splits a client's input after every DATA line: a client waits for
// 354 before it sends content (RFC 2920 §3.1).
func script(in string) []step {
	var out []step

	for {
		i := strings.Index(in, "DATA\r\n")
		if i < 0 || (i > 0 && in[i-1] != '\n') {
			break
		}

		out = append(out, step{data: in[:i+6]})
		in = in[i+6:]
	}

	if in != "" {
		out = append(out, step{data: in})
	}

	return out
}

func (c *fakeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	expired := !c.deadline.IsZero() && c.deadline.Before(time.Unix(2, 0))
	c.mu.Unlock()

	if expired {
		return 0, os.ErrDeadlineExceeded
	}

	if c.cur == "" {
		if len(c.steps) == 0 {
			return 0, io.EOF
		}

		st := c.steps[0]
		c.steps = c.steps[1:]

		if st.timeout {
			return 0, os.ErrDeadlineExceeded
		}

		c.cur = st.data
	}

	n := copy(p, c.cur)
	c.cur = c.cur[n:]

	return n, nil
}

func (c *fakeConn) Write(p []byte) (int, error) {
	c.writes++

	return c.out.Write(p)
}

func (c *fakeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.deadline = t
	c.deadlines = append(c.deadlines, t)

	return nil
}

func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// recHandler records calls and answers with configurable functions.
type recHandler struct {
	calls     []string
	rcpt      func(RcptTo) Reply
	mail      func(MailFrom) Reply
	dataStart func() Reply
	data      func(io.Reader) DataResult
	bodies    []string
	resets    int
}

func (h *recHandler) Hello(_ context.Context, hl Hello) Reply {
	h.calls = append(h.calls, hl.Verb+" "+hl.Name)

	return Reply{}
}

func (h *recHandler) Mail(_ context.Context, f MailFrom) Reply {
	h.calls = append(h.calls, "MAIL "+f.Path.String())
	if h.mail != nil {
		return h.mail(f)
	}

	return Reply{}
}

func (h *recHandler) Rcpt(_ context.Context, t RcptTo) Reply {
	h.calls = append(h.calls, "RCPT "+t.Path.String())
	if h.rcpt != nil {
		return h.rcpt(t)
	}

	return Reply{}
}

func (h *recHandler) DataStart(context.Context) Reply {
	h.calls = append(h.calls, "DATASTART")
	if h.dataStart != nil {
		return h.dataStart()
	}

	return Reply{}
}

func (h *recHandler) Data(_ context.Context, r io.Reader) DataResult {
	h.calls = append(h.calls, "DATA")
	if h.data != nil {
		return h.data(r)
	}

	b, err := io.ReadAll(r)
	if err != nil {
		return DataResult{Replies: []Reply{{Code: 451, Enhanced: EnhancedCode{4, 3, 0}, Lines: []string{"Not queued"}}}}
	}

	h.bodies = append(h.bodies, string(b))

	return DataResult{Replies: []Reply{{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"Queued as Q1"}}}}
}

func (h *recHandler) Reset(context.Context) { h.resets++ }

var testNow = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func testConfig() ServerConfig {
	return ServerConfig{
		Hostname:        "mx.example.test",
		MaxMessageBytes: 1000,
		Now:             func() time.Time { return testNow },
	}
}

func run(t *testing.T, cfg ServerConfig, h Handler, steps []step) (string, *fakeConn, error) {
	t.Helper()

	c := &fakeConn{steps: steps}
	err := cfg.Serve(context.Background(), c, h)

	return c.out.String(), c, err
}

func lines(ls ...string) string { return strings.Join(ls, "\r\n") + "\r\n" }

func TestServerBasicDialogue(t *testing.T) {
	h := &recHandler{}
	in := lines("EHLO client.example.test", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "DATA") +
		lines("Subject: t", "", "..dot", ".") + lines("QUIT")

	want := lines("220 mx.example.test ESMTP ready",
		"250-mx.example.test", "250-PIPELINING", "250-SIZE 1000", "250-LIMITS RCPTMAX=100 MAILMAX=50", "250 ENHANCEDSTATUSCODES",
		"250 2.1.0 Sender OK", "250 2.1.5 Recipient OK", "354 End data with <CR><LF>.<CR><LF>",
		"250 2.0.0 Queued as Q1", "221 2.0.0 mx.example.test closing connection")

	out, _, err := run(t, testConfig(), h, script(in))
	if err != nil || out != want {
		t.Fatalf("err %v\n%q\nwant\n%q", err, out, want)
	}

	if len(h.bodies) != 1 || h.bodies[0] != "Subject: t\r\n\r\n.dot\r\n" {
		t.Fatalf("bodies %q", h.bodies)
	}

	// Split reads at every octet give the same dialogue.
	h2 := &recHandler{}

	var single []step
	for i := range len(in) {
		single = append(single, step{data: in[i : i+1]})
	}

	out2, _, err := run(t, testConfig(), h2, single)
	if err != nil || out2 != want || h2.bodies[0] != h.bodies[0] {
		t.Fatalf("split: %v %q", err, out2)
	}
}

func TestServerPipelinedGroup(t *testing.T) {
	h := &recHandler{rcpt: func(r RcptTo) Reply {
		if r.Path.Domain == "foreign.test" {
			return Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"Relaying denied"}}
		}

		return Reply{}
	}}
	in := chunks(lines("EHLO c.test"),
		lines("MAIL FROM:<>", "RCPT TO:<x@a.test>", "RCPT TO:<y@foreign.test>", "RCPT TO:<z@a.test>", "DATA"),
		lines("body", "."), lines("QUIT"))

	out, c, err := run(t, testConfig(), h, in)
	if err != nil {
		t.Fatal(err)
	}

	want := "250 2.1.0 Sender OK\r\n250 2.1.5 Recipient OK\r\n550 5.7.1 Relaying denied\r\n250 2.1.5 Recipient OK\r\n354 "
	if !strings.Contains(out, want) {
		t.Fatalf("%q", out)
	}

	// greeting, EHLO reply, the whole group with 354, final reply, 221.
	if c.writes != 5 {
		t.Fatalf("writes %d: replies of a group must be sent together", c.writes)
	}

	if h.calls[1] != "MAIL <>" {
		t.Fatalf("calls %q", h.calls)
	}
}

func TestServerDataBoundaries(t *testing.T) {
	cases := map[string]struct {
		in      string
		want    string
		calls   int // handler calls before the end
		wantErr error
		raw     bool // one chunk: the client does not wait for 354
	}{
		"bytes after DATA": {
			in: lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>") + lines("DATA", "Subject: x"), want: "421 4.3.2", wantErr: ErrPipelinedData, calls: 3, raw: true,
		},
		"DATA without RCPT": {
			in: lines("EHLO c.test", "MAIL FROM:<a@a.test>", "DATA", "QUIT"), want: "503 5.5.1 Bad sequence", calls: 2,
		},
		"DATA before MAIL": {
			in: lines("EHLO c.test", "DATA", "QUIT"), want: "503 5.5.1", calls: 1,
		},
		"MAIL before EHLO has no enhanced code": {
			in: lines("MAIL FROM:<a@a.test>", "QUIT"), want: "503 Bad sequence", calls: 0,
		},
		"bare LF in command": {
			in: "EHLO c.test\r\nMAIL FROM:<a@a.test>\nRCPT TO:<b@a.test>\r\n", want: "421 4.3.2", wantErr: ErrSyncLost, calls: 1,
		},
		"BDAT without CHUNKING": {
			in: lines("EHLO c.test", "BDAT 10 LAST"), want: "421 4.3.2", wantErr: ErrPipelinedData, calls: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := &recHandler{}

			steps := script(tc.in)
			if tc.raw {
				steps = chunks(tc.in)
			}

			out, _, err := run(t, testConfig(), h, steps)

			if !strings.Contains(out, tc.want) || (tc.wantErr == nil) != (err == nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Fatalf("err %v out %q", err, out)
			}

			if len(h.calls) != tc.calls {
				t.Fatalf("calls %q", h.calls)
			}
		})
	}
}

func TestServerSmugglingIsContent(t *testing.T) {
	for _, smuggle := range []string{"a\n.\r\nMAIL FROM:<x@evil.test>\r\n", "a\r\n.\nMAIL FROM:<x@evil.test>\r\n", "a\r.\r\nRCPT TO:<x@evil.test>\r\n"} {
		h := &recHandler{}
		in := lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA") + smuggle + lines(".", "QUIT")

		out, _, err := run(t, testConfig(), h, script(in))
		if err != nil || !strings.Contains(out, "554 5.6.0 Message content malformed") {
			t.Fatalf("%q: %v %q", smuggle, err, out)
		}

		for _, c := range h.calls {
			if strings.Contains(c, "evil") {
				t.Fatalf("%q executed as a command: %q", smuggle, h.calls)
			}
		}

		if len(h.bodies) != 0 {
			t.Fatalf("content error delivered a body")
		}
	}
}

func TestServerLineTooLong(t *testing.T) {
	{
		out, _, err := run(t, testConfig(), &recHandler{}, script(lines("EHLO c.test", "NOOP "+strings.Repeat("x", 600), "QUIT")))
		if err != nil || !strings.Contains(out, "500 5.5.2 Line too long") || !strings.Contains(out, "221 ") {
			t.Fatalf("%v %q", err, out)
		}
	}
}

func TestServerRecipientLimit(t *testing.T) {
	{
		cfg := testConfig()
		cfg.MaxRecipients = 2
		h := &recHandler{}

		out, _, _ := run(t, cfg, h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<1@a.test>", "RCPT TO:<2@a.test>", "RCPT TO:<3@a.test>", "QUIT")))
		if !strings.Contains(out, "452 4.5.3 Too many recipients") || strings.Count(out, "Recipient OK") != 2 || len(h.calls) != 4 {
			t.Fatalf("%q %q", out, h.calls)
		}
	}
}

func TestServerDeclaredSize(t *testing.T) {
	{
		out, _, _ := run(t, testConfig(), &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@a.test> SIZE=1000", "RSET", "MAIL FROM:<a@a.test> SIZE=1001", "QUIT")))
		if !strings.Contains(out, "250 2.1.0") || !strings.Contains(out, "552 5.3.4 Message too large") {
			t.Fatalf("%q", out)
		}
	}
}

func TestServerContentSize(t *testing.T) {
	{
		h := &recHandler{}
		body := strings.Repeat("x", 998) + "\r\n" + "y\r\n"

		out, _, err := run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA")+body+lines(".", "NOOP", "QUIT")))
		if err != nil || !strings.Contains(out, "552 5.3.4") || !strings.Contains(out, "250 2.0.0 OK") || len(h.bodies) != 0 {
			t.Fatalf("%v %q", err, out)
		}

		// Exactly at the limit is accepted.
		h2 := &recHandler{}
		body = strings.Repeat("x", 998) + "\r\n"

		out, _, _ = run(t, testConfig(), h2, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA")+body+lines(".", "QUIT")))
		if !strings.Contains(out, "Queued as Q1") || len(h2.bodies[0]) != 1000 {
			t.Fatalf("%q", out)
		}
	}
}

func TestServerDiscardBudget(t *testing.T) {
	{
		cfg := testConfig()
		cfg.DataDiscard = 100
		body := strings.Repeat("x\r\n", 600)

		out, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA")+body+lines(".", "QUIT")))
		if !errors.Is(err, ErrSessionLimit) || !strings.HasSuffix(out, "552 5.3.4 Message too large\r\n") {
			t.Fatalf("%v %q", err, out)
		}
	}
}

func TestServerErrorBudget(t *testing.T) {
	{
		cfg := testConfig()
		cfg.MaxErrors = 3
		cfg.MaxNonProgress = 100

		out, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "XX", "XX", "XX", "XX", "QUIT")))
		if !errors.Is(err, ErrSessionLimit) || strings.Count(out, "500 5.5.2") != 3 || !strings.HasSuffix(out, "421 4.7.0 Too many errors or commands, closing connection\r\n") {
			t.Fatalf("%v %q", err, out)
		}
	}
}

// TestServerErrorDelay: from ErrorDelayAfter failures on, every reply
// waits ErrorDelay (Postfix smtpd_error_sleep_time); fewer failures,
// or none since an accepted message, never wait.
func TestServerErrorDelay(t *testing.T) {
	const delay = 60 * time.Millisecond

	for _, tc := range []struct {
		after int
		in    string
		min   time.Duration
		max   time.Duration
	}{
		// The second failure and the NOOP after it wait.
		{2, lines("EHLO c.test", "XX", "XX", "NOOP", "QUIT"), 2 * delay, time.Hour},
		{3, lines("EHLO c.test", "XX", "XX", "NOOP", "QUIT"), 0, delay},
		// EHLO, an overflow RCPT and 354 wait too.
		{1, lines("EHLO c.test", "XX", "EHLO c.test", "QUIT"), 2 * delay, time.Hour},
		{1, lines("EHLO c.test", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "XX", "RCPT TO:<c@example.test>", "QUIT"), 2 * delay, time.Hour},
		{1, lines("EHLO c.test", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "XX", "DATA") + lines("x", ".", "QUIT"), 2 * delay, 3 * delay},
		// Unset, the threshold is ten failures.
		{0, lines("EHLO c.test", "XX", "NOOP", "QUIT"), 0, delay},
		// An accepted message resets the count.
		{2, lines("EHLO c.test", "XX", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "DATA") + lines("x", ".") + lines("XX", "NOOP", "QUIT"), 0, delay},
	} {
		cfg := testConfig()
		cfg.ErrorDelay, cfg.ErrorDelayAfter, cfg.MaxRecipients = delay, tc.after, 1
		start := time.Now()

		out, _, err := run(t, cfg, &recHandler{}, script(tc.in))
		if took := time.Since(start); err != nil || took < tc.min || took >= tc.max {
			t.Errorf("after %d: %s, %v %q", tc.after, took, err, out)
		}
	}

	// A pipelined batch: the replies buffered before a delay go out
	// before it, in a write of their own.
	writes := func(d time.Duration) int {
		cfg := testConfig()
		cfg.ErrorDelay, cfg.ErrorDelayAfter = d, 2

		_, c, _ := run(t, cfg, &recHandler{}, []step{{data: lines("EHLO c.test", "XX", "XX", "QUIT")}})

		return c.writes
	}

	if with, without := writes(delay), writes(0); with <= without {
		t.Errorf("writes with a delay %d, without %d", with, without)
	}

	// A stop during the delay closes with 421 instead of the reply.
	cfg := testConfig()
	cfg.ErrorDelay, cfg.ErrorDelayAfter = time.Hour, 1
	ctx, cancel := context.WithTimeout(context.Background(), delay)

	defer cancel()

	c := &fakeConn{steps: []step{{data: lines("EHLO c.test", "XX", "DATA")}}}
	if err := cfg.Serve(ctx, c, &recHandler{}); !errors.Is(err, ErrShutdown) || strings.Contains(c.out.String(), "500 ") || !strings.HasSuffix(c.out.String(), "421 4.3.2 Service not available, closing connection\r\n") {
		t.Errorf("stopped delay: %v %q", err, c.out.String())
	}
}

func TestServerNonProgressBudget(t *testing.T) {
	{
		cfg := testConfig()
		cfg.MaxNonProgress = 3

		out, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "NOOP", "NOOP", "NOOP", "QUIT")))
		if !errors.Is(err, ErrSessionLimit) || strings.Count(out, "250 2.0.0 OK") != 2 || !strings.Contains(out, "421 4.7.0") {
			t.Fatalf("%v %q", err, out)
		}
	}
}

func TestServerMessagesPerSession(t *testing.T) {
	{
		cfg := testConfig()
		cfg.MaxMessages = 1
		msg := lines("MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".")

		out, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO c.test")+msg+lines("MAIL FROM:<a@a.test>")))
		if !errors.Is(err, ErrSessionLimit) || !strings.Contains(out, "Queued as Q1") || !strings.HasSuffix(out, "421 4.7.0 Too many errors or commands, closing connection\r\n") {
			t.Fatalf("%v %q", err, out)
		}
	}
}

func TestServerDeadlines(t *testing.T) {
	cfg := testConfig()
	cfg.CommandTimeout = time.Minute
	cfg.DataTimeout = 2 * time.Minute
	cfg.SessionTimeout = 90 * time.Second

	out, c, err := run(t, cfg, &recHandler{}, []step{{data: lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA")}, {timeout: true}})
	if !errors.Is(err, ErrSessionTimeout) || !strings.HasSuffix(out, "421 4.4.2 Timeout, closing connection\r\n") {
		t.Fatalf("%v %q", err, out)
	}

	// Command reads use the command timeout; DATA reads are capped by the
	// session deadline.
	if c.deadlines[0] != testNow.Add(time.Minute) || c.deadlines[len(c.deadlines)-1] != testNow.Add(90*time.Second) {
		t.Fatalf("deadlines %v", c.deadlines)
	}

	out, _, err = run(t, cfg, &recHandler{}, []step{{data: lines("EHLO c.test")}, {timeout: true}})
	if !errors.Is(err, ErrSessionTimeout) || !strings.HasSuffix(out, "421 4.4.2 Timeout, closing connection\r\n") {
		t.Fatalf("%v %q", err, out)
	}
}

func TestServerShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := &fakeConn{steps: script(lines("EHLO c.test"))}

	err := testConfig().Serve(ctx, c, &recHandler{})
	if !errors.Is(err, ErrShutdown) || !strings.HasSuffix(c.out.String(), "421 Service not available, closing connection\r\n") {
		t.Fatalf("%v %q", err, c.out.String())
	}
}

func TestServerHandlerOutcomes(t *testing.T) {
	envelope := lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT")

	t.Run("panic before DATA", func(t *testing.T) {
		var got any

		cfg := testConfig()
		cfg.OnPanic = func(v any) { got = v }
		h := &recHandler{rcpt: func(RcptTo) Reply { panic("boom") }}

		out, _, err := run(t, cfg, h, script(envelope))
		if !errors.Is(err, ErrHandlerPanic) || got != "boom" || !strings.HasSuffix(out, "421 4.3.2 Service not available, closing connection\r\n") || h.resets != 1 {
			t.Fatalf("%v %v %q resets %d", err, got, out, h.resets)
		}
	})
}

func TestServerUnknownOutcomeIsSilent(t *testing.T) {
	envelope := lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT")
	silent := map[string]func(io.Reader) DataResult{
		"panic in Data": func(r io.Reader) DataResult { _, _ = io.ReadAll(r); panic("late") },
		"close":         func(r io.Reader) DataResult { _, _ = io.ReadAll(r); return DataResult{Close: true} },
		"positive before EOF": func(io.Reader) DataResult {
			return DataResult{Replies: []Reply{{Code: 250, Lines: []string{"too early"}}}}
		},
		"zero reply": func(r io.Reader) DataResult { _, _ = io.ReadAll(r); return DataResult{Replies: []Reply{{}}} },
		"two replies": func(r io.Reader) DataResult {
			_, _ = io.ReadAll(r)
			return DataResult{Replies: []Reply{{Code: 250}, {Code: 250}}}
		},
	}

	for name, data := range silent {
		t.Run(name, func(t *testing.T) {
			out, _, err := run(t, testConfig(), &recHandler{data: data}, script(envelope))
			if err == nil || !strings.HasSuffix(out, "354 End data with <CR><LF>.<CR><LF>\r\n") {
				t.Fatalf("%v %q: an unknown outcome must close without a reply", err, out)
			}
		})
	}
}

func TestServerHandlerReplies(t *testing.T) {
	envelope := lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT")

	t.Run("negative without reading", func(t *testing.T) {
		h := &recHandler{data: func(io.Reader) DataResult {
			return DataResult{Replies: []Reply{{Code: 451, Enhanced: EnhancedCode{4, 3, 0}, Lines: []string{"Not queued"}}}}
		}}

		out, _, err := run(t, testConfig(), h, script(envelope))
		if err != nil || !strings.Contains(out, "451 4.3.0 Not queued\r\n221 ") {
			t.Fatalf("%v %q", err, out)
		}
	})

	t.Run("invalid reply text", func(t *testing.T) {
		h := &recHandler{rcpt: func(RcptTo) Reply { return Reply{Code: 250, Lines: []string{"bad\x00"}} }}

		out, _, err := run(t, testConfig(), h, script(envelope))
		if !errors.Is(err, ErrHandlerReply) || !strings.HasSuffix(out, "421 4.3.2 Service not available, closing connection\r\n") {
			t.Fatalf("%v %q", err, out)
		}
	})

	t.Run("DATA refused ends the transaction", func(t *testing.T) {
		h := &recHandler{dataStart: func() Reply {
			return Reply{Code: 452, Enhanced: EnhancedCode{4, 3, 1}, Lines: []string{"Insufficient system storage"}}
		}}

		out, _, _ := run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "RCPT TO:<c@a.test>", "QUIT")))
		if !strings.Contains(out, "452 4.3.1 Insufficient system storage\r\n503 5.5.1") || h.resets != 1 {
			t.Fatalf("%q", out)
		}
	})

	t.Run("421 from handler closes", func(t *testing.T) {
		h := &recHandler{mail: func(MailFrom) Reply {
			return Reply{Code: 421, Enhanced: EnhancedCode{4, 3, 2}, Lines: []string{"Going down"}}
		}}

		out, _, err := run(t, testConfig(), h, script(envelope))
		if err == nil || !strings.HasSuffix(out, "421 4.3.2 Going down\r\n") {
			t.Fatalf("%v %q", err, out)
		}
	})
}

func TestServerLMTP(t *testing.T) {
	cfg := testConfig()
	cfg.LMTP = true
	h := &recHandler{data: func(r io.Reader) DataResult {
		if _, err := io.ReadAll(r); err != nil {
			return DataResult{Close: true}
		}

		return DataResult{Replies: []Reply{
			{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"delivered"}},
			{Code: 452, Enhanced: EnhancedCode{4, 2, 2}, Lines: []string{"mailbox full"}},
		}}
	}}

	out, _, err := run(t, cfg, h, script(lines("EHLO c.test", "LHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "RCPT TO:<c@a.test>", "DATA", "x", ".", "QUIT")))
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"220 mx.example.test LMTP ready", "500 Command unrecognized", "250-LIMITS RCPTMAX=", "250 2.0.0 delivered\r\n452 4.2.2 mailbox full\r\n221"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}

	// A content error is repeated for every accepted recipient.
	out, _, _ = run(t, cfg, &recHandler{}, script(lines("LHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "RCPT TO:<c@a.test>", "DATA")+"x\nz\r\n"+lines(".", "QUIT")))
	if strings.Count(out, "554 5.6.0") != 2 {
		t.Fatalf("%q", out)
	}
}

func TestServerHelloAndParameters(t *testing.T) {
	cases := map[string]struct {
		cfg  func(*ServerConfig)
		in   []string
		want []string
	}{
		"HELO has no extensions or enhanced codes": {
			in:   []string{"HELO c.test", "MAIL FROM:<a@a.test> SIZE=10", "MAIL FROM:<a@a.test>"},
			want: []string{"250 mx.example.test\r\n", "555 Parameter not recognized", "250 Sender OK"},
		},
		"invalid hello names": {
			in:   []string{"EHLO", "EHLO a..b", "EHLO a b", "EHLO [1.2.3.4", "HELO [192.0.2.1]"},
			want: []string{"501 Syntax error", "250 mx.example.test\r\n"},
		},
		"BODY without 8BITMIME": {
			in:   []string{"EHLO c.test", "MAIL FROM:<a@a.test> BODY=8BITMIME"},
			want: []string{"555 5.5.4"},
		},
		"BODY with 8BITMIME": {
			cfg:  func(c *ServerConfig) { c.EightBitMIME = true },
			in:   []string{"EHLO c.test", "MAIL FROM:<a@a.test> BODY=8BITMIME", "RSET", "MAIL FROM:<a@a.test> BODY=BINARYMIME"},
			want: []string{"250-8BITMIME", "250 2.1.0", "501 5.5.4"},
		},
		"non-ASCII and SMTPUTF8": {
			in:   []string{"EHLO c.test", "MAIL FROM:<\xc3\xa4@a.test>", "MAIL FROM:<a@a.test> SMTPUTF8"},
			want: []string{"553 5.6.7", "555 5.5.4"},
		},
		"SMTPUTF8 offered": {
			cfg: func(c *ServerConfig) { c.EightBitMIME, c.SMTPUTF8 = true, true },
			in: []string{"EHLO c.test", "MAIL FROM:<\xc3\xa4@a.test>", "MAIL FROM:<\xc3\xa4@b\xc3\xbccher.test> SMTPUTF8",
				"RCPT TO:<\xc3\xb6@a.test>", "RSET", "MAIL FROM:<a@a.test>", "RCPT TO:<\xc3\xb6@a.test>", "RSET", "MAIL FROM:<a@a.test> SMTPUTF8=x"},
			want: []string{"250 SMTPUTF8", "553 5.6.7", "250 2.1.0 Sender OK\r\n250 2.1.5", "250 2.0.0", "250 2.1.0 Sender OK\r\n553 5.6.7", "250 2.0.0 OK\r\n501 5.1.7"},
		},
		"SMTPUTF8 needs 8BITMIME": {
			cfg:  func(c *ServerConfig) { c.SMTPUTF8 = true },
			in:   []string{"EHLO c.test", "MAIL FROM:<a@a.test> SMTPUTF8"},
			want: []string{"250 ENHANCEDSTATUSCODES", "555 5.5.4"},
		},
		"RCPT parameters and syntax": {
			in:   []string{"EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test> NOTIFY=NEVER", "RCPT TO:<>", "RCPT TO:<Postmaster>"},
			want: []string{"555 5.5.4", "501 5.1.3", "250 2.1.5"},
		},
		"other commands": {
			in:   []string{"EHLO c.test", "VRFY x", "VRFY", "HELP", "EXPN x", "STARTTLS", "AUTH PLAIN", "RSET x"},
			want: []string{"252 2.1.5", "501 5.5.4", "214 2.0.0", "502 5.5.1"},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}

			out, _, _ := run(t, cfg, &recHandler{}, script(lines(append(tc.in, "QUIT")...)))
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Fatalf("missing %q in %q", w, out)
				}
			}
		})
	}
}

func TestServerResets(t *testing.T) {
	h := &recHandler{}

	_, _, _ = run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RSET", "MAIL FROM:<a@a.test>", "EHLO c.test", "MAIL FROM:<a@a.test>")))
	// RSET, the second EHLO and the end of the session with an open
	// transaction.
	if h.resets != 3 {
		t.Fatalf("resets %d", h.resets)
	}
}

func TestServerPregreet(t *testing.T) {
	cfg := testConfig()
	cfg.GreetingDelay = time.Second
	h := &recHandler{}

	out, _, err := run(t, cfg, h, script(lines("EHLO early.test")))
	if !errors.Is(err, ErrPregreet) || out != "421 Service not available, closing connection\r\n" || len(h.calls) != 0 {
		t.Fatalf("%v %q %q", err, out, h.calls)
	}

	out, _, err = run(t, cfg, h, []step{{timeout: true}, {data: lines("EHLO c.test", "QUIT")}})
	if err != nil || !strings.HasPrefix(out, "220 ") {
		t.Fatalf("%v %q", err, out)
	}
}

func TestServerConfigPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing hostname must panic")
		}
	}()

	_ = ServerConfig{MaxMessageBytes: 1}.Serve(context.Background(), &fakeConn{}, &recHandler{})
}

// FuzzServerSession runs arbitrary client input through a session. The
// output must be a sequence of well-formed replies, at most one final reply
// per input line plus the greeting and a closing 421, and a positive DATA
// reply only for a handler that read the complete content.
func FuzzServerSession(f *testing.F) {
	f.Add(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT"), uint8(7))
	f.Add("EHLO c\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\na\n.\r\n.\r\n", uint8(3))
	f.Add("LHLO c\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nRCPT TO:<e@d>\r\nDATA\r\nx\r\n.\r\nBDAT 1\r\nx", uint8(1))
	f.Add("\r\n\r\nHELO [1.2.3.4]\r\nMAIL FROM:<> SIZE=99999999999999999999\r\n", uint8(200))

	f.Fuzz(func(t *testing.T, in string, size uint8) {
		cfg := testConfig()
		cfg.MaxErrors, cfg.MaxNonProgress = 5, 10
		cfg.MaxDataLine = 100
		cfg.DataDiscard = 64
		cfg.LMTP = strings.HasPrefix(in, "L")

		accepted, extra := 0, 0
		h := &recHandler{
			rcpt: func(RcptTo) Reply { accepted++; return Reply{} },
			mail: func(MailFrom) Reply { accepted = 0; return Reply{} },
			data: func(r io.Reader) DataResult {
				n := 1
				if cfg.LMTP {
					n = accepted
				}

				// Replies beyond one per DATA line, kept across later
				// transactions.
				extra += max(n-1, 0)

				text := "ok-eof"
				if _, err := io.ReadAll(r); err != nil {
					text = "ok-noeof"
				}

				return DataResult{Replies: repeat(Reply{Code: 250, Lines: []string{text}}, n)}
			},
		}

		// Split after DATA lines, like a client waiting for 354, and
		// into chunks of an input-dependent size.
		chunk := int(size%16) + 1

		var steps []step

		for _, part := range script(in) {
			for k := 0; k < len(part.data); k += chunk {
				steps = append(steps, step{data: part.data[k:min(k+chunk, len(part.data))]})
			}
		}

		c := &fakeConn{steps: steps}
		_ = cfg.Serve(context.Background(), c, h)

		out := c.out.String()
		if strings.Contains(out, "ok-noeof") {
			t.Fatalf("positive reply without the complete content: %q", out)
		}

		r := NewReader(bytes.NewReader(c.out.Bytes()), 0)
		replies := 0

		for r.Offset() < int64(len(out)) {
			rp, err := r.ReadReply(ReplyOptions{})
			if err != nil {
				t.Fatalf("malformed output at %d: %v %q", r.Offset(), err, out)
			}

			if (rp.Code == 220 || rp.Code == 354) && len(rp.Lines[0]) > 0 && rp.Lines[0][0] >= '0' && rp.Lines[0][0] <= '9' {
				t.Fatalf("enhanced code on %d: %q", rp.Code, out)
			}

			replies++
		}

		if limit := strings.Count(in, "\n") + 2 + extra; replies > limit {
			t.Fatalf("%d replies for %d lines: %q", replies, limit, out)
		}
	})
}

// review regression tests (WP-A review)

func envelopeN(n int) string {
	var b strings.Builder

	b.WriteString(lines("EHLO c.test", "MAIL FROM:<a@a.test>"))

	for i := range n {
		b.WriteString("RCPT TO:<r" + strings.Repeat("x", i%3) + "@a.test>\r\n")
	}

	b.WriteString("DATA\r\n")

	return b.String()
}

func afterDATA(out string) string {
	_, rest, _ := strings.Cut(out, "354 End data with <CR><LF>.<CR><LF>\r\n")

	return rest
}

func TestServerInvalidDataReplyIsSilent(t *testing.T) {
	bad := []Reply{
		{Code: 250, Lines: []string{"bad\x00"}},
		{Code: 250, Lines: []string{strings.Repeat("q", 600)}},
		{Code: 250, Enhanced: EnhancedCode{4, 0, 0}},
		{Code: 599},
	}

	for i, rp := range bad {
		h := &recHandler{data: func(r io.Reader) DataResult {
			_, _ = io.ReadAll(r)

			return DataResult{Replies: []Reply{rp}}
		}}

		out, _, err := run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT")))
		if !errors.Is(err, ErrHandlerReply) || afterDATA(out) != "" {
			t.Fatalf("%d: %v %q", i, err, afterDATA(out))
		}
	}

	// LMTP: an invalid reply at index 1 must not let reply 0 out alone.
	cfg := testConfig()
	cfg.LMTP = true
	h := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = io.ReadAll(r)

		return DataResult{Replies: []Reply{{Code: 250}, {Code: 250, Lines: []string{"bad\x00"}}, {Code: 250}}}
	}}

	out, _, err := run(t, cfg, h, script(strings.Replace(envelopeN(3), "EHLO", "LHLO", 1)+lines("x", ".")))
	if !errors.Is(err, ErrHandlerReply) || afterDATA(out) != "" {
		t.Fatalf("%v %q", err, afterDATA(out))
	}
}

func TestServerLMTPRepliesAreComplete(t *testing.T) {
	cfg := testConfig()
	cfg.LMTP = true
	cfg.MaxErrors = 2

	reply := func(code int) Reply { return Reply{Code: code, Lines: []string{"r"}} }

	for name, set := range map[string][]Reply{
		"budget":       {reply(550), reply(550), reply(550), reply(250)},
		"421 in a set": {reply(421), reply(250), reply(250), reply(250)},
	} {
		h := &recHandler{data: func(r io.Reader) DataResult {
			_, _ = io.ReadAll(r)

			return DataResult{Replies: set}
		}}

		out, _, err := run(t, cfg, h, script(strings.Replace(envelopeN(4), "EHLO", "LHLO", 1)+lines("x", ".", "NOOP")))

		rest := afterDATA(out)
		if strings.Count(rest, "\r\n") < 4 || !strings.HasPrefix(rest, "") {
			t.Fatalf("%s: %q", name, rest)
		}

		for i, rp := range set {
			if !strings.HasPrefix(strings.Split(rest, "\r\n")[i], strconv.Itoa(rp.Code)) {
				t.Fatalf("%s: reply %d %q", name, i, rest)
			}
		}

		if err == nil {
			t.Fatalf("%s: session must end after the set", name)
		}
	}

	// SMTP: a handler refusal after DATA is never replaced by the budget.
	cfg = testConfig()
	cfg.MaxErrors = 1
	h := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = io.ReadAll(r)

		return DataResult{Replies: []Reply{{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"spam"}}}}
	}}

	out, _, _ := run(t, cfg, h, script(lines("EHLO c.test", "XX", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".", "QUIT")))
	if !strings.HasPrefix(afterDATA(out), "550 5.7.1 spam\r\n") {
		t.Fatalf("%q", out)
	}
}

func TestServerRecipientOverflowStillDelivers(t *testing.T) {
	h := &recHandler{}

	out, _, err := run(t, testConfig(), h, script(envelopeN(150)+lines("x", ".", "QUIT")))
	if err != nil || strings.Count(out, "250 2.1.5") != 100 || strings.Count(out, "452 4.5.3") != 50 || !strings.Contains(out, "Queued as Q1") {
		t.Fatalf("%v accepted %d", err, strings.Count(out, "250 2.1.5"))
	}

	// More handler rejections than MaxErrors in a transaction with
	// accepted recipients: the rest get 452 and DATA still completes.
	n := 0
	h = &recHandler{rcpt: func(RcptTo) Reply {
		n++
		if n%2 == 0 {
			return Reply{Code: 550, Enhanced: EnhancedCode{5, 1, 1}, Lines: []string{"No such mailbox"}}
		}

		return Reply{}
	}}

	out, _, err = run(t, testConfig(), h, script(envelopeN(30)+lines("x", ".", "QUIT")))
	if err != nil || !strings.Contains(out, "Queued as Q1") {
		t.Fatalf("%v %q", err, out)
	}
}

func TestServerFlushesBeforeEveryRead(t *testing.T) {
	c := &fakeConn{steps: chunks("EHLO c.test\r\nNOOP\r\nNO", "OP\r\nQUIT\r\n")}

	var seen []int

	h := &recHandler{}
	wrapped := &readSpy{Conn: c, onRead: func() { seen = append(seen, c.out.Len()) }}

	if err := testConfig().Serve(context.Background(), wrapped, h); err != nil {
		t.Fatal(err)
	}

	// The second read happens after "NOOP" was answered: its reply is
	// already on the wire although the input buffer held a partial line.
	if len(seen) < 2 || !strings.Contains(c.out.String()[:seen[1]], "250 2.0.0 OK") {
		t.Fatalf("seen %v %q", seen, c.out.String())
	}
}

type readSpy struct {
	Conn
	onRead func()
}

func (r *readSpy) Read(p []byte) (int, error) {
	r.onRead()

	return r.Conn.Read(p)
}

func TestServerRefusedHelloKeepsTransaction(t *testing.T) {
	h := &refusingHello{}

	out, _, _ := run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "EHLO again.test", "RCPT TO:<c@a.test>", "QUIT")))
	if !strings.Contains(out, "550 not now\r\n250 2.1.5") || h.resets != 1 {
		t.Fatalf("%q resets %d", out, h.resets)
	}
}

type refusingHello struct {
	recHandler
	n int
}

func (h *refusingHello) Hello(context.Context, Hello) Reply {
	h.n++
	if h.n > 1 {
		return Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"not now"}}
	}

	return Reply{}
}

func TestServerHandlerReplyClasses(t *testing.T) {
	cases := map[string]*recHandler{
		"Mail 354":      {mail: func(MailFrom) Reply { return Reply{Code: 354} }},
		"Rcpt 199":      {rcpt: func(RcptTo) Reply { return Reply{Code: 199} }},
		"DataStart 250": {dataStart: func() Reply { return Reply{Code: 250} }},
	}

	for name, h := range cases {
		out, _, err := run(t, testConfig(), h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".")))
		if !errors.Is(err, ErrHandlerReply) || !strings.HasSuffix(out, "421 4.3.2 Service not available, closing connection\r\n") {
			t.Fatalf("%s: %v %q", name, err, out)
		}
	}
}

func TestServerBadMailCountedOnce(t *testing.T) {
	cfg := testConfig()
	cfg.MaxNonProgress = 7
	cfg.MaxErrors = 100

	out, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@a.test> X=1", "MAIL FROM:<a@a.test> X=1", "MAIL FROM:<a@a.test> X=1", "MAIL FROM:<a@a.test> X=1", "QUIT")))
	if err != nil || strings.Count(out, "555 5.5.4") != 4 {
		t.Fatalf("%v %q", err, out)
	}
}

func TestServerCancelDuringBlockedRead(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		cfg := testConfig()
		cfg.Now = time.Now

		done <- cfg.Serve(ctx, server, &recHandler{})

		_ = server.Close()
	}()

	r := NewReader(client, 0)
	if rp, err := r.ReadReply(ReplyOptions{}); err != nil || rp.Code != 220 {
		t.Fatalf("%v %+v", err, rp)
	}

	cancel()

	if rp, err := r.ReadReply(ReplyOptions{}); err != nil || rp.Code != 421 {
		t.Fatalf("%v %+v", err, rp)
	}

	if err := <-done; !errors.Is(err, ErrShutdown) {
		t.Fatal(err)
	}
}

func TestServerDataInterrupted(t *testing.T) {
	head := lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA")

	t.Run("timeout", func(t *testing.T) {
		out, _, err := run(t, testConfig(), &recHandler{}, []step{{data: head}, {data: "partial\r\n"}, {timeout: true}})
		if !errors.Is(err, ErrSessionTimeout) || afterDATA(out) != "421 4.4.2 Timeout, closing connection\r\n" {
			t.Fatalf("%v %q", err, out)
		}
	})

	t.Run("client EOF", func(t *testing.T) {
		out, _, err := run(t, testConfig(), &recHandler{}, []step{{data: head}, {data: "partial\r\n"}})
		if err == nil || afterDATA(out) != "" {
			t.Fatalf("%v %q", err, out)
		}
	})

	t.Run("handler ignores the body error", func(t *testing.T) {
		h := &recHandler{data: func(r io.Reader) DataResult {
			_, _ = io.ReadAll(r)

			return DataResult{Replies: []Reply{{Code: 250, Lines: []string{"ok"}}}}
		}}

		out, _, err := run(t, testConfig(), h, []step{{data: head}, {data: "bare\nlf\r\n.\r\n"}})
		if !errors.Is(err, ErrHandlerReply) || afterDATA(out) != "" {
			t.Fatalf("%v %q", err, out)
		}
	})
}

func TestServerPanicsAndArguments(t *testing.T) {
	cfg := testConfig()
	panics := 0
	cfg.OnPanic = func(any) { panics++ }

	h := &panicReset{recHandler: recHandler{dataStart: func() Reply { panic("ds") }}}

	out, _, err := run(t, cfg, h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA", "x", ".")))
	if !errors.Is(err, ErrHandlerPanic) || panics != 2 || !strings.HasSuffix(out, "421 4.3.2 Service not available, closing connection\r\n") {
		t.Fatalf("%v panics %d %q", err, panics, out)
	}

	out, _, _ = run(t, testConfig(), &recHandler{}, chunks(lines("EHLO c.test", "RSET x", "QUIT x", "MAIL FROM:<a@a.test>", "RCPT TO:<b@a.test>", "DATA x"), lines("QUIT")))
	if strings.Count(out, "501 5.5.4") != 3 {
		t.Fatalf("%q", out)
	}
}

type panicReset struct{ recHandler }

func (*panicReset) Reset(context.Context) { panic("reset") }

func TestServerMaxPipelinedFlush(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPipelined = 2
	cfg.MaxNonProgress = 100

	_, c, _ := run(t, cfg, &recHandler{}, chunks(lines("EHLO c.test", "NOOP", "NOOP", "NOOP", "NOOP", "QUIT")))
	// greeting, then the 6 replies of one input chunk in flushes of 2.
	if c.writes != 4 {
		t.Fatalf("writes %d", c.writes)
	}
}

// TestServerRefuse: a 554 refusal replaces the greeting and leaves only
// QUIT, with no handler call (RFC 5321 §3.1); a 421 refusal closes.
func TestServerRefuse(t *testing.T) {
	cfg := testConfig()
	cfg.Refuse = Reply{Code: 554, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"No SMTP service here"}}

	h := &recHandler{}

	out, _, err := run(t, cfg, h, script(lines("EHLO c.test", "MAIL FROM:<a@a.test>", "QUIT")))
	if err != nil || !strings.HasPrefix(out, "554 No SMTP service here\r\n503 Bad sequence of commands\r\n503 Bad sequence of commands\r\n221 ") || len(h.calls) != 0 {
		t.Fatalf("554: %q %v %q", out, err, h.calls)
	}

	// A peer that keeps talking is closed after refusedCommands.
	out, _, err = run(t, cfg, h, script(lines("NOOP", "NOOP", "NOOP", "NOOP", "QUIT")))
	if !errors.Is(err, ErrSessionLimit) || strings.Count(out, "503 ") != refusedCommands || !strings.Contains(out, "421 ") {
		t.Fatalf("talkative refused peer: %q %v", out, err)
	}

	cfg.Refuse = Reply{Code: 421, Enhanced: EnhancedCode{4, 3, 2}, Lines: []string{"Try again later"}}

	out, _, err = run(t, cfg, h, script(lines("EHLO c.test")))
	if !errors.Is(err, ErrRefused) || !strings.HasPrefix(out, "421 Try again later\r\n") || len(h.calls) != 0 {
		t.Fatalf("421: %q %v", out, err)
	}
}

// TestServerOnReply (M4.5 WP-4b): every reply written reaches OnReply
// with the command it answers, the greeting as CONNECT, a final 421 and
// an unknown verb included.
func TestServerOnReply(t *testing.T) {
	var got []string

	cfg := testConfig()
	cfg.OnReply = func(verb string, code int, took time.Duration) {
		if took < 0 || took > time.Minute {
			t.Errorf("%s answered after %v", verb, took)
		}

		got = append(got, verb+" "+strconv.Itoa(code))
	}

	in := lines("EHLO client.example.test", "XYZZY", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test>", "DATA") +
		lines("Subject: t", "", "x", ".") + lines("QUIT")

	if _, _, err := run(t, cfg, &recHandler{}, script(in)); err != nil {
		t.Fatal(err)
	}

	want := "CONNECT 220,EHLO 250,XYZZY 500,MAIL 250,RCPT 250,DATA 354,DATA 250,QUIT 221"
	if s := strings.Join(got, ","); s != want {
		t.Fatalf("replies %s\nwant    %s", s, want)
	}

	// A line that does not parse after EHLO answers no known command.
	got = nil

	if _, _, err := run(t, cfg, &recHandler{}, script(lines("EHLO client.example.test", "\x01bad", "QUIT"))); err != nil {
		t.Fatal(err)
	}

	if s := strings.Join(got, ","); s != "CONNECT 220,EHLO 250,UNKNOWN 500,QUIT 221" {
		t.Fatalf("malformed: %s", s)
	}

	got = nil
	cfg.Refuse = Reply{Code: 421, Lines: []string{"busy"}}

	_, _, _ = run(t, cfg, &recHandler{}, script(lines("QUIT")))

	if s := strings.Join(got, ","); s != "CONNECT 421" {
		t.Fatalf("refusal: %s", s)
	}
}
