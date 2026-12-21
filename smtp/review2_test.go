package smtp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A read past the end of the content during shutdown must not replace the
// handler's positive reply after publication (review S1).
func TestServerReadPastEOFDuringShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	h := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = io.ReadAll(r)

		cancel()

		if n, err := r.Read(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Errorf("read past EOF: %d %v", n, err)
		}

		return DataResult{Replies: []Reply{{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"Queued"}}}}
	}}

	c := &fakeConn{steps: script(lines("EHLO c.test", "MAIL FROM:<a@x.test>", "RCPT TO:<b@x.test>", "DATA") + lines("x", "."))}
	_ = testConfig().Serve(ctx, c, h)

	_, rest, _ := strings.Cut(c.out.String(), "354 ")
	_, rest, _ = strings.Cut(rest, "\r\n")

	if !strings.HasPrefix(rest, "250 2.0.0 Queued\r\n") {
		t.Fatalf("after 354: %q", rest)
	}
}

// clockConn enforces write deadlines against a test clock.
type clockConn struct {
	*fakeConn
	mu       sync.Mutex
	now      time.Time
	deadline time.Time
}

func (c *clockConn) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *clockConn) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(d)
}

func (c *clockConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.deadline = t

	return nil
}

func (c *clockConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	expired := !c.deadline.IsZero() && c.now.After(c.deadline)
	c.mu.Unlock()

	if expired {
		return 0, os.ErrDeadlineExceeded
	}

	return c.fakeConn.Write(p)
}

// Replies that overflow the write buffer go out under a fresh deadline
// (review S2).
func TestServerLargeReplySetAfterSlowData(t *testing.T) {
	// Within DataTimeout but beyond CommandTimeout; and beyond the session
	// end, where the replies still get a final window (re-review N2).
	for _, advance := range []time.Duration{6 * time.Minute, 61 * time.Minute} {
		largeReplySet(t, advance)
	}
}

func largeReplySet(t *testing.T, advance time.Duration) {
	t.Helper()

	const n = 40

	in := lines("LHLO c.test", "MAIL FROM:<a@x.test>")
	for range n {
		in += lines("RCPT TO:<b@x.test>")
	}

	in += lines("DATA") + lines("x", ".")

	c := &clockConn{fakeConn: &fakeConn{steps: script(in)}, now: testNow}
	cfg := testConfig()
	cfg.LMTP, cfg.Now = true, c.Now

	h := &recHandler{data: func(r io.Reader) DataResult {
		_, _ = io.ReadAll(r)

		c.advance(advance)

		var set []Reply
		for range n {
			set = append(set, Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{strings.Repeat("q", 150)}})
		}

		return DataResult{Replies: set}
	}}

	_ = cfg.Serve(context.Background(), c, h)

	_, rest, _ := strings.Cut(c.out.String(), "354 ")
	if got := strings.Count(rest, "250 2.0.0 qqq"); got != n {
		t.Fatalf("%v: replies after DATA: %d", advance, got)
	}
}

// RCPTs answered 452 without a budget charge are bounded too (review
// S4), but a pipelining client far over the limit still delivers the
// accepted part (re-review N1).
func TestServerFree452Bounded(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRecipients = 2

	in := lines("EHLO c.test", "MAIL FROM:<a@x.test>")
	for range 2 + recipientOvershoot + 1 {
		in += lines("RCPT TO:<b@x.test>")
	}

	out, _, err := run(t, cfg, &recHandler{}, chunks(in))
	if !errors.Is(err, ErrSessionLimit) || strings.Count(out, "452 4.5.3") != recipientOvershoot || !strings.HasSuffix(out, "421 4.7.0 Too many errors or commands, closing connection\r\n") {
		t.Fatalf("%v %d", err, strings.Count(out, "452 4.5.3"))
	}
}

func TestServerPipelinedOvershootDelivers(t *testing.T) {
	in := lines("EHLO c.test", "MAIL FROM:<a@x.test>")
	for range 250 {
		in += lines("RCPT TO:<b@x.test>")
	}

	in += lines("DATA") + lines("x", ".") + lines("QUIT")

	out, _, err := run(t, testConfig(), &recHandler{}, script(in))
	if err != nil || strings.Count(out, "250 2.1.5") != 100 || strings.Count(out, "452 4.5.3") != 150 || !strings.Contains(out, "354 ") || !strings.Contains(out, "250 2.0.0 Queued as Q1") {
		t.Fatalf("%v accepted %d", err, strings.Count(out, "250 2.1.5"))
	}
}

func TestServerOvershootResetsPerTransaction(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRecipients = 1

	var in string

	in += lines("EHLO c.test")

	for range 2 {
		in += lines("MAIL FROM:<a@x.test>", "RCPT TO:<b@x.test>")
		for range recipientOvershoot {
			in += lines("RCPT TO:<b@x.test>")
		}

		in += lines("RSET")
	}

	if _, _, err := run(t, cfg, &recHandler{}, chunks(in)); err != nil {
		t.Fatalf("%v", err)
	}
}

func TestServerCleanCloseDuringGreetingDelay(t *testing.T) {
	cfg := testConfig()
	cfg.GreetingDelay = time.Second

	if out, _, err := run(t, cfg, &recHandler{}, nil); err != nil || out != "" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestServerCleanCloseIsNil(t *testing.T) {
	if _, _, err := run(t, testConfig(), &recHandler{}, chunks(lines("EHLO c.test"))); err != nil {
		t.Fatalf("%v", err)
	}
}

// A refused MAIL followed by a close keeps the refusal (review C1).
func TestClientMailRefusalThenClose(t *testing.T) {
	for _, mail := range []string{"550 5.7.1 sender blocked\r\n", "421 4.3.2 closing\r\n"} {
		res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, mail))

		want := "permanent@mail"
		if mail[0] == '4' {
			want = "temporary@mail"
		}

		if outcomes(res) != want || res.Recipients[0].Reply.Code == 0 {
			t.Fatalf("%q: %s %+v", mail, outcomes(res), res.Recipients[0])
		}
	}
}

// Cancellation during a blocked read is reported as ErrAborted (review C2).
func TestClientCancelDuringBlockedRead(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		buf := make([]byte, 512)
		_, _ = b.Write([]byte("220 p\r\n"))
		_, _ = b.Read(buf) // EHLO, then no reply

		cancel()
	}()

	cfg := clientConfig()
	cfg.Now = time.Now

	res := cfg.Send(ctx, a, envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), Hooks{})
	if !errors.Is(res.Err, ErrAborted) || res.Terminated || outcomes(res) != "temporary@hello" {
		t.Fatalf("%v %s", res.Err, outcomes(res))
	}
}

// A 3xx final reply leaves the outcome open (review C3); a positive reply
// to DATA other than 354 loses synchronization (review C4).
func TestClientProtocolViolations(t *testing.T) {
	res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks(
		"220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "354 again\r\n"))
	if outcomes(res) != "uncertain@final" || !errors.Is(res.Err, ErrReplySyncLost) {
		t.Fatalf("3xx final: %s %v", outcomes(res), res.Err)
	}

	res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks(
		"220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "250 odd\r\n", "221 bye\r\n"))
	if outcomes(res) != "temporary@data" || strings.Contains(c.out.String(), "QUIT") {
		t.Fatalf("2xx to DATA: %s %q", outcomes(res), c.out.String())
	}
}

// failConn fails one write.
type failConn struct {
	*fakeConn
	failAt int
}

func (c *failConn) Write(p []byte) (int, error) {
	if c.writes+1 == c.failAt {
		c.writes++

		return 0, errors.New("injected write failure")
	}

	return c.fakeConn.Write(p)
}

// Every write failure before the terminator is temporary; a failed
// terminator write is uncertain; a failed QUIT changes nothing (review C7).
func TestClientWriteFailureAtEveryStep(t *testing.T) {
	want := map[int]string{1: "temporary@hello", 2: "temporary@mail", 3: "temporary@data", 4: "temporary@content", 5: "uncertain@final", 6: "accepted@final"}

	for k := 1; k <= 6; k++ {
		c := &failConn{fakeConn: &fakeConn{steps: chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n")}, failAt: k}
		res := clientConfig().Send(context.Background(), c, envelope("a@x.test", "b@y.test"), strings.NewReader("Hi\r\n"), Hooks{})

		if outcomes(res) != want[k] || res.Terminated != (k >= 5) {
			t.Fatalf("write %d: %s terminated=%v err=%v", k, outcomes(res), res.Terminated, res.Err)
		}
	}
}

// Malformed content is a local, permanent refusal found before the
// handoff-risk hook (review C5).
func TestClientContentDefectBeforeHook(t *testing.T) {
	for _, content := range []string{"Hi", "a\nb\r\n", "a\rb\r\n"} {
		hooked := false

		res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), content, Hooks{BeforeFinalDot: func([]int) error { hooked = true; return nil }}, chunks(
			"220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 queued\r\n"))

		r := res.Recipients[0]
		if hooked || res.Terminated || outcomes(res) != "permanent@content" || !r.Local || r.Reply.Code != 554 || !errors.Is(res.Err, ErrLocalRefusal) || strings.Contains(c.out.String(), "QUIT") {
			t.Fatalf("%q: hooked=%v %s %+v %v", content, hooked, outcomes(res), r, res.Err)
		}
	}
}
