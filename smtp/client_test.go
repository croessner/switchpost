package smtp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func clientConfig() ClientConfig {
	return ClientConfig{LocalName: "out.example.test", Now: func() time.Time { return testNow }}
}

const ehloFull = "250-peer.test\r\n250-PIPELINING\r\n250-SIZE 1000\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n"

func path(s string) Path {
	if s == "" {
		return Path{Null: true}
	}

	local, domain, _ := strings.Cut(s, "@")

	return Path{Local: local, Domain: domain}
}

func envelope(from string, to ...string) Envelope {
	env := Envelope{From: path(from)}
	for _, t := range to {
		env.To = append(env.To, path(t))
	}

	return env
}

func send(t *testing.T, cfg ClientConfig, env Envelope, content string, hooks Hooks, steps []step) (Result, *fakeConn) {
	t.Helper()

	c := &fakeConn{steps: steps}
	res := cfg.Send(context.Background(), c, env, strings.NewReader(content), hooks)

	return res, c
}

func outcomes(res Result) string {
	parts := make([]string, len(res.Recipients))
	for i, r := range res.Recipients {
		parts[i] = r.Outcome.String() + "@" + r.Phase.String()
	}

	return strings.Join(parts, ",")
}

func TestClientPipelinedTransaction(t *testing.T) {
	env := envelope("a@x.test", "b@y.test", "c@y.test")
	env.Size = 9

	res, c := send(t, clientConfig(), env, "Hi\r\n.dot\r\n", Hooks{}, chunks(
		"220 peer.test ESMTP\r\n", ehloFull,
		"250 2.1.0 OK\r\n250 2.1.5 OK\r\n451 4.3.0 try later\r\n",
		"354 go\r\n", "250 2.0.0 queued\r\n", "221 2.0.0 bye\r\n"))

	want := "EHLO out.example.test\r\nMAIL FROM:<a@x.test> SIZE=9\r\nRCPT TO:<b@y.test>\r\nRCPT TO:<c@y.test>\r\nDATA\r\nHi\r\n..dot\r\n.\r\nQUIT\r\n"
	if c.out.String() != want {
		t.Fatalf("%q", c.out.String())
	}

	if outcomes(res) != "accepted@final,temporary@rcpt" || !res.Terminated || res.Err != nil {
		t.Fatalf("%s %+v", outcomes(res), res)
	}

	if res.Recipients[1].Reply.Enhanced != (EnhancedCode{4, 3, 0}) {
		t.Fatalf("enhanced %+v", res.Recipients[1].Reply)
	}

	// EHLO, the MAIL and RCPT group, DATA, the content, the terminator
	// (flushed separately, after the handoff-risk hook), QUIT.
	if c.writes != 6 {
		t.Fatalf("writes %d", c.writes)
	}
}

func TestClientSerialAndHELO(t *testing.T) {
	res, c := send(t, clientConfig(), envelope("", "b@y.test"), "x\r\n", Hooks{}, chunks(
		"220 peer.test\r\n", "502 not here\r\n", "250 peer.test\r\n",
		"250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n"))

	want := "EHLO out.example.test\r\nHELO out.example.test\r\nMAIL FROM:<>\r\nRCPT TO:<b@y.test>\r\nDATA\r\nx\r\n.\r\nQUIT\r\n"
	if c.out.String() != want || outcomes(res) != "accepted@final" {
		t.Fatalf("%q %s", c.out.String(), outcomes(res))
	}
}

func TestClientRefusals(t *testing.T) {
	cases := map[string]struct {
		steps    []step
		outcomes string
		noData   bool
	}{
		"greeting 554": {
			steps: chunks("554 go away\r\n", "221 bye\r\n"), outcomes: "temporary@greeting,temporary@greeting", noData: true,
		},
		"EHLO 550": {
			steps: chunks("220 p\r\n", "550 no\r\n", "221 bye\r\n"), outcomes: "temporary@hello,temporary@hello", noData: true,
		},
		"MAIL 550": {
			steps: chunks("220 p\r\n", ehloFull, "550 5.7.1 sender\r\n503 5.5.1 seq\r\n503 5.5.1 seq\r\n", "221 bye\r\n"), outcomes: "permanent@mail,permanent@mail", noData: true,
		},
		"RCPT 552 is temporary, 550 permanent": {
			steps: chunks("220 p\r\n", ehloFull, "250 ok\r\n552 5.2.2 full\r\n550 5.1.1 unknown\r\n", "221 bye\r\n"), outcomes: "temporary@rcpt,permanent@rcpt", noData: true,
		},
		"DATA 554": {
			steps: chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n250 ok\r\n", "554 5.7.0 no\r\n", "221 bye\r\n"), outcomes: "permanent@data,permanent@data", noData: true,
		},
		"final 550": {
			steps: chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n250 ok\r\n", "354 go\r\n", "550 5.7.1 spam\r\n", "221 bye\r\n"), outcomes: "permanent@final,permanent@final",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test", "c@y.test"), "x\r\n", Hooks{}, tc.steps)
			if outcomes(res) != tc.outcomes || res.Terminated == tc.noData {
				t.Fatalf("%s terminated %v", outcomes(res), res.Terminated)
			}

			if tc.noData == strings.Contains(c.out.String(), "x\r\n.\r\n") || !strings.HasSuffix(c.out.String(), "QUIT\r\n") {
				t.Fatalf("%q", c.out.String())
			}
		})
	}
}

func TestClientConnectionLoss(t *testing.T) {
	t.Run("before the terminator", func(t *testing.T) {
		res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n"))
		if outcomes(res) != "temporary@data" || res.Terminated || res.Err == nil || strings.Contains(c.out.String(), "QUIT") {
			t.Fatalf("%s %+v %q", outcomes(res), res, c.out.String())
		}
	})

	t.Run("after the terminator", func(t *testing.T) {
		res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n"))
		if outcomes(res) != "uncertain@final" || !res.Terminated || strings.Contains(c.out.String(), "QUIT") {
			t.Fatalf("%s %+v %q", outcomes(res), res, c.out.String())
		}
	})

	t.Run("malformed final reply", func(t *testing.T) {
		res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "25O queued\r\n"))
		if outcomes(res) != "uncertain@final" || !errors.Is(res.Err, ErrReplySyncLost) {
			t.Fatalf("%s %v", outcomes(res), res.Err)
		}
	})

	t.Run("timeout reading RCPT replies", func(t *testing.T) {
		res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test", "c@y.test"), "x\r\n", Hooks{}, []step{{data: "220 p\r\n"}, {data: ehloFull}, {data: "250 ok\r\n250 ok\r\n"}, {timeout: true}})
		if outcomes(res) != "temporary@rcpt,temporary@rcpt" || res.Terminated {
			t.Fatalf("%s", outcomes(res))
		}
	})
}

func TestClientLMTP(t *testing.T) {
	cfg := clientConfig()
	cfg.LMTP = true
	env := envelope("a@x.test", "b@y.test", "c@y.test", "d@y.test")
	lhlo := "250-peer.test\r\n250-PIPELINING\r\n250 ENHANCEDSTATUSCODES\r\n"

	res, c := send(t, cfg, env, "x\r\n", Hooks{}, chunks("220 p LMTP\r\n", lhlo,
		"250 ok\r\n250 ok\r\n550 5.1.1 unknown\r\n250 ok\r\n", "354 go\r\n", "250 2.0.0 delivered\r\n452 4.2.2 full\r\n", "221 bye\r\n"))
	if !strings.HasPrefix(c.out.String(), "LHLO out.example.test\r\n") || outcomes(res) != "accepted@final,permanent@rcpt,temporary@final" {
		t.Fatalf("%q %s", c.out.String(), outcomes(res))
	}

	// The first reply arrives, then the connection drops: only the rest
	// is uncertain.
	res, _ = send(t, cfg, env, "x\r\n", Hooks{}, chunks("220 p LMTP\r\n", lhlo,
		"250 ok\r\n250 ok\r\n250 ok\r\n250 ok\r\n", "354 go\r\n", "250 2.0.0 delivered\r\n"))
	if outcomes(res) != "accepted@final,uncertain@final,uncertain@final" {
		t.Fatalf("%s", outcomes(res))
	}

	// LMTP never falls back to HELO.
	res, c = send(t, cfg, env, "x\r\n", Hooks{}, chunks("220 p\r\n", "500 what\r\n", "221 bye\r\n"))
	if strings.Contains(c.out.String(), "HELO") || res.Recipients[0].Phase != PhaseHello {
		t.Fatalf("%q", c.out.String())
	}
}

func TestClientBeforeFinalDot(t *testing.T) {
	steps := func() []step {
		return chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n")
	}

	var seen string

	var conn *fakeConn

	hooks := Hooks{BeforeFinalDot: func(accepted []int) error {
		seen = conn.out.String()

		if len(accepted) != 1 || accepted[0] != 0 {
			t.Errorf("accepted %v", accepted)
		}

		return nil
	}}

	conn = &fakeConn{steps: steps()}

	res := clientConfig().Send(context.Background(), conn, envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), hooks)
	if !strings.HasSuffix(seen, "DATA\r\nx\r\n") || outcomes(res) != "accepted@final" {
		t.Fatalf("hook saw %q; %s", seen, outcomes(res))
	}

	// A refusing hook aborts without the terminator and without QUIT.
	refuse := Hooks{BeforeFinalDot: func([]int) error { return errors.New("lease lost") }}

	res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "x\r\n", refuse, steps())
	if !strings.HasSuffix(c.out.String(), "DATA\r\nx\r\n") || res.Terminated || outcomes(res) != "temporary@content" || !errors.Is(res.Err, ErrAborted) {
		t.Fatalf("%q %s %v", c.out.String(), outcomes(res), res.Err)
	}
}

func TestClientCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := &fakeConn{steps: chunks("220 p\r\n", ehloFull)}

	res := clientConfig().Send(ctx, c, envelope("a@x.test", "b@y.test"), strings.NewReader("x\r\n"), Hooks{})
	if outcomes(res) != "temporary@greeting" || !errors.Is(res.Err, ErrAborted) || c.out.Len() != 0 {
		t.Fatalf("%s %v %q", outcomes(res), res.Err, c.out.String())
	}
}

func TestClientLocalChecks(t *testing.T) {
	env := envelope("a@x.test", "b@y.test")
	env.EightBit = true

	res, c := send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks("220 p\r\n", "250-p\r\n250 PIPELINING\r\n", "221 bye\r\n"))
	if outcomes(res) != "permanent@mail" || !res.Recipients[0].Local || res.Recipients[0].Reply.Enhanced != (EnhancedCode{5, 6, 3}) || strings.Contains(c.out.String(), "MAIL") {
		t.Fatalf("%s %q", outcomes(res), c.out.String())
	}

	// With 8BITMIME the parameter is sent.
	_, c = send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 ok\r\n", "221 bye\r\n"))
	if !strings.Contains(c.out.String(), "MAIL FROM:<a@x.test> BODY=8BITMIME\r\n") {
		t.Fatalf("%q", c.out.String())
	}

	env = envelope("a@x.test", "b@y.test")
	env.Size = 1001

	res, _ = send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "221 bye\r\n"))
	if outcomes(res) != "permanent@mail" || res.Recipients[0].Reply.Code != 552 {
		t.Fatalf("%s", outcomes(res))
	}

	// A recipient that cannot be encoded is refused locally; the others
	// are still sent.
	env = envelope("a@x.test", "b@y.test")
	env.To = append([]Path{{Local: "\"bad>\"", Domain: "y.test"}}, env.To...)

	res, c = send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 ok\r\n", "221 bye\r\n"))
	if outcomes(res) != "permanent@rcpt,accepted@final" || !res.Recipients[0].Local || strings.Count(c.out.String(), "RCPT") != 1 {
		t.Fatalf("%s %q", outcomes(res), c.out.String())
	}
}

func TestClientContentDefect(t *testing.T) {
	res, c := send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "no final crlf", Hooks{}, chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 ok\r\n"))
	if res.Terminated || outcomes(res) != "permanent@content" || strings.HasSuffix(c.out.String(), ".\r\n") {
		t.Fatalf("%s %q", outcomes(res), c.out.String())
	}

	// A local read error of the content is not a handoff either.
	conn := &fakeConn{steps: chunks("220 p\r\n", ehloFull, "250 ok\r\n250 ok\r\n", "354 go\r\n")}

	res = clientConfig().Send(context.Background(), conn, envelope("a@x.test", "b@y.test"), io.MultiReader(strings.NewReader("x\r\n"), spoolErr{}), Hooks{})
	if res.Terminated || outcomes(res) != "temporary@content" {
		t.Fatalf("%s", outcomes(res))
	}
}

type spoolErr struct{}

func (spoolErr) Read([]byte) (int, error) { return 0, errors.New("spool read failed") }

// FuzzClientTransaction feeds arbitrary server output to a transaction. A
// recipient is uncertain or finally accepted only after the terminator, and
// every recipient gets a result.
func FuzzClientTransaction(f *testing.F) {
	f.Add("220 p\r\n"+ehloFull+"250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n221 bye\r\n", false)
	f.Add("220 p\r\n250-p\r\n250 PIPELINING\r\n250 ok\r\n452 no\r\n250 ok\r\n354 go\r\n250 ok\r\n", true)
	f.Add("220 p\r\n502 x\r\n250 p\r\n250 ok\r\n250 ok\r\n250 ok\r\n354 go\r\n", false)

	f.Fuzz(func(t *testing.T, in string, lmtp bool) {
		cfg := clientConfig()
		cfg.LMTP = lmtp

		var steps []step
		for i := 0; i < len(in); i += 11 {
			steps = append(steps, step{data: in[i:min(i+11, len(in))]})
		}

		c := &fakeConn{steps: steps}
		res := cfg.Send(context.Background(), c, envelope("a@x.test", "b@y.test", "c@y.test"), strings.NewReader("x\r\n"), Hooks{})

		if len(res.Recipients) != 2 {
			t.Fatalf("results %d", len(res.Recipients))
		}

		for _, r := range res.Recipients {
			if !res.Terminated && (r.Outcome == OutcomeUncertain || r.Phase == PhaseFinal) {
				t.Fatalf("%s before the terminator", r.Outcome)
			}

			if r.Outcome == OutcomeAccepted && r.Phase != PhaseFinal {
				t.Fatalf("accepted at %s", r.Phase)
			}
		}

		if res.Terminated && !strings.Contains(c.out.String(), "\r\n.\r\n") {
			t.Fatalf("terminated without terminator: %q", c.out.String())
		}
	})
}

// TestClientRcptWritten: RcptWritten
// marks exactly the RCPT commands handed to the peer: all of a pipelined
// group refused at MAIL, only the first when a serial session drops at
// its reply.
func TestClientRcptWritten(t *testing.T) {
	res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test", "c@y.test"), "x\r\n", Hooks{}, chunks(
		"220 p\r\n", ehloFull, "550 5.7.1 sender\r\n503 5.5.1 seq\r\n503 5.5.1 seq\r\n", "221 bye\r\n"))
	if fmt.Sprint(res.RcptWritten) != "[true true]" || outcomes(res) != "permanent@mail,permanent@mail" {
		t.Fatalf("pipelined: %v %s", res.RcptWritten, outcomes(res))
	}

	res, _ = send(t, clientConfig(), envelope("a@x.test", "b@y.test", "c@y.test", "d@y.test"), "x\r\n", Hooks{}, chunks(
		"220 p\r\n", "250 p\r\n", "250 ok\r\n"))
	if fmt.Sprint(res.RcptWritten) != "[true false false]" || res.Err == nil {
		t.Fatalf("serial: %v %s", res.RcptWritten, outcomes(res))
	}
}
