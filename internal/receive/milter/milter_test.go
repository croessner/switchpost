package milter

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

func open(t *testing.T, f *miltertest.Filter, actions uint32) *Session {
	t.Helper()

	s, err := Open(context.Background(), Config{
		Network: "unix", Address: f.Socket, Actions: actions,
		ConnectTimeout: time.Second, CommandTimeout: time.Second, EOMTimeout: 2 * time.Second, MaxBody: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(s.Close)

	return s
}

// TestDialogue: every event in order with its arguments and macros, the
// replies, and the modifications at the end of message.
func TestDialogue(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{
		Actions: ActAddHeaders | ActChgHeaders | ActAddRcpt | ActDelRcpt | ActChgFrom | ActChgBody | ActQuarantine,
		Answer:  dialogueAnswer,
	})
	s := open(t, f, ActAddHeaders|ActChgHeaders|ActAddRcpt|ActDelRcpt|ActChgFrom|ActChgBody|ActQuarantine)
	ctx := context.Background()

	steps := []func() (Response, error){
		func() (Response, error) {
			return s.Connect(ctx, Macros{"j": "mx.example.test", "{daemon_name}": "MX"}, "unknown", '4', 2525, "192.0.2.1")
		},
		func() (Response, error) { return s.Helo(ctx, nil, "client.example.test") },
		func() (Response, error) {
			return s.Mail(ctx, Macros{"i": "Q1"}, "<s@example.org>", []string{"SIZE=10"})
		},
		func() (Response, error) { return s.Rcpt(ctx, nil, "<a@example.test>", nil) },
		func() (Response, error) { return s.Data(ctx, nil) },
		func() (Response, error) { return s.Header(ctx, "Subject", "hi") },
		func() (Response, error) { return s.EOH(ctx, nil) },
		func() (Response, error) { return s.Body(ctx, []byte("body\r\n")) },
	}

	for i, step := range steps {
		if rp, err := step(); err != nil || rp.Action != RespContinue {
			t.Fatalf("step %d: %+v %v", i, rp, err)
		}
	}

	if rp, err := s.Rcpt(ctx, nil, "<bad@example.test>", nil); err != nil || rp.Action != RespReject || rp.Code != 550 || rp.Text != "5.7.1 no such user" {
		t.Fatalf("reply code: %+v %v", rp, err)
	}

	rp, mods, err := s.EOM(ctx, Macros{"i": "Q1"})
	if err != nil || rp.Action != RespAccept || len(mods) != 8 {
		t.Fatalf("EOM: %+v %+v %v", rp, mods, err)
	}

	checkMods(t, mods)

	s.Close()
	time.Sleep(50 * time.Millisecond)

	checkDialogue(t, f.Events()[0])
}

// dialogueAnswer scripts the filter of TestDialogue.
func dialogueAnswer(e miltertest.Event) []miltertest.Packet {
	switch e.Cmd {
	case 'R':
		if e.Args[0] == "<bad@example.test>" {
			return []miltertest.Packet{miltertest.ReplyCode("550 5.7.1 no such user")}
		}
	case 'E':
		return []miltertest.Packet{
			miltertest.Progress,
			miltertest.AddHeader("X-Spam", "yes"),
			miltertest.InsHeader(0, "X-First", "1"),
			miltertest.ChgHeader(1, "Subject", ""),
			miltertest.AddRcpt("<copy@example.test>"),
			miltertest.DelRcpt("<a@example.test>"),
			miltertest.ChgFrom("<new@example.test>"),
			miltertest.ReplBody([]byte("new body\r\n")),
			miltertest.Quarantine("spam"),
			miltertest.Accept,
		}
	}

	return []miltertest.Packet{miltertest.Continue}
}

// checkMods checks the modifications of TestDialogue in order.
func checkMods(t *testing.T, mods []Modification) {
	t.Helper()

	if mods[0].Kind != ModAddHeader || mods[0].Name != "X-Spam" || mods[0].Value != "yes" || mods[2].Index != 1 || mods[2].Value != "" ||
		mods[5].Value != "<new@example.test>" || string(mods[6].Body) != "new body\r\n" || mods[7].Value != "spam" {
		t.Errorf("modifications: %+v", mods)
	}
}

// checkDialogue checks the commands of TestDialogue as the filter saw them.
func checkDialogue(t *testing.T, ev []miltertest.Event) {
	t.Helper()

	if ev[0].Cmd != 'C' || ev[0].Macros["j"] != "mx.example.test" || ev[0].Macros["{daemon_name}"] != "MX" || ev[0].Args[0] != "unknown" {
		t.Errorf("connect: %+v", ev[0])
	}

	if ev[2].Cmd != 'M' || ev[2].Args[0] != "<s@example.org>" || ev[2].Args[1] != "SIZE=10" || ev[2].Macros["i"] != "Q1" {
		t.Errorf("mail: %+v", ev[2])
	}

	if ev[len(ev)-1].Cmd != 'Q' {
		t.Errorf("last event: %+v", ev[len(ev)-1])
	}
}

// TestNegotiation: steps the filter does not want are not sent, steps
// it will not answer are not waited for, symbol lists filter macros and
// both names of a macro are one.
func TestNegotiation(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{
		Actions:  ActSetSymList,
		Protocol: pNoHelo | pNRConn | pNoBody,
		SymLists: map[uint32]string{StageConnect: "{j} daemon_name"},
		NoReply:  "C",
	})
	s := open(t, f, 0)
	ctx := context.Background()

	for i, step := range []func() (Response, error){
		func() (Response, error) {
			return s.Connect(ctx, Macros{"j": "mx", "{daemon_name}": "MX", "{other}": "x"}, "unknown", '4', 25, "192.0.2.1")
		},
		func() (Response, error) { return s.Helo(ctx, nil, "x") },
		func() (Response, error) { return s.Mail(ctx, nil, "<a@example.org>", nil) },
	} {
		if rp, err := step(); err != nil || rp.Action != RespContinue {
			t.Fatalf("step %d: %+v %v", i, rp, err)
		}
	}

	if s.WantsBody() || !s.WantsHeaders() {
		t.Errorf("wants body %v, headers %v", s.WantsBody(), s.WantsHeaders())
	}

	s.Close()
	time.Sleep(50 * time.Millisecond)

	ev := f.Events()[0]
	if len(ev) != 3 || ev[0].Cmd != 'C' || ev[1].Cmd != 'M' || ev[2].Cmd != 'Q' {
		t.Fatalf("events: %+v", ev)
	}

	if m := ev[0].Macros; m["j"] != "mx" || m["{daemon_name}"] != "MX" || m["{other}"] != "" {
		t.Errorf("connect macros: %v", m)
	}
}

// TestContract: replies that break the protocol end the dialogue.
func TestContract(t *testing.T) {
	many := make([]miltertest.Packet, 0, maxModifications+2)
	for range maxModifications + 1 {
		many = append(many, miltertest.AddHeader("X", "y"))
	}

	many = append(many, miltertest.Continue)

	big := []miltertest.Packet{miltertest.AddHeader("X", strings.Repeat("y", 60000))}
	for range maxModificationBytes / 60000 {
		big = append(big, miltertest.AddHeader("X", strings.Repeat("y", 60000)))
	}

	big = append(big, miltertest.Continue)

	for name, tc := range map[string]struct {
		opts    miltertest.Options
		grants  uint32
		held    uint32
		answer  []miltertest.Packet
		openErr bool
		eom     bool
	}{
		"old version": {opts: miltertest.Options{Version: 2}, openErr: true},
		// Requested beyond the grants: negotiated without it, refused when used.
		"ungranted body":       {opts: miltertest.Options{Actions: ActAddHeaders | ActChgBody}, grants: ActAddHeaders, eom: true, answer: []miltertest.Packet{miltertest.ReplBody([]byte("x")), miltertest.Continue}},
		"ungranted quarantine": {opts: miltertest.Options{Actions: 0x3f}, grants: ActAddHeaders | ActChgHeaders, eom: true, answer: []miltertest.Packet{miltertest.Quarantine("held"), miltertest.Continue}},
		"ungranted recipient":  {opts: miltertest.Options{Actions: 0x3f}, grants: ActAddHeaders | ActChgHeaders, eom: true, answer: []miltertest.Packet{miltertest.AddRcpt("<x@example.test>"), miltertest.Continue}},
		"withheld addition":    {opts: miltertest.Options{Actions: ActAddHeaders | ActChgHeaders}, grants: ActAddHeaders | ActChgHeaders, held: ActAddHeaders, eom: true, answer: []miltertest.Packet{miltertest.AddHeader("X", "y"), miltertest.Continue}},
		"unknown step":         {opts: miltertest.Options{Protocol: 0x800}, openErr: true},
		"modification at rcpt": {answer: []miltertest.Packet{miltertest.AddHeader("X", "y"), miltertest.Continue}},
		"unknown reply":        {answer: []miltertest.Packet{{Cmd: 'z'}}},
		"bad reply code":       {answer: []miltertest.Packet{miltertest.ReplyCode("250 ok")}},
		"skip outside body":    {answer: []miltertest.Packet{{Cmd: 's'}}},
		"not negotiated":       {opts: miltertest.Options{Actions: ActAddHeaders}, grants: ActAddHeaders | ActChgBody, eom: true, answer: []miltertest.Packet{miltertest.ReplBody([]byte("x")), miltertest.Continue}},
		"too many changes":     {opts: miltertest.Options{Actions: ActAddHeaders}, grants: ActAddHeaders, eom: true, answer: many},
		"changes too large":    {opts: miltertest.Options{Actions: ActAddHeaders}, grants: ActAddHeaders, eom: true, answer: big},
		"unterminated header":  {opts: miltertest.Options{Actions: ActAddHeaders}, grants: ActAddHeaders, eom: true, answer: []miltertest.Packet{{Cmd: 'h', Data: []byte("X\x00y")}, miltertest.Continue}},
	} {
		t.Run(name, func(t *testing.T) {
			answer := tc.answer
			tc.opts.Answer = func(miltertest.Event) []miltertest.Packet { return answer }
			f := miltertest.Start(t, tc.opts)

			s, err := Open(context.Background(), Config{Network: "unix", Address: f.Socket, Actions: tc.grants, Withheld: tc.held, CommandTimeout: time.Second, EOMTimeout: time.Second})
			if tc.openErr {
				if err == nil || !errors.Is(err, ErrContract) {
					t.Fatalf("open: %v", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			defer s.Close()

			if tc.eom {
				_, _, err = s.EOM(context.Background(), nil)
			} else {
				_, err = s.Rcpt(context.Background(), nil, "<a@example.test>", nil)
			}

			if !errors.Is(err, ErrContract) {
				t.Fatalf("error: %v", err)
			}

			if _, err := s.Data(context.Background(), nil); err == nil {
				t.Error("dialogue continued after a violation")
			}
		})
	}
}

// TestTimeouts: a silent filter times out per command, and progress
// replies do not extend the end-of-message deadline.
func TestTimeouts(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'E' {
			ps := []miltertest.Packet{}
			for range 30 {
				ps = append(ps, miltertest.Progress)
			}

			time.Sleep(400 * time.Millisecond)

			return append(ps, miltertest.Continue)
		}

		time.Sleep(300 * time.Millisecond)

		return []miltertest.Packet{miltertest.Continue}
	}})

	s, err := Open(context.Background(), Config{Network: "unix", Address: f.Socket, CommandTimeout: 100 * time.Millisecond, EOMTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if _, err := s.Helo(context.Background(), nil, "x"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("command timeout: %v after %v", err, time.Since(start))
	}

	s.Close()

	s, err = Open(context.Background(), Config{Network: "unix", Address: f.Socket, CommandTimeout: time.Second, EOMTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, _, err := s.EOM(context.Background(), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("EOM timeout: %v", err)
	}
}

func TestReplyCode(t *testing.T) {
	for in, want := range map[string]Response{
		"451 4.7.1 later": {Action: RespTempfail, Code: 451, Text: "4.7.1 later"},
		"554":             {Action: RespReject, Code: 554},
		"550-multi":       {Action: RespReject, Code: 550, Text: "multi"},
	} {
		if got, err := parseReplyCode(append([]byte(in), 0)); err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}

	for _, in := range []string{"250 ok", "600 x", "45", "4511 x", "abc"} {
		if _, err := parseReplyCode(append([]byte(in), 0)); err == nil {
			t.Errorf("%q accepted", in)
		}
	}

	if strings.Contains(canonicalMacro("{j}"), "{") || canonicalMacro("daemon_name") != "{daemon_name}" {
		t.Error("canonical macro names")
	}
}

// TestRequestBeyondGrants: a filter that names every action it knows, as
// Rspamd does, negotiates with the granted ones and may use those.
func TestRequestBeyondGrants(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Actions: 0x3f, Answer: func(miltertest.Event) []miltertest.Packet {
		return []miltertest.Packet{miltertest.AddHeader("X-Checked", "yes"), miltertest.Continue}
	}})

	s, err := Open(context.Background(), Config{Network: "unix", Address: f.Socket, Actions: ActAddHeaders | ActChgHeaders, CommandTimeout: time.Second, EOMTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if got := s.Actions(); got != ActAddHeaders|ActChgHeaders {
		t.Fatalf("actions %#x", got)
	}

	if _, mods, err := s.EOM(context.Background(), nil); err != nil || len(mods) != 1 || mods[0].Name != "X-Checked" {
		t.Fatalf("granted change: %+v %v", mods, err)
	}
}
