package smtp

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

var errHook = errors.New("hook")

// TestClientHooks: a hook's error defers the recipients it concerns
// locally (Hooked, 451 4.7.0); nothing of a deferred recipient is
// written after the hook, and the session ends with QUIT.
func TestClientHooks(t *testing.T) {
	env := envelope("a@x.test", "b@y.test", "c@y.test")

	for name, tc := range map[string]struct {
		hooks    Hooks
		steps    []step
		want     string
		outcomes string
	}{
		"greeting": {
			Hooks{Greeting: func(Reply) error { return errHook }},
			chunks("220 peer.test ESMTP\r\n", "221 bye\r\n"),
			"QUIT\r\n", "temporary@greeting,temporary@greeting",
		},
		"hello": {
			Hooks{Hello: func(kw []string, tls bool) error {
				if tls || strings.Join(kw, " ") != "PIPELINING SIZE 8BITMIME ENHANCEDSTATUSCODES" {
					t.Errorf("keywords %q tls %v", kw, tls)
				}

				return errHook
			}},
			chunks("220 peer.test ESMTP\r\n", ehloFull, "221 bye\r\n"),
			"EHLO out.example.test\r\nQUIT\r\n", "temporary@hello,temporary@hello",
		},
		"mail": {
			Hooks{BeforeMail: func(Path, []string) error { return errHook }},
			chunks("220 peer.test ESMTP\r\n", ehloFull, "221 bye\r\n"),
			"EHLO out.example.test\r\nQUIT\r\n", "temporary@mail,temporary@mail",
		},
		"one recipient": {
			Hooks{BeforeRcpt: func(i int, _ Path, _ []string) error {
				if i == 0 {
					return errHook
				}

				return nil
			}},
			chunks("220 peer.test ESMTP\r\n", ehloFull, "250 OK\r\n250 OK\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n"),
			"EHLO out.example.test\r\nMAIL FROM:<a@x.test>\r\nRCPT TO:<c@y.test>\r\nDATA\r\nHi\r\n.\r\nQUIT\r\n", "temporary@rcpt,accepted@final",
		},
		"every recipient": {
			Hooks{BeforeRcpt: func(int, Path, []string) error { return errHook }},
			chunks("220 peer.test ESMTP\r\n", ehloFull, "221 bye\r\n"),
			"EHLO out.example.test\r\nQUIT\r\n", "temporary@rcpt,temporary@rcpt",
		},
		"data": {
			Hooks{BeforeData: func(accepted []int) error {
				if len(accepted) != 1 || accepted[0] != 1 {
					t.Errorf("accepted %v", accepted)
				}

				return errHook
			}},
			chunks("220 peer.test ESMTP\r\n", ehloFull, "250 OK\r\n550 5.1.1 no\r\n250 OK\r\n", "221 bye\r\n"),
			"EHLO out.example.test\r\nMAIL FROM:<a@x.test>\r\nRCPT TO:<b@y.test>\r\nRCPT TO:<c@y.test>\r\nQUIT\r\n", "permanent@rcpt,temporary@data",
		},
	} {
		res, c := send(t, clientConfig(), env, "Hi\r\n", tc.hooks, tc.steps)
		if c.out.String() != tc.want || outcomes(res) != tc.outcomes || res.Terminated != (name == "one recipient") {
			t.Errorf("%s: %q %s", name, c.out.String(), outcomes(res))

			continue
		}

		checkHooked(t, name, res)
	}
}

// checkHooked: a recipient a hook deferred carries the local reply.
func checkHooked(t *testing.T, name string, res Result) {
	t.Helper()

	for i, r := range res.Recipients {
		if r.Outcome == OutcomeTemporary && (!r.Hooked || !r.Local || r.Reply.Code != 451 || r.Reply.Enhanced != (EnhancedCode{4, 7, 0})) {
			t.Errorf("%s: recipient %d %+v", name, i, r)
		}
	}
}

// TestClientReplyHook: every parsed reply is observed in command order
// with its recipient and finality; LMTP has one final per recipient.
func TestClientReplyHook(t *testing.T) {
	var got []string

	hooks := Hooks{Reply: func(command string, i int, final bool, rp Reply) {
		f := ""
		if final {
			f = "!"
		}

		got = append(got, command+":"+string(rune('0'+i+1))+f+":"+string(rune('0'+rp.Code/100)))
	}}

	cfg := clientConfig()
	cfg.LMTP = true

	send(t, cfg, envelope("a@x.test", "b@y.test", "c@y.test"), "Hi\r\n", hooks, chunks(
		"220 peer.test LMTP\r\n", "250-peer.test\r\n250 PIPELINING\r\n", "250 OK\r\n250 OK\r\n250 OK\r\n",
		"354 go\r\n", "250 ok\r\n452 full\r\n", "221 bye\r\n"))

	want := "GREETING:0:2 LHLO:0:2 MAIL:0:2 RCPT:1:2 RCPT:2:2 DATA:0:3 DATA:1!:2 DATA:2!:4 QUIT:0:2"
	if strings.Join(got, " ") != want {
		t.Fatalf("%s", strings.Join(got, " "))
	}
}

// TestClientHookedKept: a recipient a hook deferred keeps its local
// deferral when the connection fails later; it was never sent.
func TestClientHookedKept(t *testing.T) {
	hooks := Hooks{BeforeRcpt: func(i int, _ Path, _ []string) error {
		if i == 0 {
			return errHook
		}

		return nil
	}}

	res, _ := send(t, clientConfig(), envelope("a@x.test", "b@y.test", "c@y.test"), "Hi\r\n", hooks, chunks("220 peer.test ESMTP\r\n", ehloFull))

	if r := res.Recipients[0]; !r.Hooked || r.Reply.Code != 451 {
		t.Fatalf("deferred recipient overwritten: %+v", r)
	}

	if r := res.Recipients[1]; r.Hooked || r.Outcome != OutcomeTemporary {
		t.Fatalf("sent recipient: %+v", r)
	}
}

// TestClientHookParams: MAIL and RCPT hooks see the parameters as sent;
// a peer without DSN gets no RET, ENVID, NOTIFY or ORCPT (RFC 3461
// §5.2.2).
func TestClientHookParams(t *testing.T) {
	env := envelope("a@x.test", "b@y.test")
	env.Size, env.Ret, env.EnvID = 9, "HDRS", "id1"
	env.DSN = []RecipientDSN{{Notify: "FAILURE", ORCPT: "rfc822;b@y.test"}}

	for _, dsn := range []bool{false, true} {
		var mail, rcpt string

		hooks := Hooks{
			BeforeMail: func(from Path, p []string) error { mail = from.String() + " " + strings.Join(p, ","); return nil },
			BeforeRcpt: func(_ int, to Path, p []string) error { rcpt = to.String() + " " + strings.Join(p, ","); return nil },
		}

		ehlo := ehloFull
		if dsn {
			ehlo = "250-peer.test\r\n250-DSN\r\n250 SIZE 1000\r\n"
		}

		send(t, clientConfig(), env, "Hi\r\n", hooks, chunks("220 peer.test ESMTP\r\n", ehlo, "250 OK\r\n", "250 OK\r\n", "354 go\r\n", "250 ok\r\n", "221 bye\r\n"))

		wantMail, wantRcpt := "<a@x.test> SIZE", "<b@y.test> "
		if dsn {
			wantMail, wantRcpt = "<a@x.test> SIZE,RET,ENVID", "<b@y.test> NOTIFY,ORCPT"
		}

		if mail != wantMail || rcpt != wantRcpt {
			t.Errorf("dsn %v: mail %q rcpt %q", dsn, mail, rcpt)
		}
	}
}

// TestClientHookKeywords: only ehlo-keywords reach the hello hook, at
// most 64.
func TestClientHookKeywords(t *testing.T) {
	var b strings.Builder

	b.WriteString("250-peer.test\r\n250-\x1b[1m\r\n250-<SCRIPT>\r\n250-" + strings.Repeat("X", 65) + "\r\n")

	for i := range 100 {
		b.WriteString("250-K" + strconv.Itoa(i) + "\r\n")
	}

	b.WriteString("250 PIPELINING\r\n")

	var got []string

	hooks := Hooks{Hello: func(kw []string, _ bool) error { got = kw; return errHook }}
	send(t, clientConfig(), envelope("a@x.test", "b@y.test"), "Hi\r\n", hooks, chunks("220 peer.test ESMTP\r\n", b.String(), "221 bye\r\n"))

	if len(got) != 64 || got[0] != "K0" || got[63] != "K63" {
		t.Fatalf("%d keywords: %q", len(got), got)
	}
}
