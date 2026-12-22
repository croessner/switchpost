package smtp

import (
	"context"
	"fmt"
	"maps"
	"net"
	"strings"
	"testing"
)

func xfConfig() ServerConfig {
	cfg := testConfig()
	cfg.XForward = XForwardAttributes

	return cfg
}

// TestXForward (XFORWARD_README): commands before MAIL add up to one record
// for the next transaction, answered with 250; RSET, a new hello and the
// end of data clear it, a refused MAIL does not; nothing fills a gap.
func TestXForward(t *testing.T) {
	var got []map[string]string

	h := &recHandler{mail: func(m MailFrom) Reply {
		got = append(got, maps.Clone(m.Forwarded))

		if m.Path.Local == "no" {
			return Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"No"}}
		}

		return Reply{}
	}}

	first := lines("EHLO filter.test", "XFORWARD NAME=a+2Bb.test ADDR=IPV6:2001:db8::7", "xforward proto=esmtp source=REMOTE name=[unavailable]", "MAIL FROM:<no@b.test>", "MAIL FROM:<a@b.test>", "RCPT TO:<x@y.test>", "DATA")
	second := lines("x", ".", "MAIL FROM:<a@b.test>", "RSET", "XFORWARD IDENT=4711", "RSET", "MAIL FROM:<a@b.test>", "RSET", "XFORWARD IDENT=4712", "EHLO filter.test", "MAIL FROM:<a@b.test>", "QUIT")

	out, _, err := run(t, xfConfig(), h, chunks(first, second))
	if err != nil || !strings.Contains(out, "XFORWARD NAME ADDR PORT PROTO HELO IDENT SOURCE\r\n") {
		t.Fatalf("%v %s", err, out)
	}

	record := map[string]string{"NAME": Unavailable, "ADDR": "IPV6:2001:db8::7", "PROTO": "esmtp", "SOURCE": "REMOTE"}
	if len(got) != 5 || !maps.Equal(got[0], record) || !maps.Equal(got[1], record) {
		t.Fatalf("records %v", got)
	}

	for i, m := range got[2:] {
		if len(m) != 0 {
			t.Errorf("record %d not cleared: %v", i+2, m)
		}
	}
}

func TestXForwardRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  func(*ServerConfig)
		in   string
		want string
	}{
		"not offered":    {func(c *ServerConfig) { c.XForward = nil }, lines("EHLO f.test", "XFORWARD NAME=a.test"), "500 5.5.2"},
		"before EHLO":    {nil, lines("XFORWARD NAME=a.test"), "503 Bad sequence"},
		"after HELO":     {nil, lines("HELO f.test", "XFORWARD NAME=a.test"), "550 "},
		"in transaction": {nil, lines("EHLO f.test", "MAIL FROM:<a@b.test>", "XFORWARD NAME=a.test"), "503 5.5.1"},
		"not allowed":    {func(c *ServerConfig) { c.XForward = []string{"NAME"} }, lines("EHLO f.test", "XFORWARD ADDR=192.0.2.1"), "501 5.5.4"},
		"LOGIN":          {nil, lines("EHLO f.test", "XFORWARD LOGIN=u"), "501 5.5.4"},
		"control":        {nil, lines("EHLO f.test", "XFORWARD IDENT=a+0D+0Ab"), "501 5.5.4"},
		"space":          {nil, lines("EHLO f.test", "XFORWARD HELO=a+20b"), "501 5.5.4"},
		"header special": {nil, lines("EHLO f.test", "XFORWARD NAME=a;b"), "501 5.5.4"},
		"bad source":     {nil, lines("EHLO f.test", "XFORWARD SOURCE=ME"), "501 5.5.4"},
		"bad port":       {nil, lines("EHLO f.test", "XFORWARD PORT=70000"), "501 5.5.4"},
		"partly bad":     {nil, lines("EHLO f.test", "XFORWARD NAME=a.test ADDR=x"), "501 5.5.4"},
		"too long":       {nil, lines("EHLO f.test", "XFORWARD IDENT="+strings.Repeat("a", 256)), "501 5.5.4"},
		"LMTP":           {func(c *ServerConfig) { c.LMTP = true }, lines("LHLO f.test", "XFORWARD NAME=a.test"), "500 5.5.2"},
	} {
		h := &recHandler{}
		cfg := xfConfig()

		if tc.cfg != nil {
			tc.cfg(&cfg)
		}

		if out, _, _ := run(t, cfg, h, chunks(tc.in+lines("QUIT"))); !strings.Contains(out, tc.want) {
			t.Errorf("%s: %q", name, out)
		}
	}
}

// TestClientOrigin: the client sends XCLIENT once per session, before the
// login, with a new hello after it, and XFORWARD before every MAIL; only
// attributes the peer offers, unknown values as such, no line over 512
// octets, and a required origin defers the message where the peer does not
// take it all.
func TestClientOrigin(t *testing.T) {
	const ehlo = "250-p.test\r\n250-XCLIENT NAME ADDR PORT PROTO HELO\r\n250 XFORWARD NAME ADDR IDENT\r\n"

	long := strings.Repeat("host.", 49) + "test"
	forward := Origin{Attrs: []Attr{{"NAME", "a=b"}, {"ADDR", ""}, {"IDENT", "Q1"}}}
	client := Origin{Attrs: []Attr{{"PROTO", "ESMTP"}, {"HELO", long}, {"NAME", long}, {"ADDR", "192.0.2.1"}}}

	need := func(o Origin) Origin {
		o.Required = true

		return o
	}

	for name, tc := range map[string]struct {
		xclient, xforward Origin
		replies           []string
		want, outcome     string
		unsent            bool
	}{
		"xforward": {
			Origin{}, forward, []string{ehlo, "250 ok\r\n", "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 q\r\n", "221 bye\r\n"},
			"XFORWARD NAME=a+3Db ADDR=[UNAVAILABLE] IDENT=Q1|MAIL FROM:<a@x.test>", "accepted@final", false,
		},
		"xclient": {
			client, Origin{}, []string{ehlo, "220 again\r\n", ehlo, "220 again\r\n", ehlo, "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 q\r\n", "221 bye\r\n"},
			"XCLIENT PROTO=ESMTP HELO=" + long + "|EHLO " + long + "|XCLIENT NAME=" + long + " ADDR=192.0.2.1|EHLO " + long + "|MAIL FROM:<a@x.test>", "accepted@final", false,
		},
		"optional, not offered": {
			client, forward, []string{"250 p.test\r\n", "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 q\r\n", "221 bye\r\n"},
			"EHLO out.example.test|MAIL FROM:<a@x.test>", "accepted@final", true,
		},
		"required, one attribute missing": {
			Origin{}, need(Origin{Attrs: append([]Attr{{"PORT", "25"}}, forward.Attrs...)}), []string{ehlo, "221 bye\r\n"},
			"EHLO out.example.test|QUIT", "temporary@mail", false,
		},
		"required XCLIENT not offered": {need(client), Origin{}, []string{"250 p.test\r\n", "221 bye\r\n"}, "EHLO out.example.test|QUIT", "temporary@hello", false},
		"optional XCLIENT refused": {
			client, Origin{}, []string{ehlo, "550 5.7.0 no\r\n", "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 q\r\n", "221 bye\r\n"},
			"|MAIL FROM:<a@x.test>", "accepted@final", true,
		},
		"client refused":  {client, Origin{}, []string{ehlo, "554 5.7.1 go away\r\n", "221 bye\r\n"}, "|QUIT", "temporary@hello", false},
		"421 to XFORWARD": {Origin{}, forward, []string{ehlo, "421 busy\r\n"}, "IDENT=Q1|", "temporary@mail", false},
		"RSET refused as well": {
			Origin{}, Origin{Attrs: []Attr{{"NAME", long}, {"IDENT", long}}}, []string{ehlo, "250 ok\r\n", "501 no\r\n", "500 no\r\n"},
			"|RSET|", "temporary@mail", true,
		},
		"second XFORWARD refused": {
			Origin{}, Origin{Attrs: []Attr{{"NAME", long}, {"IDENT", long}}}, []string{ehlo, "250 ok\r\n", "501 no\r\n", "250 reset\r\n", "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 q\r\n", "221 bye\r\n"},
			"|RSET|MAIL FROM:<a@x.test>", "accepted@final", true,
		},
	} {
		cfg := clientConfig()
		cfg.XClient = tc.xclient
		env := envelope("a@x.test", "b@y.test")
		env.XForward = tc.xforward
		res, c := send(t, cfg, env, "x\r\n", Hooks{}, chunks(append([]string{"220 p\r\n"}, tc.replies...)...))

		sent := strings.ReplaceAll(c.out.String(), "\r\n", "|")
		if !strings.Contains(sent, tc.want) || outcomes(res) != tc.outcome || res.OriginUnsent != tc.unsent {
			t.Errorf("%s: %s, unsent %v, %s", name, outcomes(res), res.OriginUnsent, sent)
		}

		if strings.HasPrefix(tc.outcome, "temporary") && strings.Contains(sent, "|MAIL") {
			t.Errorf("%s: MAIL sent: %s", name, sent)
		}

		for l := range strings.SplitSeq(sent, "|") {
			if len(l)+2 > MaxCommandLine {
				t.Errorf("%s: a line of %d octets", name, len(l)+2)
			}
		}
	}
}

// TestClientServerOrigin runs both sides against each other over a reused
// session: the view stays, the record belongs to one message.
func TestClientServerOrigin(t *testing.T) {
	a, b := net.Pipe()

	var records []string

	h := &xcHandler{}
	h.mail = func(m MailFrom) Reply {
		records = append(records, fmt.Sprint(m.Forwarded))

		return Reply{}
	}
	done := make(chan struct{})

	go func() {
		defer close(done)

		cfg := ServerConfig{Hostname: "mx.example.test", MaxMessageBytes: 1000, XClient: XClientAttributes, XForward: XForwardAttributes}
		_ = cfg.Serve(context.Background(), b, h)
		_ = b.Close()
	}()

	s := ClientConfig{LocalName: "out.example.test", XClient: Origin{Attrs: []Attr{{"ADDR", "192.0.2.1"}, {"HELO", "c.test"}}, Required: true}}.NewSession(a)

	for i, id := range []string{"Q1", "Q2", ""} {
		if i > 0 {
			if err := s.Reset(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		env := envelope("a@x.test", "b@y.test")
		if id != "" {
			env.XForward = Origin{Attrs: []Attr{{"IDENT", id}}, Required: true}
		}

		if res := s.Send(t.Context(), env, strings.NewReader("x\r\n"), Hooks{}); outcomes(res) != "accepted@final" {
			t.Fatalf("%s %v", outcomes(res), res.Err)
		}
	}

	s.Quit(t.Context())
	<-done

	if got := strings.Join(records, " "); got != "map[IDENT:Q1] map[IDENT:Q2] map[]" || len(h.seen) != 1 || h.seen[0].Attrs["HELO"] != "c.test" {
		t.Errorf("records %s, views %v", got, h.seen)
	}
}
