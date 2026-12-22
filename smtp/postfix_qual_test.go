//go:build postfixqual

package smtp

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealPostfix (M11, contrib/postfix-qual) talks to a Postfix that
// relays to this test: the client reuses one session, sends BDAT and both
// origin commands, and the server takes Postfix's own XFORWARD, which hands
// on what the client said.
func TestRealPostfix(t *testing.T) {
	addr := os.Getenv("SWITCHPOST_QUAL_POSTFIX")
	if addr == "" {
		t.Fatal("SWITCHPOST_QUAL_POSTFIX is not set")
	}

	ln, err := net.Listen("tcp", ":2525")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = ln.Close() }()

	type arrival struct {
		forwarded map[string]string
		body      string
	}

	got := make(chan arrival, 10)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				var fw map[string]string

				h := &recHandler{mail: func(m MailFrom) Reply {
					fw = m.Forwarded

					return Reply{}
				}}
				h.data = func(r io.Reader) DataResult {
					b, err := io.ReadAll(r)
					if err != nil {
						return DataResult{Close: true}
					}

					got <- arrival{fw, string(b)}

					return DataResult{Replies: []Reply{replyOK}}
				}

				cfg := ServerConfig{Hostname: "sink.example.test", MaxMessageBytes: 10 << 20, Chunking: true, XForward: XForwardAttributes}
				_ = cfg.Serve(context.Background(), c, h)
				_ = c.Close()
			}()
		}
	}()

	var conn net.Conn

	for range 100 {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	view := Origin{Attrs: []Attr{{"PROTO", "ESMTP"}, {"HELO", "helo.example.test"}, {"PORT", "4711"}, {"NAME", "client.example.test"}, {"ADDR", "198.51.100.7"}}, Required: true}
	s := ClientConfig{LocalName: "gate.example.test", Chunking: true, XClient: view}.NewSession(conn)
	record := Origin{Attrs: []Attr{{"NAME", "up.example.test"}, {"ADDR", "IPV6:2001:db8::1"}, {"PROTO", "ESMTP"}, {"HELO", "[2001:db8::1]"}, {"IDENT", "UP+1"}, {"SOURCE", "REMOTE"}}, Required: true}
	big := strings.Repeat(".a line that begins with a dot\r\n", 20000)

	for i, tc := range []struct {
		forward Origin
		want    map[string]string
	}{
		{record, map[string]string{"NAME": "up.example.test", "ADDR": "IPV6:2001:db8::1", "HELO": "[2001:db8::1]", "SOURCE": "REMOTE"}},
		{Origin{}, map[string]string{"NAME": "client.example.test", "ADDR": "198.51.100.7", "PORT": "4711", "HELO": "helo.example.test"}},
	} {
		if i > 0 {
			if err := s.Reset(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		env := envelope("a@example.test", "b@example.org")
		env.XForward = tc.forward

		res := s.Send(t.Context(), env, strings.NewReader("Subject: qual\r\n\r\n"+big), Hooks{Reply: func(command string, _ int, _ bool, rp Reply) {
			if rp.Code >= 400 {
				t.Logf("%s: %d %q", command, rp.Code, rp.Lines)
			}
		}})
		if outcomes(res) != "accepted@final" || !s.c.ext.chunking {
			t.Fatalf("%d: %s, chunking %v: %v %v", i, outcomes(res), s.c.ext.chunking, res.Err, res.Recipients[0].Reply)
		}

		select {
		case a := <-got:
			if !strings.HasSuffix(a.body, "\r\n\r\n"+big) {
				t.Errorf("%d: %d octets arrived, changed", i, len(a.body))
			}

			for k, v := range tc.want {
				if !strings.EqualFold(a.forwarded[k], v) {
					t.Errorf("%d: %s is %q, want %q in %v", i, k, a.forwarded[k], v, a.forwarded)
				}
			}

			if a.forwarded["IDENT"] == "" {
				t.Errorf("%d: no IDENT in %v", i, a.forwarded)
			}

			t.Logf("%d: Postfix forwarded %v", i, a.forwarded)
		case <-time.After(30 * time.Second):
			t.Fatalf("%d: Postfix relayed nothing", i)
		}
	}

	s.Quit(t.Context())
}
