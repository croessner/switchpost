package smtp

import (
	"context"
	"strings"
	"testing"
)

// xcHandler records XCLIENT commands and answers with reply.
type xcHandler struct {
	recHandler

	seen  []XClient
	reply Reply
}

func (h *xcHandler) XClient(_ context.Context, x XClient) Reply {
	h.seen = append(h.seen, x)
	h.calls = append(h.calls, "XCLIENT")

	return h.reply
}

func xcConfig() ServerConfig {
	cfg := testConfig()
	cfg.XClient = []string{"ADDR", "NAME", "HELO"}

	return cfg
}

// TestXClientRestart (XCLIENT_README): an offered XCLIENT outside a
// transaction restarts the session at a new greeting; the hello is
// gone, the attributes are decoded, and EHLO announces only the
// configured attributes in a fixed order.
func TestXClientRestart(t *testing.T) {
	h := &xcHandler{}
	in := lines("EHLO gw.example.test", "XCLIENT ADDR=198.51.100.7 NAME=client+2Eexample.test", "MAIL FROM:<a@example.test>",
		"EHLO client.example.test", "MAIL FROM:<a@example.test>", "QUIT")

	out, _, err := run(t, xcConfig(), h, chunks(in))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out, "250-XCLIENT NAME ADDR HELO\r\n") && !strings.Contains(out, "250 XCLIENT NAME ADDR HELO\r\n") {
		t.Fatalf("EHLO: %q", out)
	}

	if strings.Count(out, "220 mx.example.test ESMTP ready") != 2 {
		t.Fatalf("no second greeting: %q", out)
	}

	if !strings.Contains(out, "220 mx.example.test ESMTP ready\r\n503 Bad sequence") || !strings.Contains(out, "250 2.1.0 Sender OK") {
		t.Fatalf("MAIL before the new EHLO: %q", out)
	}

	if len(h.seen) != 1 || h.seen[0].Attrs["ADDR"] != "198.51.100.7" || h.seen[0].Attrs["NAME"] != "client.example.test" {
		t.Fatalf("seen %+v", h.seen)
	}
}

// TestXClientRefused: syntax, sequence and permission errors change
// nothing and never reach the handler.
func TestXClientRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  func(*ServerConfig)
		in   string
		want string
	}{
		"not offered":           {func(c *ServerConfig) { c.XClient = nil }, lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7"), "500 5.5.2"},
		"before EHLO":           {nil, lines("XCLIENT ADDR=198.51.100.7"), "503 Bad sequence"},
		"in transaction":        {nil, lines("EHLO gw.test", "MAIL FROM:<a@example.test>", "XCLIENT ADDR=198.51.100.7"), "503 5.5.1"},
		"LOGIN":                 {nil, lines("EHLO gw.test", "XCLIENT LOGIN=user"), "501 5.5.4"},
		"not offered attribute": {nil, lines("EHLO gw.test", "XCLIENT PORT=25"), "501 5.5.4"},
		"empty":                 {nil, lines("EHLO gw.test", "XCLIENT"), "501 5.5.4"},
		"twice":                 {nil, lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7 ADDR=198.51.100.8"), "501 5.5.4"},
		"bad address":           {nil, lines("EHLO gw.test", "XCLIENT ADDR=2001:db8::1"), "501 5.5.4"},
		"bad ipv4":              {nil, lines("EHLO gw.test", "XCLIENT ADDR=IPV6:198.51.100.7"), "501 5.5.4"},
		"bad xtext":             {nil, lines("EHLO gw.test", "XCLIENT NAME=a+zz"), "501 5.5.4"},
		"bad name":              {nil, lines("EHLO gw.test", "XCLIENT NAME=[198.51.100.7]"), "501 5.5.4"},
		"partly bad":            {nil, lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7 NAME=bad..name"), "501 5.5.4"},
		"no value":              {nil, lines("EHLO gw.test", "XCLIENT ADDR="), "501 5.5.4"},
		"double space":          {nil, lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7  NAME=a.test"), "501 5.5.4"},
		"LMTP":                  {func(c *ServerConfig) { c.LMTP = true }, lines("LHLO gw.test", "XCLIENT ADDR=198.51.100.7"), "500 5.5.2"},
	} {
		h := &xcHandler{}
		cfg := xcConfig()

		if tc.cfg != nil {
			tc.cfg(&cfg)
		}

		out, _, _ := run(t, cfg, h, chunks(tc.in+lines("QUIT")))
		if !strings.Contains(out, tc.want) || len(h.seen) != 0 {
			t.Errorf("%s: %q, handler saw %d", name, out, len(h.seen))
		}
	}
}

// TestXClientValues: accepted special values and address forms.
func TestXClientValues(t *testing.T) {
	for _, v := range []string{"ADDR=IPV6:2001:db8::7", "ADDR=ipv6:2001:db8::7", "ADDR=[UNAVAILABLE]", "ADDR=[TEMPUNAVAIL]", "NAME=[UNAVAILABLE]", "HELO=[192.0.2.1]", "HELO=[UNAVAILABLE]", "name=a.test"} {
		if _, ok := parseAttrs(v, []string{"ADDR", "NAME", "HELO"}, validXClientValue); !ok {
			t.Errorf("refused %s", v)
		}
	}

	for _, v := range []string{"ADDR=IPV6:::ffff:198.51.100.7", "ADDR=IPV6:fe80::1%eth0", "PORT=65536", "PORT=025", "PROTO=LMTP"} {
		if _, ok := parseAttrs(v, XClientAttributes, validXClientValue); ok {
			t.Errorf("accepted %s", v)
		}
	}

	if _, ok := parseAttrs("PORT=25 PROTO=ESMTP", XClientAttributes, validXClientValue); !ok {
		t.Error("PORT and PROTO refused")
	}
}

// xcAuthHandler offers AUTH and XCLIENT.
type xcAuthHandler struct {
	authHandler

	seen int
}

func (h *xcAuthHandler) XClient(context.Context, XClient) Reply {
	h.seen++

	return Reply{}
}

// TestXClientAfterAuth: a logged-in session neither announces nor
// accepts XCLIENT, so an AUTH session is never repurposed; before the
// login both are offered.
func TestXClientAfterAuth(t *testing.T) {
	h := &xcAuthHandler{authHandler: authHandler{mechs: []string{MechPlain}, result: AuthOK}}

	out, _, _ := run(t, xcConfig(), h, chunks(lines("EHLO gw.test", "AUTH PLAIN "+b64("\x00anna\x00secret"), "EHLO gw.test", "XCLIENT ADDR=198.51.100.7", "QUIT")))
	if strings.Count(out, "XCLIENT ") != 1 || !strings.Contains(out, "550 5.7.0 Insufficient authorization") || h.seen != 0 {
		t.Fatalf("%q, handler saw %d", out, h.seen)
	}
}

// TestXClientHandlerReplies: 554 replaces the greeting and serves only
// QUIT, 421 closes, a 550 keeps the session as it was.
func TestXClientHandlerReplies(t *testing.T) {
	deny := &xcHandler{reply: Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 0}, Lines: []string{"Denied"}}}

	out, _, _ := run(t, xcConfig(), deny, chunks(lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7", "MAIL FROM:<a@example.test>", "QUIT")))
	if !strings.Contains(out, "550 5.7.0 Denied") || !strings.Contains(out, "250 2.1.0 Sender OK") {
		t.Fatalf("550: %q", out)
	}

	refuse := &xcHandler{reply: Reply{Code: 554, Enhanced: EnhancedCode{5, 7, 1}, Lines: []string{"Service refused"}}}

	out, _, _ = run(t, xcConfig(), refuse, chunks(lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7", "EHLO client.test", "QUIT")))
	if !strings.Contains(out, "554 Service refused\r\n503 Bad sequence") || !strings.Contains(out, "221 ") {
		t.Fatalf("554: %q", out)
	}

	closing := &xcHandler{reply: Reply{Code: 421, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"Not now"}}}

	out, _, err := run(t, xcConfig(), closing, chunks(lines("EHLO gw.test", "XCLIENT ADDR=198.51.100.7", "NOOP")))
	if err == nil || !strings.HasSuffix(out, "421 4.7.0 Not now\r\n") {
		t.Fatalf("421: %v %q", err, out)
	}
}

// TestXClientLong: an XCLIENT line may exceed 512 octets when offered,
// up to MaxXClientLine; without the offer the ordinary limit applies.
func TestXClientLong(t *testing.T) {
	label := strings.Repeat("a", 60)
	name := strings.Join([]string{label, label, label, label}, ".") + ".test"
	cmd0 := "XCLIENT ADDR=198.51.100.7 NAME=" + name
	cmd := cmd0 + " HELO=" + name

	h := &xcHandler{}

	out, _, _ := run(t, xcConfig(), h, chunks(lines("EHLO gw.test", cmd, "QUIT")))
	if len(cmd) <= 512 || len(h.seen) != 1 || strings.Count(out, "220 ") != 2 {
		t.Fatalf("%d octets: %q", len(cmd), out)
	}

	cfg := xcConfig()
	cfg.XClient = nil

	out, _, _ = run(t, cfg, &xcHandler{}, chunks(lines("EHLO gw.test", cmd, "QUIT")))
	if !strings.Contains(out, "500 5.5.6") && !strings.Contains(out, "500 5.5.2") {
		t.Fatalf("unoffered long line: %q", out)
	}
}
