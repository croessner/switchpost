package smtp

import (
	"strings"
	"testing"
)

// TestXtext covers RFC 3461 §4 xtext and the DSN parameter checks.
func TestXtext(t *testing.T) {
	if d, ok := DecodeXtext("a+2Bb+3D"); !ok || d != "a+b=" {
		t.Errorf("decode: %q %v", d, ok)
	}

	for _, bad := range []string{"a=b", "a+2b", "a+2", "a b", "ä"} {
		if ValidXtext(bad) {
			t.Errorf("xtext %q accepted", bad)
		}
	}

	if e, ok := EncodeXtext("a+b=c d"); !ok || e != "a+2Bb+3Dc+20d" {
		t.Errorf("encode: %q %v", e, ok)
	}

	if _, ok := EncodeXtext("ä@x"); ok {
		t.Error("non-ASCII encoded")
	}
}

// TestDSNParameterChecks covers the RET, ENVID, NOTIFY and ORCPT checks.
func TestDSNParameterChecks(t *testing.T) {
	checks := []struct {
		f    func(string) bool
		good []string
		bad  []string
	}{
		{ValidNotify, []string{"NEVER", "success,failure", "DELAY", "SUCCESS,FAILURE,DELAY"}, []string{"", "NEVER,SUCCESS", "SUCCESS,SUCCESS", "SOMETIMES", "FAILURE,"}},
		{ValidRet, []string{"FULL", "hdrs"}, []string{"", "BODY"}},
		{ValidEnvID, []string{"QQ314159", "a+2Bb"}, []string{"", strings.Repeat("x", MaxEnvID+1), "a+0Ab"}},
		{ValidORCPT, []string{"rfc822;a@example.test", "utf-8;a+2Bb@x.test", "UTF-8;a+C3+A4@x.test", "rfc822;" + strings.Repeat("\\", 400)}, []string{"rfc822", ";a@x", "rfc 822;a@x", "rfc822;a=b", "rfc822;" + strings.Repeat("x", MaxORCPT), "rfc822;a+09b@x.test", "rfc822;a+7Fb@x.test", "utf-8;a+C3@x.test", "rfc822;a+C3+A4@x.test", "utf-8;" + strings.Repeat("\\", 170) + "+C3+A4@x.test"}},
	}

	for _, c := range checks {
		for _, v := range c.good {
			if !c.f(v) {
				t.Errorf("%q refused", v)
			}
		}

		for _, v := range c.bad {
			if c.f(v) {
				t.Errorf("%q accepted", v)
			}
		}
	}

	if !NotifyHas("", NotifyDelay) || NotifyHas("", NotifySuccess) || !NotifyHas("success,delay", NotifySuccess) || NotifyHas("NEVER", NotifyFailure) {
		t.Error("NotifyHas")
	}
}

// TestServerDSN: the DSN extension is advertised when configured and
// takes RET and ENVID on MAIL, NOTIFY and ORCPT on RCPT, each checked
// (RFC 3461 §4); without it the parameters are unknown.
func TestServerDSN(t *testing.T) {
	cfg := testConfig()
	cfg.DSN = true

	var got []RcptTo

	h := &recHandler{rcpt: func(r RcptTo) Reply { got = append(got, r); return Reply{} }}
	in := lines("EHLO c.test",
		"MAIL FROM:<a@example.test> RET=SHORT",
		"MAIL FROM:<a@example.test> ENVID=a+2b",
		"MAIL FROM:<a@example.test> RET=hdrs ENVID=QQ+2B1",
		"RCPT TO:<b@example.test> NOTIFY=NEVER,SUCCESS",
		"RCPT TO:<b@example.test> ORCPT=rfc822",
		"RCPT TO:<b@example.test> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;b@example.test",
		"QUIT")

	out, _, _ := run(t, cfg, h, script(in))

	for _, want := range []string{"250 DSN", "501 5.5.4", "250 2.1.0", "250 2.1.5"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}

	if strings.Count(out, "501 5.5.4") != 4 || len(got) != 1 {
		t.Fatalf("refusals %d, recipients %d: %q", strings.Count(out, "501 5.5.4"), len(got), out)
	}

	if p, _ := Lookup(got[0].Params, "ORCPT"); p.Value != "rfc822;b@example.test" {
		t.Errorf("ORCPT %+v", got[0].Params)
	}

	out, _, _ = run(t, testConfig(), &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@example.test> RET=FULL", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test> NOTIFY=NEVER", "QUIT")))
	if strings.Contains(out, "DSN") || strings.Count(out, "555 5.5.4") != 2 {
		t.Errorf("without DSN: %q", out)
	}
}

// TestClientDSN: the DSN parameters go to a peer that offers DSN and
// are left out otherwise; the result says which (RFC 3461 §5).
func TestClientDSN(t *testing.T) {
	env := envelope("a@x.test", "b@y.test", "c@y.test")
	env.Ret, env.EnvID = "HDRS", "QQ1"
	env.DSN = []RecipientDSN{{Notify: "SUCCESS", ORCPT: "rfc822;b@y.test"}, {}}

	for name, tc := range map[string]struct {
		ehlo string
		want string
		dsn  bool
	}{
		"offered": {"250-peer.test\r\n250-PIPELINING\r\n250 DSN\r\n", "MAIL FROM:<a@x.test> RET=HDRS ENVID=QQ1\r\nRCPT TO:<b@y.test> NOTIFY=SUCCESS ORCPT=rfc822;b@y.test\r\nRCPT TO:<c@y.test>\r\n", true},
		"absent":  {"250-peer.test\r\n250 PIPELINING\r\n", "MAIL FROM:<a@x.test>\r\nRCPT TO:<b@y.test>\r\nRCPT TO:<c@y.test>\r\n", false},
	} {
		res, c := send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks(
			"220 peer.test\r\n", tc.ehlo, "250 ok\r\n250 ok\r\n250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n"))

		if !strings.Contains(c.out.String(), tc.want) || res.DSN != tc.dsn {
			t.Errorf("%s: %v %q", name, res.DSN, c.out.String())
		}
	}
}

// TestDSNCommandLength: with DSN a RCPT may carry 530 more octets and a
// MAIL 100 more (RFC 3461 §3, §5.4).
func TestDSNCommandLength(t *testing.T) {
	orcpt := "rfc822;" + strings.Repeat("o", 490)
	rcpt := "RCPT TO:<b@example.test> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=" + orcpt
	mail := "MAIL FROM:<a@example.test> RET=HDRS ENVID=" + strings.Repeat("e", 100)

	cfg := testConfig()
	cfg.DSN = true

	var got []RcptTo

	h := &recHandler{rcpt: func(r RcptTo) Reply { got = append(got, r); return Reply{} }}
	out, _, _ := run(t, cfg, h, script(lines("EHLO c.test", mail, rcpt, "QUIT")))

	if strings.Contains(out, "too long") || len(got) != 1 {
		t.Fatalf("long DSN commands refused: %q", out)
	}

	// §5.4: a 1036-octet line passes the length check (its oversized
	// ORCPT is then a syntax error, not a line too long).
	huge := rcpt + strings.Repeat("o", 1036-2-len(rcpt))
	out, _, _ = run(t, cfg, &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@example.test>", huge, "QUIT")))

	if strings.Contains(out, "too long") || !strings.Contains(out, "501 5.5.4") {
		t.Errorf("1036-octet RCPT: %q", out)
	}

	// Without DSN the old limit stands.
	out, _, _ = run(t, testConfig(), &recHandler{}, script(lines("EHLO c.test", "MAIL FROM:<a@example.test>", "RCPT TO:<b@example.test> X="+strings.Repeat("o", 520), "QUIT")))
	if !strings.Contains(out, "500 5.5.2") {
		t.Errorf("long RCPT without DSN: %q", out)
	}

	env := envelope("a@x.test", "b@y.test")
	env.DSN = []RecipientDSN{{Notify: "SUCCESS,FAILURE,DELAY", ORCPT: orcpt}}

	_, c := send(t, clientConfig(), env, "x\r\n", Hooks{}, chunks(
		"220 peer.test\r\n", "250-peer.test\r\n250-PIPELINING\r\n250 DSN\r\n", "250 ok\r\n250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n"))

	if !strings.Contains(c.out.String(), "ORCPT="+orcpt+"\r\n") {
		t.Errorf("client did not send the long RCPT: %q", c.out.String())
	}
}
