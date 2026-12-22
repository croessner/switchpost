package smtp

import (
	"errors"
	"strings"
	"testing"
)

// TestServerForbidUnauthPipelining (RFC 2920 §3.1, RFC 3207 §4.2, RFC
// 4954 §4, Postfix reject_unauth_pipelining): with ForbidUnauthPipelining
// a command after one that must end a group, also an unoffered or
// unknown one, or any command ahead of a reply in a HELO session, closes the session with 554 (5.5.0 after EHLO) before the handler sees it;
// a pipelined group after EHLO, and everything without the option, is
// served.
func TestServerForbidUnauthPipelining(t *testing.T) {
	group := lines("MAIL FROM:<>", "RCPT TO:<x@a.test>", "DATA")

	for name, tc := range map[string]struct {
		in     []step
		forbid bool
		calls  int // handler calls before the end
		bad    bool
	}{
		"group after EHLO":     {chunks(lines("EHLO c.test"), group, lines("body", "."), lines("QUIT")), true, 5, false},
		"EHLO with MAIL":       {chunks(lines("EHLO c.test", "MAIL FROM:<>"), lines("QUIT")), true, 0, true},
		"HELO session group":   {chunks(lines("HELO c.test"), group), true, 1, true},
		"HELO one by one":      {chunks(lines("HELO c.test"), lines("MAIL FROM:<>"), lines("RCPT TO:<x@a.test>"), lines("DATA"), lines("body", "."), lines("QUIT")), true, 5, false},
		"NOOP with MAIL":       {chunks(lines("EHLO c.test"), lines("NOOP", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"VRFY with RSET":       {chunks(lines("EHLO c.test"), lines("VRFY x", "RSET"), lines("QUIT")), true, 1, true},
		"RSET with MAIL":       {chunks(lines("EHLO c.test"), lines("RSET", "MAIL FROM:<>"), lines("QUIT")), true, 2, false},
		"TURN with MAIL":       {chunks(lines("EHLO c.test"), lines("TURN", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"AUTH PLAIN with MAIL": {chunks(lines("EHLO c.test"), lines("AUTH PLAIN AGFAYg==", "MAIL FROM:<>"), lines("QUIT")), true, 2, false},
		"AUTH LOGIN with resp": {chunks(lines("EHLO c.test"), lines("AUTH LOGIN dXNlcg==", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"AUTH PLAIN malformed": {chunks(lines("EHLO c.test"), lines("AUTH PLAIN x y", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"AUTH PLAIN no resp":   {chunks(lines("EHLO c.test"), lines("AUTH PLAIN", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"AUTH with MAIL":       {chunks(lines("EHLO c.test"), lines("AUTH LOGIN", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"STARTTLS with MAIL":   {chunks(lines("EHLO c.test"), lines("STARTTLS", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"DATA with content":    {chunks(lines("EHLO c.test"), lines("MAIL FROM:<>", "RCPT TO:<x@a.test>", "DATA", "body")), true, 3, true},
		"unknown with MAIL":    {chunks(lines("EHLO c.test"), lines("XYZZY", "MAIL FROM:<>"), lines("QUIT")), true, 1, true},
		"QUIT with more":       {chunks(lines("HELO c.test"), lines("QUIT", "NOOP")), true, 1, false},
		"allowed when off":     {chunks(lines("HELO c.test"), group, lines("body", "."), lines("QUIT")), false, 5, false},
	} {
		cfg := testConfig()
		cfg.ForbidUnauthPipelining = tc.forbid
		h := &recHandler{}

		out, _, err := run(t, cfg, h, tc.in)
		if bad := errors.Is(err, ErrUnauthPipeline) && strings.Contains(out, "554 ") && strings.Contains(out, "Improper command pipelining"); bad != tc.bad {
			t.Errorf("%s: %v %q", name, err, out)
		}

		if name == "NOOP with MAIL" && !strings.Contains(out, "554 5.5.0 ") {
			t.Errorf("%s: no enhanced code after EHLO: %q", name, out)
		}

		if len(h.calls) != tc.calls {
			t.Errorf("%s: calls %q", name, h.calls)
		}
	}
}

// TestServerExtensionCeiling: a keyword the configuration leaves out is not
// announced, and without PIPELINING no command may follow another before
// its reply.
func TestServerExtensionCeiling(t *testing.T) {
	cfg := testConfig()
	cfg.NoPipelining, cfg.NoLimits = true, true

	out, _, err := run(t, cfg, &recHandler{}, chunks(lines("EHLO c.test"), lines("MAIL FROM:<>", "RCPT TO:<x@a.test>"), lines("QUIT")))
	if err != nil || strings.Contains(out, "PIPELINING") || strings.Contains(out, "LIMITS") || !strings.Contains(out, "SIZE ") || strings.Count(out, "250 2.1") != 2 {
		t.Errorf("without the option: %v %q", err, out)
	}

	cfg.ForbidUnauthPipelining = true

	if _, _, err = run(t, cfg, &recHandler{}, chunks(lines("EHLO c.test"), lines("MAIL FROM:<>", "RCPT TO:<x@a.test>"), lines("QUIT"))); !errors.Is(err, ErrUnauthPipeline) {
		t.Errorf("pipelined although not offered: %v", err)
	}

	out, _, _ = run(t, testConfig(), &recHandler{}, chunks(lines("EHLO c.test", "QUIT")))
	if !strings.Contains(out, "PIPELINING") || !strings.Contains(out, "LIMITS ") {
		t.Errorf("default: %q", out)
	}
}
