package smtp

import (
	"slices"
	"strings"
	"testing"
)

// TestServerSpaceBeforePath (RFC 5321 §3.3): a space between the colon and
// the path is refused with 501, and with SpaceBeforePath accepted and
// reported once per command; everything behind the spaces stays strict.
func TestServerSpaceBeforePath(t *testing.T) {
	spaced := lines("EHLO c.test", "MAIL FROM: <a@a.test>", "RCPT TO:  <b@a.test>", "RCPT TO:<c@a.test>", "QUIT")

	out, h, seen := runSpaced(t, true, spaced)
	if seen != 2 || strings.Contains(out, "\r\n50") || !hasCall(h, "a@a.test") || !hasCall(h, "b@a.test") || !hasCall(h, "c@a.test") {
		t.Errorf("tolerated: %d commands, calls %q, %q", seen, h.calls, out)
	}

	out, h, seen = runSpaced(t, false, spaced)
	if seen != 0 || !strings.Contains(out, "501 5.1.7 ") || hasCall(h, "a@a.test") {
		t.Errorf("strict: %d commands, calls %q, %q", seen, h.calls, out)
	}

	for _, bad := range []string{"MAIL FROM : <a@a.test>", "MAIL FROM: a@a.test", "MAIL FROM: < a@a.test>", "MAIL FROM: <a@a.test>  SIZE=1", "MAIL FROM: ", "MAIL  FROM: <a@a.test>", "MAIL FROM:\t<a@a.test>"} {
		if out, h, _ := runSpaced(t, true, lines("EHLO c.test", bad, "QUIT")); !strings.Contains(out, "\r\n50") || hasCall(h, "a@a.test") {
			t.Errorf("%q: %q %q", bad, h.calls, out)
		}
	}
}

// runSpaced runs in with or without SpaceBeforePath and counts what it reported.
func runSpaced(t *testing.T, on bool, in string) (string, *recHandler, int) {
	t.Helper()

	cfg, h, seen := testConfig(), &recHandler{}, 0
	cfg.SpaceBeforePath, cfg.OnSpaceBeforePath = on, func() { seen++ }

	out, _, err := run(t, cfg, h, chunks(in))
	if err != nil {
		t.Fatal(err)
	}

	return out, h, seen
}

func hasCall(h *recHandler, part string) bool {
	return slices.ContainsFunc(h.calls, func(c string) bool { return strings.Contains(c, part) })
}

// TestServerTrailingSpace (RFC 5321 §4.1.1): white space at the end of a
// command line is ignored on every listener; it still counts for the length
// limit, and a line of white space alone is no command.
func TestServerTrailingSpace(t *testing.T) {
	h := &recHandler{}

	out, _, err := run(t, testConfig(), h, chunks(lines("EHLO c.test ", "MAIL FROM:<a@a.test> ", "RCPT TO:<b@a.test> \t ", "DATA "), lines("body", "."), lines("NOOP ", "RSET ", "QUIT ")))
	if err != nil || strings.Contains(out, "\r\n50") || !strings.Contains(out, "354 ") || !strings.Contains(out, "221 ") {
		t.Fatalf("%v %q", err, out)
	}

	out, _, err = run(t, testConfig(), &recHandler{}, chunks(lines("EHLO c.test", "  ", " NOOP", "NOOP"+strings.Repeat(" ", 507), "QUIT")))
	if err != nil || strings.Count(out, "\r\n500 ") != 3 {
		t.Fatalf("%v %q", err, out)
	}
}
