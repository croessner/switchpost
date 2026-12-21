package smtp

import (
	"context"
	"strings"
	"testing"
)

var gateRefusal = Reply{Code: 450, Enhanced: EnhancedCode{4, 7, 1}, Lines: []string{"Too many recipient attempts"}}

// gatedHandler refuses every RCPT after the first allow ones, and every
// AUTH when auth is set.
type gatedHandler struct {
	authHandler
	allow, n int
	auth     bool
}

func (h *gatedHandler) Gate(_ context.Context, verb string) Reply {
	switch verb {
	case "RCPT":
		if h.n++; h.n > h.allow {
			return gateRefusal
		}
	case "AUTH":
		if h.auth {
			return Reply{Code: 454, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"Temporary authentication failure"}}
		}
	}

	return Reply{}
}

// TestGateKeepsOvershootPath: a gate that refuses once the recipient
// limit is reached does not turn the bounded 452 replies into errors
// that close the session; the accepted recipients are still sent.
func TestGateKeepsOvershootPath(t *testing.T) {
	in := lines("EHLO c.test", "MAIL FROM:<a@x.test>")
	for range 250 {
		in += lines("RCPT TO:<b@x.test>")
	}

	in += lines("DATA") + lines("x", ".") + lines("QUIT")

	out, _, err := run(t, testConfig(), &gatedHandler{allow: 100}, script(in))
	if err != nil || strings.Count(out, "250 2.1.5") != 100 || strings.Count(out, "452 4.5.3") != 150 || !strings.Contains(out, "250 2.0.0 Queued as Q1") {
		t.Fatalf("%v accepted %d, 452 %d", err, strings.Count(out, "250 2.1.5"), strings.Count(out, "452 4.5.3"))
	}

	// Below the limit the gate decides, before the syntax check.
	out, _, _ = run(t, testConfig(), &gatedHandler{allow: 1}, script(lines("EHLO c.test", "MAIL FROM:<a@x.test>", "RCPT TO:<b@x.test>", "RCPT TO:bad", "QUIT")))
	if strings.Count(out, "250 2.1.5") != 1 || !strings.Contains(out, "450 4.7.1") || strings.Contains(out, "501 ") {
		t.Fatalf("gate below the limit:\n%s", out)
	}
}

// TestGateAuthCountsOnce: a refused AUTH counts once against the
// session's non-progress budget.
func TestGateAuthCountsOnce(t *testing.T) {
	h := &gatedHandler{auth: true}
	h.mechs, h.result = allMechs(), AuthOK

	in := []string{"EHLO c.example\r\n"}
	for range 4 {
		in = append(in, "AUTH PLAIN "+b64("\x00anna\x00secret")+"\r\n")
	}

	cfg := testConfig()
	cfg.MaxNonProgress, cfg.MaxAuthAttempts = 5, 10 // EHLO and four AUTH

	out, _, _ := run(t, cfg, h, chunks(append(in, "QUIT\r\n")...))
	if strings.Count(out, "454 4.7.0") != 4 || strings.Contains(out, "421 ") || len(h.creds) != 0 {
		t.Fatalf("refused AUTH:\n%s", out)
	}
}
