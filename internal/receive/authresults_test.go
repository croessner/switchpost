package receive

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/authres"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// TestFindingRules (M17.4): a rule decides on the results a trusted filter adds
// under the instance's authserv-id. The message's own claim under that name is
// gone before the filter runs, another filter's field is no finding, a check
// without one is unknown, and the next message starts without any.
func TestFindingRules(t *testing.T) {
	reports := func(value func(from string) string) *miltertest.Filter {
		var from atomic.Value

		return miltertest.Start(t, miltertest.Options{Actions: milter.ActAddHeaders, Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'M' {
				from.Store(strings.Trim(e.Args[0], "<>"))
			}

			if e.Cmd != 'E' {
				return []miltertest.Packet{miltertest.Continue}
			}

			if v := value(from.Load().(string)); v != "" {
				return []miltertest.Packet{miltertest.InsHeader(0, "Authentication-Results", v), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		}})
	}

	trusted := reports(func(from string) string {
		return map[string]string{
			"bad@example.org":     "mx.example.test; dkim=fail header.d=example.org; dmarc=fail (p=reject) header.from=example.org",
			"good@example.org":    "mx.example.test; dkim=pass header.d=example.org; dkim=fail header.d=other.test; dmarc=pass header.from=example.org",
			"other@example.org":   "another.test; dmarc=fail header.from=example.org",
			"broken@example.org":  "mx.example.test; dmarc",
			"untaken@example.org": "mx.example.test; spf=fail smtp.mailfrom=example.org; dmarc=pass header.from=example.org",
		}[from]
	})
	stranger := reports(func(string) string { return "mx.example.test; dmarc=fail header.from=example.org" })

	all := config.StageCondition{AcceptedRcptGT: -1}
	when := func(check string, results ...string) config.StageCondition {
		w := all
		w.Findings = []config.FindingCondition{{Check: check, Results: results}}

		return w
	}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"scan": milterConfig(trusted), "stranger": milterConfig(stranger)}
		ic.FindingSources = []config.FindingSource{{MilterRef: "scan", Checks: []string{"dkim", "dmarc"}}}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "stranger", Mode: "enforce", When: all, MilterRef: "stranger"},
			{ID: "scan", Mode: "enforce", When: all, MilterRef: "scan"},
			{ID: "dmarc", Mode: "enforce", When: when("dmarc", "fail"), Action: "reject"},
			{ID: "dkim", Mode: "enforce", When: when("dkim", "fail", "permerror"), Action: "reject"},
			{ID: "spf", Mode: "enforce", When: when("spf", "fail"), Action: "reject"},
			{ID: "unknown", Mode: "enforce", When: when("dmarc", "unknown"), Action: "defer"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()

	forged := "Authentication-Results: mx.example.test; dmarc=pass header.from=example.org\r\nSubject: x\r\n\r\nbody\r\n"

	for _, tc := range []struct{ from, reply string }{
		{"bad", "550 5.7.1"}, {"good", "250 2.0.0"}, {"other", "451 4.7.1"}, {"broken", "451 4.7.1"}, {"silent", "451 4.7.1"}, {"untaken", "250 2.0.0"}, {"silent", "451 4.7.1"},
	} {
		expect(t, c.cmd("MAIL FROM:<"+tc.from+"@example.org>"), "250")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250")

		reply := sendMessage(t, c, forged)
		if !strings.HasPrefix(reply, tc.reply) {
			t.Errorf("%s: %q, want %s", tc.from, reply, tc.reply)
		}

		if tc.from != "good" {
			continue
		}

		content := readStored(t, st, strings.TrimPrefix(reply, "250 2.0.0 Queued as "))
		if strings.Contains(content, "\nAuthentication-Results: mx.example.test; dmarc=pass header.from=example.org\r\n") || !strings.Contains(content, "dkim=pass header.d=example.org") {
			t.Errorf("stored:\n%s", content)
		}
	}
}

// TestFindingResult: one passing signature is enough, and SPF counts for the
// envelope sender before the HELO name.
func TestFindingResult(t *testing.T) {
	read := func(v string) *authChecks {
		s := &session{p: &Policy{Findings: &findingPolicy{id: "mx.a.test", sources: map[string][]string{"m": nil}}}, checked: &authChecks{}}
		s.takeResults("m", []milter.Modification{{Kind: milter.ModAddHeader, Name: "authentication-results", Value: v}, {Kind: milter.ModAddHeader, Name: "X", Value: v}, {Kind: milter.ModChgHeader, Name: arField, Value: v}})

		return s.checked
	}

	for v, want := range map[string]string{
		"mx.a.test; dkim=fail header.d=a.test; dkim=pass header.d=b.test":           "dkim=pass",
		"mx.a.test; dkim=fail header.d=a.test; dkim=none":                           "dkim=fail",
		"mx.a.test; spf=pass smtp.helo=h.test; spf=softfail smtp.mailfrom=a@b.test": "spf=softfail",
		"mx.a.test; spf=pass smtp.helo=h.test":                                      "spf=pass",
		"MX.a.test. 1; arc=pass":                                                    "arc=pass",
		"mx.a.test; none":                                                           "dmarc=unknown",
		"mx.b.test; dmarc=pass":                                                     "dmarc=unknown",
	} {
		check, result, _ := strings.Cut(want, "=")

		c := read(v)
		if got := c.result(check); got != result {
			t.Errorf("%q: %s=%s, want %s", v, check, got, result)
		}

		if len(c.list) > 2 {
			t.Errorf("%q: %d findings", v, len(c.list))
		}
	}

	if (*authChecks)(nil).result("spf") != unknownResult {
		t.Error("no transaction")
	}
}

// TestKeepARC: a finding about a chain that changed since is given up, one about a
// message that changed elsewhere stays.
func TestKeepARC(t *testing.T) {
	const chain = "ARC-Seal: i=1; b=x\r\nARC-Message-Signature: i=1\r\nARC-Authentication-Results: i=1; none\r\n"

	for after, want := range map[string]string{
		"X: added\r\n" + chain + "Subject: other\r\n\r\nbody\r\n":              "pass",
		strings.Replace(chain, "b=x", "b=y", 1) + "Subject: s\r\n\r\nbody\r\n": unknownResult,
		"ARC-Seal: i=2; b=x\r\n" + chain + "Subject: s\r\n\r\nbody\r\n":        unknownResult,
	} {
		s := &session{p: &Policy{Findings: &findingPolicy{id: "mx.a.test"}}, checked: &authChecks{list: []authCheck{{Result: authres.Result{Method: "arc", Value: "pass"}}, {Result: authres.Result{Method: "spf", Value: "pass"}}}}}

		before, err := spoolOf(t, chain+"Subject: s\r\n\r\nbody\r\n").arcFields()
		if err != nil {
			t.Fatal(err)
		}

		if rp := s.keepARC(spoolOf(t, after), before); rp.Code != 0 || s.checked.result("arc") != want || s.checked.result("spf") != "pass" {
			t.Errorf("%q: %v, arc=%s", after, rp, s.checked.result("arc"))
		}
	}
}

// TestAuthResults: cleanup gets the results only for mail from outside of which a
// copy leaves for another host.
func TestAuthResults(t *testing.T) {
	s := &session{
		p:       &Policy{Findings: &findingPolicy{id: "mx.a.test"}, Onward: map[string]bool{"relay": true}},
		checked: &authChecks{list: []authCheck{{Result: authres.Result{Method: "spf", Value: "pass"}}, {Result: authres.Result{Method: "dkim", Value: "none"}}}},
		rcpts:   []cleanupwire.Recipient{{Route: "mailbox"}, {Route: "relay"}},
	}

	if got, routes := s.authResults(); got != "mx.a.test; spf=pass; dkim=none" || len(routes) != 1 || routes[0] != "relay" {
		t.Errorf("results %q, routes %v", got, routes)
	}

	s.auth = &sessionAuth{account: "u"}
	if got, routes := s.authResults(); got != "" || routes != nil {
		t.Errorf("a submission: %q", got)
	}

	s.auth, s.rcpts = nil, s.rcpts[:1]
	if got, routes := s.authResults(); got != "" || routes != nil {
		t.Errorf("a local copy only: %q", got)
	}
}
