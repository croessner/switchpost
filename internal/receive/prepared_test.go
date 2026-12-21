package receive

import (
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
)

// TestPreparedInput (M6.1): a listener with smtpd.prepared queues a copy
// with its envelope as received: no canonical rewriting, alias
// expansion or automatic copy, which the ordinary listener applies.
func TestPreparedInput(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true}
		ic.Maps = map[string]config.LookupMap{
			"rcpt-names": {Type: "static", Entries: map[string][]string{"old@example.test": {"new@example.test"}}},
			"from-names": {Type: "static", Entries: map[string][]string{"sender@origin.test": {"renamed@origin.test"}}},
			"aliases":    {Type: "static", Entries: map[string][]string{"team@example.test": {"user@example.test", "anna@example.test"}}},
		}
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}}
		ic.CanonicalClasses, ic.CanonicalRcptMap, ic.CanonicalSenderMap = []string{"envelope_sender", "envelope_recipient"}, "rcpt-names", "from-names"
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
		ic.BccRules = []config.BccRule{{ID: "records", Source: "always", Target: "records@company.test", AllowedDomains: []string{"company.test"}, Route: "hub"}}
	}, nil)

	effective := func(addr string) (string, map[string]bool) {
		qid, got := sendMail(t, addr, "sender@origin.test", "old@example.test", "team@example.test")
		if qid == "" {
			t.Fatalf("refused: %s", got)
		}

		j, _ := st.Job(queue.QueueID(qid))
		out := map[string]bool{}

		for _, r := range j.Env.Recipients {
			out[r.Effective] = true
		}

		return j.Env.Sender, out
	}

	if from, got := effective(addrs["prepared"]); from != "" || len(got) != 2 || !got["old@example.test"] || !got["team@example.test"] {
		t.Fatalf("prepared: %s %v", from, got)
	}

	// The same configuration rewrites, expands and copies elsewhere.
	if from, got := effective(addrs["mx"]); from != "renamed@origin.test" || !got["new@example.test"] || !got["user@example.test"] || !got["records@company.test"] || got["team@example.test"] {
		t.Fatalf("ordinary: %s %v", from, got)
	}
}

// TestPreparedNoVerification: a prepared copy is never verified; the
// forwarding service already verified and revised its chain.
func TestPreparedNoVerification(t *testing.T) {
	s := &session{p: &Policy{DKIM2: &Verifier{}}}
	if !s.verifies() {
		t.Fatal("ordinary session not verified")
	}

	if s.prepared = true; s.verifies() {
		t.Fatal("prepared copy verified")
	}
}

// TestPreparedCleanup: cleanup's before_queue rules pass a prepared copy
// and meet the same message from the ordinary listener.
func TestPreparedCleanup(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true}
		ic.BeforeQueueDefault, ic.Staging.MaxBytes = "permit", 1<<24
		ic.BeforeQueueRules = []config.CleanupRule{{Action: "defer", When: config.CleanupCondition{MessageKinds: []string{"dsn"}}}}
	}, nil)

	report := "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n"

	for name, want := range map[string]string{"prepared": "250 ", "mx": "451 "} {
		c := dial(t, addrs[name])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, report), want)
	}
}

// TestRedirectInput (M6.1): a message from a listener with
// smtpd.redirect_input is recorded as such with its job; one from any
// other listener is not.
func TestRedirectInput(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["shardpost"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, RedirectInput: true}
	}, nil)

	for name, want := range map[string]bool{"shardpost": true, "mx": false} {
		qid, got := sendMail(t, addrs[name], "sender@origin.test", "user@example.test")
		if qid == "" {
			t.Fatalf("%s refused: %s", name, got)
		}

		if j, _ := st.Job(queue.QueueID(qid)); j.Env.RedirectInput != want {
			t.Errorf("%s: redirect input %v", name, j.Env.RedirectInput)
		}
	}
}

// TestPreparedNoPrepend: a static PREPEND access action adds no field
// to a prepared copy, which gains only its Received field; elsewhere the
// field is added.
func TestPreparedNoPrepend(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true}
		ic.Maps = map[string]config.LookupMap{"pre": {Type: "static", Entries: map[string][]string{"user@example.test": {"PREPEND X-Tag: added"}}}}
		ic.RcptRules = append([]config.RcptRule{{ID: "pre", Use: "access_map", MapRef: "pre"}}, ic.RcptRules...)
	}, nil)

	for name, want := range map[string]bool{"prepared": false, "mx": true} {
		qid, got := sendMail(t, addrs[name], "sender@origin.test", "user@example.test")
		if qid == "" {
			t.Fatalf("%s refused: %s", name, got)
		}

		if b := readStored(t, st, qid); strings.Contains(b, "X-Tag: added") != want {
			t.Errorf("%s: field added %v", name, !want)
		}
	}
}
