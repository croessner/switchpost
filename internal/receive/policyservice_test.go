package receive

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// policyServer answers each request by its recipient (or protocol state
// when there is none) from a table and records the requests.
type policyServer struct {
	mu      sync.Mutex
	answers map[string]string
	got     []map[string]string
	key     func(map[string]string) string // the answer by request, instead of answers
}

func startPolicyServer(t *testing.T, answers map[string]string) (*policyServer, string) {
	t.Helper()

	path := filepath.Join(shortDir(t), "policy.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	ps := &policyServer{answers: answers}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go ps.handle(c)
		}
	}()

	return ps, "unix:" + path
}

func (ps *policyServer) handle(c net.Conn) {
	defer func() { _ = c.Close() }()

	r := bufio.NewReader(c)

	for {
		req := map[string]string{}

		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}

			if line == "\n" {
				break
			}

			k, v, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			req[k] = v
		}

		ps.mu.Lock()
		ps.got = append(ps.got, req)

		key := req["recipient"]
		if key == "" {
			key = req["protocol_state"]
		}

		answer, ok := ps.answers[key]
		if !ok {
			answer, ok = ps.answers[req["protocol_state"]]
		}

		if ps.key != nil {
			answer = ps.key(req)
			ok = answer != ""
		}
		ps.mu.Unlock()

		if !ok {
			answer = "DUNNO"
		}

		if answer == "close" {
			return
		}

		if _, err := c.Write([]byte("action=" + answer + "\n\n")); err != nil {
			return
		}
	}
}

func (ps *policyServer) requests() []map[string]string {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	return append([]map[string]string(nil), ps.got...)
}

// TestPolicyServiceEntries: default mapping at RCPT (OK permits and
// skips the rest, DUNNO continues, REJECT and DEFER refuse, a numeric
// reply only selects the class), DEFER_IF_PERMIT before a permit,
// overrides, an unsupported action and a failed service defer, and the
// attributes sent.
func TestPolicyServiceEntries(t *testing.T) {
	ps, ep := startPolicyServer(t, map[string]string{
		"ok@example.test":       "OK",
		"no@example.test":       "REJECT over quota",
		"later@example.test":    "DEFER busy",
		"code@example.test":     "554 5.7.1 custom text",
		"ifpermit@example.test": "DEFER_IF_PERMIT maybe",
		"hold@example.test":     "HOLD",
		"gone@example.test":     "close",
		"DATA":                  "DEFER_IF_REJECT",
	})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": {Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096, Context: "mx-test"}}
		ic.RcptRules = []config.RcptRule{
			{ID: "rate", Mode: "enforce", PolicyServiceRef: "rate"},
			{ID: "after", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, Action: "permit"},
		}
		ic.BeforeDataRules = []config.StageRule{{ID: "quota", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, PolicyServiceRef: "rate"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> SIZE=1000"), "250 ")

	for rcpt, want := range map[string]string{
		"ok@example.test":       "250 ",
		"user@example.test":     "250 ", // DUNNO, then the permit rule
		"no@example.test":       "550 5.7.1 Recipient address rejected",
		"later@example.test":    "450 4.7.1",
		"code@example.test":     "550 5.7.1 Recipient address rejected",
		"ifpermit@example.test": "450 4.7.1",
		"hold@example.test":     "450 4.7.1",
		"gone@example.test":     "450 4.7.1",
	} {
		expect(t, c.cmd("RCPT TO:<"+rcpt+">"), want)
	}

	expect(t, c.cmd("DATA"), "354") // DEFER_IF_REJECT, then the default permit
	expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "250 ")

	checkPolicyRequests(t, ps.requests())
}

// checkPolicyRequests checks the attributes of the RCPT request for
// ok@example.test and of the DATA request.
func checkPolicyRequests(t *testing.T, reqs []map[string]string) {
	t.Helper()

	var rcptReq, dataReq map[string]string

	for _, r := range reqs {
		switch {
		case r["recipient"] == "ok@example.test":
			rcptReq = r
		case r["protocol_state"] == "DATA":
			dataReq = r
		}
	}

	if rcptReq == nil || dataReq == nil {
		t.Fatalf("requests: %v", reqs)
	}

	for k, v := range map[string]string{
		"request": "smtpd_access_policy", "protocol_state": "RCPT", "protocol_name": "ESMTP", "helo_name": "client.example.test",
		"sender": "a@example.org", "client_address": "127.0.0.1", "recipient_count": "0", "policy_context": "mx-test",
		"size": "1000",
	} {
		if rcptReq[k] != v {
			t.Errorf("RCPT %s = %q, want %q", k, rcptReq[k], v)
		}
	}

	if dataReq["recipient_count"] != "2" || dataReq["instance"] != rcptReq["instance"] || dataReq["instance"] == "" {
		t.Errorf("DATA request: %v", dataReq)
	}

	for _, r := range reqs {
		for k := range r {
			if strings.Contains(k, "password") || strings.Contains(k, "token") {
				t.Errorf("attribute %s sent", k)
			}
		}
	}
}

// TestPolicyServiceOverrides: an override sends OK on to the next rule,
// and an observed service never decides.
func TestPolicyServiceOverrides(t *testing.T) {
	_, ep := startPolicyServer(t, map[string]string{"user@example.test": "OK", "anna@example.test": "REJECT"})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": {Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096}}
		ic.RcptRules = []config.RcptRule{
			{ID: "watch", Mode: "observe", PolicyServiceRef: "rate"},
			{ID: "rate", Mode: "enforce", PolicyServiceRef: "rate", Overrides: config.PolicyOverrides{OK: "continue"}},
			{ID: "deny", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, Action: "reject"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "550 5.7.1") // OK continued to the deny rule
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "550 5.7.1")
}

// TestPolicyServiceFacts: the hello verb as the protocol
// state, the received size at end of message, PREPEND with and without
// smtpd.prepend, and a conditional defer before the postmaster default.
func TestPolicyServiceFacts(t *testing.T) {
	ps, ep := startPolicyServer(t, map[string]string{
		"HELO":                    "DUNNO",
		"tagged@example.test":     "PREPEND X-Greylist: passed",
		"postmaster@example.test": "DEFER_IF_PERMIT rate",
		"dropped@example.test":    "PREPEND X-Greylist: passed",
		"RCPT":                    "DEFER_IF_PERMIT rate",
		"END-OF-MESSAGE":          "DUNNO",
	})
	svc := config.PolicyService{Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096}

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": svc}
		ic.RcptRules = []config.RcptRule{
			{ID: "tagged", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, Action: "", PolicyServiceRef: "rate", Overrides: config.PolicyOverrides{Prepend: "continue"}},
			{ID: "plain", Mode: "enforce", PolicyServiceRef: "rate"},
		}
		ic.HeloRules = []config.StageRule{{ID: "helo", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, PolicyServiceRef: "rate"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "eom", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, PolicyServiceRef: "rate"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("HELO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Postmaster>"), "250 ")              // the bare form skips every rule (RFC 5321 §4.5.1)
	expect(t, c.cmd("RCPT TO:<postmaster@example.test>"), "450 ") // DEFER_IF_PERMIT, then the role default
	expect(t, c.cmd("RCPT TO:<tagged@example.test>"), "450 ")     // PREPEND continued; DEFER_IF_PERMIT from "plain" (no enhanced codes after HELO)
	expect(t, c.cmd("RSET"), "250 ")

	// Without smtpd.prepend a PREPEND defers.
	addrs2, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": svc}
		ic.RcptRules = []config.RcptRule{{ID: "plain", Mode: "enforce", PolicyServiceRef: "rate"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "eom", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, PolicyServiceRef: "rate"}}
		ic.RcptDefault = "permit"
	}, nil)

	c2 := dial(t, addrs2["mx"])
	expect(t, c2.cmd("EHLO client.example.test"), "250 ")
	expect(t, c2.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c2.cmd("RCPT TO:<dropped@example.test>"), "450 4.7.1")

	var helo map[string]string

	for _, r := range ps.requests() {
		if r["protocol_state"] == "HELO" {
			helo = r
		}
	}

	if helo == nil || helo["protocol_name"] != "SMTP" {
		t.Errorf("HELO request: %v", helo)
	}

	// The received length at end of message.
	eps, eep := startPolicyServer(t, map[string]string{})
	svc.Endpoint = eep

	addrs3, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": svc}
		ic.EndOfMessageRules = []config.StageRule{{ID: "eom", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, PolicyServiceRef: "rate"}}
	}, nil)

	c3 := dial(t, addrs3["mx"])
	expect(t, c3.cmd("EHLO client.example.test"), "250 ")
	expect(t, c3.cmd("MAIL FROM:<a@example.org> SIZE=99999"), "250 ")
	expect(t, c3.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c3.cmd("DATA"), "354")
	expect(t, c3.cmd("Subject: t\r\n\r\nbody\r\n."), "250 ")

	var eom map[string]string

	for _, r := range eps.requests() {
		if r["protocol_state"] == "END-OF-MESSAGE" {
			eom = r
		}
	}

	if eom == nil || eom["size"] == "99999" || eom["size"] == "0" || eom["recipient_count"] != "1" {
		t.Errorf("END-OF-MESSAGE request: %v", eom)
	}
}

// TestPolicyServiceMail (M10.4): a policy service decides the sender at MAIL
// with protocol_state MAIL, the declared size and no recipient; it is asked
// once, about the sender as received; the sender_login check behind its OK
// still runs; conditional answers turn the end of the list into a deferral.
func TestPolicyServiceMail(t *testing.T) {
	answers := map[string]string{
		"ok@example.org": "OK", "no@example.org": "REJECT", "later@example.org": "DEFER", "if@example.org": "DEFER_IF_PERMIT",
		"ifno@example.org": "DEFER_IF_REJECT", "gone@example.org": "close", "dunno@example.org": "DUNNO", "login@example.org": "OK",
	}

	ps, ep := startPolicyServer(t, map[string]string{})
	ps.key = func(req map[string]string) string { return answers[req["sender"]] }

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.PolicyServices = map[string]config.PolicyService{"rate": {Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096}}
		ic.MailFromRules = []config.MailFromRule{
			{ID: "rate", Mode: "enforce", PolicyServiceRef: "rate"},
			{ID: "bad", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"ifno@example.org"}}, Action: "reject"},
			{ID: "login", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"login@example.org"}}, Use: "sender_login", MapRef: "logins"},
		}
		ic.Maps = map[string]config.LookupMap{
			"logins":    {Type: "static"},
			"canonical": {Type: "static", Entries: map[string][]string{"ok@example.org": {"canonical@example.org"}}},
		}
		ic.CanonicalMap, ic.CanonicalClasses = "canonical", []string{"envelope_sender"}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()

	for sender, want := range map[string]string{
		"ok@example.org": "250 ", "dunno@example.org": "250 ", "no@example.org": "553 5.7.1", "later@example.org": "451 4.7.1",
		"if@example.org": "451 4.7.1", "ifno@example.org": "451 4.7.1", "gone@example.org": "451 4.7.1", "login@example.org": "451 4.7.1",
	} {
		if got := c.cmd("MAIL FROM:<" + sender + "> SIZE=700"); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q, want %s", sender, got, want)
		}

		expect(t, c.cmd("RSET"), "250 ")
	}

	seen := map[string]int{}

	for _, r := range ps.requests() {
		seen[r["sender"]]++

		if r["protocol_state"] != "MAIL" || r["recipient"] != "" || r["recipient_count"] != "0" || r["size"] != "700" {
			t.Errorf("attributes: %v", r)
		}
	}

	if seen["ok@example.org"] != 1 || seen["canonical@example.org"] != 0 {
		t.Errorf("asked: %v", seen)
	}
}

// TestPolicyConditionalLogin: DEFER_IF_REJECT also softens the refusal of the
// sender_login check that runs behind a later permit.
func TestPolicyConditionalLogin(t *testing.T) {
	r, _ := testRules(t, nil)
	r.mailRules = []mailRule{
		{id: "cond", mode: "enforce", action: "defer_if_reject"},
		{id: "ok", mode: "enforce", action: "permit"},
		{id: "login", mode: "enforce", use: "sender_login", logins: lookup.Static{"a@example.org": {"other"}}},
	}
	f := sessionFacts{account: "a1", prepend: &prependSet{log: r.log}}

	if rp := r.mail(t.Context(), f, "a@example.org", nil); rp.Code != 451 {
		t.Errorf("conditional refusal: %+v", rp)
	}

	r.mailRules = r.mailRules[1:]
	if rp := r.mail(t.Context(), f, "a@example.org", nil); rp.Code != 553 {
		t.Errorf("plain refusal: %+v", rp)
	}
}
