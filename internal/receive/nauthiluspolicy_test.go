package receive

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// nauthilusPolicyConfig is a nauthilus.policies entry for s with a Basic
// credential in files under dir, and the TLS profile that trusts s.
func nauthilusPolicyConfig(t *testing.T, s *nauthilustest.PolicyServer, protocol string) (config.NauthilusPolicy, map[string]config.TLSProfile) {
	t.Helper()

	dir := t.TempDir()
	write := func(name, v string) config.Secret {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}

		return config.SecretFile(p)
	}

	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), s.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ep := s.GRPCAddr
	if protocol == "https" {
		ep = s.URL
	}

	return config.NauthilusPolicy{
		Protocol: protocol, Endpoint: ep, TLSProfile: "policy",
		ServiceAuth: config.NauthilusServiceAuth{Method: "basic", Username: write("user", "switchpost\n"), Password: write("pass", "policy-secret\n")},
		Namespace:   "mail", Action: "rcpt", Timeout: config.Duration(2 * time.Second),
		Attributes: []string{"stage", "client_ip", "sender", "recipient_count", "authenticated", "account", "size"},
	}, map[string]config.TLSProfile{"policy": {CAFile: filepath.Join(dir, "ca.pem")}}
}

// TestNauthilusEntries: the default mapping at RCPT over both transports
// (PERMIT and NOT_APPLICABLE continue, DENY rejects, INDETERMINATE and
// an obligation on a permit, NOT_APPLICABLE or INDETERMINATE defer, DENY with an obligation rejects), an
// override, an observed entry without effect, a before-DATA entry, and
// the request as Nauthilus saw it.
func TestNauthilusEntries(t *testing.T) {
	answers := map[string]nauthilustest.PolicyAnswer{
		"permit@example.test":  {Effect: "permit"},
		"deny@example.test":    {Effect: "deny"},
		"na@example.test":      {Effect: "not_applicable"},
		"ind@example.test":     {Effect: "indeterminate"},
		"obl@example.test":     {Effect: "permit", Obligations: 1},
		"denyobl@example.test": {Effect: "deny", Obligations: 1},
		"naobl@example.test":   {Effect: "not_applicable", Obligations: 1},
		"indobl@example.test":  {Effect: "indeterminate", Obligations: 1},
		"odd@example.test":     {Effect: "maybe"},
		"vip@example.test":     {Effect: "permit"},
		"":                     {Effect: "deny"}, // before DATA
	}

	for _, protocol := range []string{"grpc", "https"} {
		t.Run(protocol, func(t *testing.T) { nauthilusEntriesOver(t, protocol, answers) })
	}
}

// nauthilusEntriesOver runs TestNauthilusEntries over one protocol.
func nauthilusEntriesOver(t *testing.T, protocol string, answers map[string]nauthilustest.PolicyAnswer) {
	t.Helper()

	s := nauthilustest.StartPolicy(t, "switchpost", "policy-secret", func(p nauthilustest.PolicySeen) nauthilustest.PolicyAnswer {
		return answers[p.ResourceID]
	})
	np, tlsp := nauthilusPolicyConfig(t, s, protocol)

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.NauthilusPolicies = map[string]config.NauthilusPolicy{"send_as": np}
		ic.RcptRules = []config.RcptRule{
			{ID: "watch", Mode: "observe", NauthilusRef: "send_as"},
			{ID: "vip", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, NauthilusRef: "send_as", Overrides: config.PolicyOverrides{Permit: "permit"}},
			{ID: "deny-vip", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, Action: "reject"},
		}
		ic.RcptDefault = "permit"
		ic.BeforeDataRules = []config.StageRule{{ID: "data", Mode: "observe", When: config.StageCondition{AcceptedRcptGT: -1}, NauthilusRef: "send_as"}}
	}, tlsp)
	_ = st

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> SIZE=500"), "250 ")

	for rcpt, want := range map[string]string{
		"vip@example.test":     "250 ", // PERMIT with smtpd.permit: permit skips the deny rule
		"na@example.test":      "550 5.7.1",
		"deny@example.test":    "550 5.7.1",
		"ind@example.test":     "450 4.7.1",
		"obl@example.test":     "450 4.7.1",
		"denyobl@example.test": "550 5.7.1",
		"naobl@example.test":   "450 4.7.1",
		"indobl@example.test":  "450 4.7.1",
		"odd@example.test":     "450 4.7.1",
	} {
		expect(t, c.cmd("RCPT TO:<"+rcpt+">"), want)
	}

	expect(t, c.cmd("DATA"), "354") // the observed DENY has no effect
	expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "250 ")

	checkNauthilusSeen(t, s.Seen())
}

// checkNauthilusSeen checks the RCPT request for vip@example.test.
func checkNauthilusSeen(t *testing.T, seen []nauthilustest.PolicySeen) {
	t.Helper()

	var vip *nauthilustest.PolicySeen

	for _, p := range seen {
		if p.ResourceID == "vip@example.test" {
			vip = &p
		}
	}

	if vip == nil {
		t.Fatal("no request for vip@example.test")
	}

	want := nauthilustest.PolicySeen{
		Transport: vip.Transport, Namespace: "mail", Action: "rcpt", ResourceType: "recipient", ResourceID: "vip@example.test",
		Service: "switchpost", Instance: "mx1", Protocol: "smtp",
		Attributes: map[string]string{
			"stage": "s:rcpt", "client_ip": "s:127.0.0.1", "sender": "s:a@example.org",
			"authenticated": "b:false", "size": "i:500", "recipient_count": "i:0",
		},
	}

	if !reflect.DeepEqual(*vip, want) {
		t.Errorf("seen: %+v, want %+v", *vip, want)
	}
}

// TestNauthilusOutage: a refused service credential and an outage defer
// at RCPT; a target that cannot be built refuses the generation.
func TestNauthilusOutage(t *testing.T) {
	s := nauthilustest.StartPolicy(t, "switchpost", "other-secret", func(nauthilustest.PolicySeen) nauthilustest.PolicyAnswer {
		return nauthilustest.PolicyAnswer{Effect: "permit"}
	})
	np, tlsp := nauthilusPolicyConfig(t, s, "grpc")

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.NauthilusPolicies = map[string]config.NauthilusPolicy{"send_as": np}
		ic.RcptRules = []config.RcptRule{{ID: "p", Mode: "enforce", NauthilusRef: "send_as"}}
	}, tlsp)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "450 4.7.1") // wrong credential

	s.Stop()
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "450 4.7.1") // outage

	ic := instance(t.TempDir())
	broken := np
	broken.ServiceAuth.Password = config.SecretFile(filepath.Join(t.TempDir(), "absent"))
	ic.NauthilusPolicies = map[string]config.NauthilusPolicy{"send_as": broken}

	if lk, err := openLookups("mx", ic, tlsp); err == nil {
		lk.close()
		t.Fatal("a target without its secret was built")
	}
}

// TestNauthilusMail (M10.4): a Generic Policy target decides the sender at
// MAIL with the overrides of the other stages and no resource.
func TestNauthilusMail(t *testing.T) {
	s := nauthilustest.StartPolicy(t, "switchpost", "policy-secret", func(p nauthilustest.PolicySeen) nauthilustest.PolicyAnswer {
		switch p.Attributes["sender"] {
		case "s:no@example.org":
			return nauthilustest.PolicyAnswer{Effect: "deny"}
		case "s:odd@example.org":
			return nauthilustest.PolicyAnswer{Effect: "indeterminate"}
		case "s:na@example.org":
			return nauthilustest.PolicyAnswer{Effect: "not_applicable"}
		}

		return nauthilustest.PolicyAnswer{Effect: "permit"}
	})
	np, tlsp := nauthilusPolicyConfig(t, s, "grpc")

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.NauthilusPolicies = map[string]config.NauthilusPolicy{"send_as": np}
		ic.MailFromRules = []config.MailFromRule{
			{ID: "ask", Mode: "enforce", NauthilusRef: "send_as", Overrides: config.PolicyOverrides{Permit: "permit"}},
			{ID: "rest", Mode: "enforce", Action: "reject"},
		}
	}, tlsp)

	c := dial(t, addrs["mx"])
	c.ehlo()

	for sender, want := range map[string]string{"yes@example.org": "250 ", "no@example.org": "553 5.7.1", "na@example.org": "553 5.7.1", "odd@example.org": "451 4.7.1"} {
		if got := c.cmd("MAIL FROM:<" + sender + ">"); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q, want %s", sender, got, want)
		}

		expect(t, c.cmd("RSET"), "250 ")
	}

	for _, p := range s.Seen() {
		if p.ResourceID != "" || p.Attributes["stage"] != "s:mail_from" || p.Attributes["recipient_count"] != "i:0" {
			t.Errorf("request: %+v", p)
		}
	}
}
