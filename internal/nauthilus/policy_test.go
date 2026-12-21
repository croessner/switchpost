package nauthilus

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

func policyClient(t *testing.T, s *nauthilustest.PolicyServer, protocol, user string) *Policy {
	t.Helper()

	ep := s.GRPCAddr
	if protocol == "https" {
		ep = s.URL
	}

	p, err := NewPolicy(PolicyConfig{
		Protocol: protocol, Endpoint: ep, TLS: &tls.Config{RootCAs: s.CA.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
		BasicUser: user, BasicPassword: "policy-secret", Namespace: "mail", Action: "rcpt",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(p.Close)

	return p
}

func causeOf(err error) string {
	var pe *PolicyError
	if errors.As(err, &pe) {
		return pe.Cause
	}

	return ""
}

// TestPolicyTransports runs the same cases over gRPC and HTTPS: the
// four effects, obligations counted, an unknown effect, a missing
// decision ID, a wrong correlation, a server error, an invalid request,
// a refused service credential, a timeout and an outage; and the request
// as the server saw it.
func TestPolicyTransports(t *testing.T) {
	answers := map[string]nauthilustest.PolicyAnswer{
		"permit@example.test":  {Effect: "permit"},
		"deny@example.test":    {Effect: "deny"},
		"na@example.test":      {Effect: "not_applicable"},
		"ind@example.test":     {Effect: "indeterminate"},
		"obl@example.test":     {Effect: "permit", Obligations: 2},
		"odd@example.test":     {Effect: "maybe"},
		"noid@example.test":    {Effect: "permit", DecisionID: "-"},
		"wrongid@example.test": {Effect: "permit", RequestID: "sp-other"},
		"fail@example.test":    {Fail: codes.Unavailable},
		"invalid@example.test": {Fail: codes.InvalidArgument},
		"off@example.test":     {Fail: codes.Unimplemented},
		"slow@example.test":    {Effect: "permit", Delay: 300 * time.Millisecond},
	}

	for _, protocol := range []string{"grpc", "https"} {
		t.Run(protocol, func(t *testing.T) { policyTransport(t, protocol, answers) })
	}
}

// policyTransport runs TestPolicyTransports over one protocol.
func policyTransport(t *testing.T, protocol string, answers map[string]nauthilustest.PolicyAnswer) {
	t.Helper()

	s := nauthilustest.StartPolicy(t, "switchpost", "policy-secret", func(p nauthilustest.PolicySeen) nauthilustest.PolicyAnswer {
		return answers[p.ResourceID]
	})
	p := policyClient(t, s, protocol, "switchpost")

	ask := func(rcpt string, d time.Duration) (Decision, error) {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()

		return p.Evaluate(ctx, PolicyRequest{
			Subject: Entity{Type: "account", ID: "u-anna"}, Resource: Entity{Type: "recipient", ID: rcpt},
			Service: "switchpost", Instance: "submission", Protocol: "esmtp",
			Attributes: map[string]Value{"sender": String("anna@example.org"), "authenticated": Bool(true), "size": Int(1000)},
		})
	}

	for rcpt, want := range map[string]Decision{
		"permit@example.test": {Effect: EffectPermit, DecisionID: "d-1"},
		"deny@example.test":   {Effect: EffectDeny, DecisionID: "d-1"},
		"na@example.test":     {Effect: EffectNotApplicable, DecisionID: "d-1"},
		"ind@example.test":    {Effect: EffectIndeterminate, DecisionID: "d-1"},
		"obl@example.test":    {Effect: EffectPermit, DecisionID: "d-1", Obligations: 2},
	} {
		if got, err := ask(rcpt, 2*time.Second); err != nil || got != want {
			t.Errorf("%s: %+v %v", rcpt, got, err)
		}
	}

	for rcpt, cause := range map[string]string{
		"odd@example.test":     CauseContract,
		"noid@example.test":    CauseContract,
		"wrongid@example.test": "correlation",
		"fail@example.test":    CauseUnavailable,
		"invalid@example.test": CauseContract,
		"off@example.test":     CauseContract,
	} {
		if _, err := ask(rcpt, 2*time.Second); causeOf(err) != cause {
			t.Errorf("%s: %v, want %s", rcpt, err, cause)
		}
	}

	if _, err := ask("slow@example.test", 100*time.Millisecond); causeOf(err) != CauseTimeout {
		t.Errorf("timeout: %v", err)
	}

	checkSeen(t, protocol, s.Seen()[0])

	wrong := policyClient(t, s, protocol, "intruder")
	if _, err := wrong.Evaluate(context.Background(), PolicyRequest{Resource: Entity{Type: "recipient", ID: "permit@example.test"}}); causeOf(err) != CauseServiceAuth {
		t.Errorf("foreign credential: %v", err)
	}

	s.Stop()

	if _, err := ask("permit@example.test", time.Second); causeOf(err) != CauseUnavailable && causeOf(err) != CauseTimeout {
		t.Errorf("outage: %v", err)
	}
}

// checkSeen checks the first request as the synthetic server saw it.
func checkSeen(t *testing.T, protocol string, seen nauthilustest.PolicySeen) {
	t.Helper()

	if seen.Transport != map[string]string{"grpc": "grpc", "https": "http"}[protocol] || seen.Namespace != "mail" || seen.Action != "rcpt" ||
		seen.SubjectType != "account" || seen.SubjectID != "u-anna" || seen.ResourceType != "recipient" ||
		seen.Service != "switchpost" || seen.Instance != "submission" || seen.Protocol != "esmtp" ||
		seen.Attributes["sender"] != "s:anna@example.org" || seen.Attributes["authenticated"] != "b:true" || seen.Attributes["size"] != "i:1000" {
		t.Errorf("seen: %+v", seen)
	}
}

func TestNewPolicyRefuses(t *testing.T) {
	ok := PolicyConfig{Protocol: "grpc", Endpoint: "127.0.0.1:1", TLS: &tls.Config{MinVersion: tls.VersionTLS12}, Bearer: "t", Namespace: "mail", Action: "rcpt"}

	for name, mut := range map[string]func(*PolicyConfig){
		"no TLS":       func(c *PolicyConfig) { c.TLS = nil },
		"no target":    func(c *PolicyConfig) { c.Action = "" },
		"two creds":    func(c *PolicyConfig) { c.BasicUser, c.BasicPassword = "u", "p" },
		"http URL":     func(c *PolicyConfig) { c.Protocol, c.Endpoint = "https", "http://127.0.0.1/x" },
		"bad protocol": func(c *PolicyConfig) { c.Protocol = "tcp" },
	} {
		c := ok
		mut(&c)

		if p, err := NewPolicy(c); err == nil {
			p.Close()
			t.Errorf("%s accepted", name)
		}
	}
}
