//go:build unix && nauthilusqual

package nauthilus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// M3.3 WP-3: the Generic Policy API client against a real Nauthilus
// built from a pinned source export (contrib/nauthilus-qual/run.sh). The
// target mail/rcpt denies deny@example.test and the account u-blocked, permits permit@example.test
// and is not applicable otherwise; every value is synthetic.

func qualPolicy(t *testing.T, protocol, password string, attrs bool) func(rcpt, account string) (Decision, error) {
	t.Helper()

	dir := os.Getenv("SWITCHPOST_QUAL_DIR")
	grpcEP, httpURL := os.Getenv("SWITCHPOST_QUAL_POLICY_GRPC"), os.Getenv("SWITCHPOST_QUAL_POLICY_URL")

	if dir == "" || grpcEP == "" || httpURL == "" {
		t.Fatal("SWITCHPOST_QUAL_DIR, SWITCHPOST_QUAL_POLICY_GRPC and SWITCHPOST_QUAL_POLICY_URL: run contrib/nauthilus-qual/run.sh")
	}

	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)

	if password == "" {
		b, err := os.ReadFile(filepath.Join(dir, "policy-pass"))
		if err != nil {
			t.Fatal(err)
		}

		password = string(b)
	}

	ep := grpcEP
	if protocol == "https" {
		ep = httpURL
	}

	p, err := NewPolicy(PolicyConfig{
		Protocol: protocol, Endpoint: ep, TLS: &tls.Config{RootCAs: pool, ServerName: "nauthilus", MinVersion: tls.VersionTLS12},
		BasicUser: "switchpost-qual-policy", BasicPassword: password, Namespace: "mail", Action: "rcpt",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(p.Close)

	return func(rcpt, account string) (Decision, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		r := PolicyRequest{Resource: Entity{Type: "recipient", ID: rcpt}, Service: "switchpost", Instance: "mx", Protocol: "smtp"}
		if attrs {
			r.Attributes = map[string]Value{"stage": String("rcpt"), "sender": String("a@example.org"), "recipient": String(rcpt), "authenticated": Bool(account != ""), "size": Int(500)}
			if account != "" {
				r.Subject = Entity{Type: "account", ID: account}
				r.Attributes["account"] = String(account)
			}
		} else {
			r.Attributes = map[string]Value{"recipient": String(rcpt), "client_ip": String("192.0.2.1")}
		}

		return p.Evaluate(ctx, r)
	}
}

// TestRealNauthilusPolicy runs the same cases over gRPC and HTTPS: the
// three rule results, a refused service credential and an attribute the
// client profile does not allow.
func TestRealNauthilusPolicy(t *testing.T) {
	for _, protocol := range []string{"grpc", "https"} {
		t.Run(protocol, func(t *testing.T) {
			ask := qualPolicy(t, protocol, "", true)

			for rcpt, effect := range map[string]string{
				"deny@example.test":   EffectDeny,
				"permit@example.test": EffectPermit,
				"other@example.test":  EffectNotApplicable,
			} {
				d, err := ask(rcpt, "")
				if err != nil || d.Effect != effect || d.DecisionID == "" || d.Obligations != 0 {
					t.Errorf("%s: %+v %v, want %s", rcpt, d, err, effect)
				}
			}

			// A rule on the account decides per login.
			if d, err := ask("permit@example.test", "u-blocked"); err != nil || d.Effect != EffectDeny {
				t.Errorf("blocked account: %+v %v", d, err)
			}

			if d, err := ask("permit@example.test", "u-anna"); err != nil || d.Effect != EffectPermit {
				t.Errorf("other account: %+v %v", d, err)
			}

			if d, err := qualPolicy(t, protocol, "wrong-password", true)("permit@example.test", ""); causeOf(err) != CauseServiceAuth {
				t.Errorf("wrong service password: %+v %v", d, err)
			}

			if d, err := qualPolicy(t, protocol, "", false)("permit@example.test", ""); causeOf(err) != CausePermission {
				t.Errorf("attribute outside the allowlist: %+v %v", d, err)
			}
		})
	}
}
