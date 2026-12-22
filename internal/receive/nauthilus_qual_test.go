//go:build unix && nauthilusqual

package receive

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus"
)

// TestRealNauthilusStages (M10.4, gate 16): the Generic Policy mapping of
// every stage but RCPT against a real Nauthilus. The rules of the target
// mail/stage read the stage and one attribute that stage knows, so a missing
// or misnamed attribute changes the result; an attribute a stage does not
// know is not sent, which the not applicable cases show.
func TestRealNauthilusStages(t *testing.T) {
	dir := os.Getenv("SWITCHPOST_QUAL_DIR")

	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		return b
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(read("ca.pem"))

	session := func(edit func(*stageFacts)) stageFacts {
		f := stageFacts{sessionFacts: sessionFacts{listener: "other", ingress: "smtp", client: netip.MustParseAddr("192.0.2.7")}}
		edit(&f)

		return f
	}

	for protocol, endpoint := range map[string]string{"grpc": os.Getenv("SWITCHPOST_QUAL_POLICY_GRPC"), "https": os.Getenv("SWITCHPOST_QUAL_POLICY_URL")} {
		p, err := nauthilus.NewPolicy(nauthilus.PolicyConfig{
			Protocol: protocol, Endpoint: endpoint, TLS: &tls.Config{RootCAs: pool, ServerName: "nauthilus", MinVersion: tls.VersionTLS12},
			BasicUser: "switchpost-qual-policy", BasicPassword: string(read("policy-pass")), Namespace: "mail", Action: "stage",
		})
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(p.Close)

		e := &nauthilusEntry{p: p, instance: "mx1", timeout: 10 * time.Second,
			attrs: []string{"stage", "listener", "client_ip", "helo_name", "sender", "recipient", "recipient_count", "authenticated", "account", "tls_version", "size"}}

		for name, tc := range map[string]struct {
			stage string
			edit  func(*stageFacts)
			want  string
		}{
			"connect denied":    {"connect", func(f *stageFacts) { f.client = netip.MustParseAddr("192.0.2.66") }, nauthilusDeny},
			"connect permitted": {"connect", func(f *stageFacts) { f.listener = "mx" }, nauthilusPermit},
			"connect other":     {"connect", func(*stageFacts) {}, nauthilusNotApplicable},
			"helo denied":       {"helo", func(f *stageFacts) { f.helo = "bad.example.test" }, nauthilusDeny},
			"helo other":        {"helo", func(f *stageFacts) { f.helo = "good.example.test" }, nauthilusNotApplicable},
			"mail denied":       {"mail_from", func(f *stageFacts) { f.inMail, f.sender = true, "bad@example.org" }, nauthilusDeny},
			"mail permitted":    {"mail_from", func(f *stageFacts) { f.inMail, f.sender, f.tlsVersion = true, "a@example.org", "TLS 1.3" }, nauthilusPermit},
			"mail null sender":  {"mail_from", func(f *stageFacts) { f.inMail = true }, nauthilusNotApplicable},
			"data denied":       {"before_data", func(f *stageFacts) { f.inMail, f.rcpts = true, 7 }, nauthilusDeny},
			"data other":        {"before_data", func(f *stageFacts) { f.inMail, f.rcpts = true, 6 }, nauthilusNotApplicable},
			"message denied":    {"end_of_message", func(f *stageFacts) { f.inMail, f.size = true, 7777 }, nauthilusDeny},
			"message permitted": {"end_of_message", func(f *stageFacts) { f.inMail, f.account = true, "u-anna" }, nauthilusPermit},
		} {
			res, err := e.call(t.Context(), extRequest{stage: tc.stage, facts: session(tc.edit)})
			if err != nil || res.action != tc.want {
				t.Errorf("%s, %s: %q %v, want %s", protocol, name, res.action, err, tc.want)
			}
		}
	}
}
