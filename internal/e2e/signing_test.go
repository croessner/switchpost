//go:build e2e && unix

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// TestSignAndSeal (M17.4): through all four roles, a filter's DMARC result rejects a
// message, an alias forward leaves with an ARC set that reports what the filter
// found, and a user's own message leaves with the instance's DKIM signature.
func TestSignAndSeal(t *testing.T) {
	var spoofed atomic.Bool

	filter := miltertest.Start(t, miltertest.Options{Actions: milter.ActAddHeaders, Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'M' {
			spoofed.Store(strings.Contains(e.Args[0], "spoof@"))
		}

		switch {
		case e.Cmd != 'E':
			return []miltertest.Packet{miltertest.Continue}
		case spoofed.Load():
			return []miltertest.Packet{miltertest.InsHeader(0, "Authentication-Results", "mx.example.test; spf=pass smtp.mailfrom=author.example; dmarc=fail (p=none) header.from=bank.example"), miltertest.Continue}
		default:
			return []miltertest.Packet{miltertest.InsHeader(0, "Authentication-Results", "mx.example.test; spf=pass smtp.mailfrom=author.example; dmarc=pass header.from=author.example"), miltertest.Continue}
		}
	}})

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	a := startAuthenticated(t, "1m", func(cfg, dir string) string {
		p := filepath.Join(dir, "dkim.pem")
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg = mustReplace(cfg, "    lookup.maps:\n", "    lookup.alias_map_ref: aliases\n    lookup.alias_forward_domains: [example.org]\n    lookup.maps:\n      aliases:\n        lookup.entries:\n          \"away@example.test\": [\"ben@example.org\"]\n")

		return mustReplace(cfg, "    smtpd.limits:", fmt.Sprintf(`    milter.filters:
      scan:
        milter.endpoint: "unix:%s"
        milter.permissions:
          milter.add_headers: true
    smtpd.finding_sources:
      - smtpd.milter_ref: scan
        smtpd.checks: [spf, dmarc]
    smtpd.end_of_message_rules:
      - smtpd.milter_ref: scan
      - smtpd.id: dmarc-fail
        smtpd.when:
          smtpd.findings:
            - smtpd.check: dmarc
              smtpd.result_in: [fail]
        smtpd.action: reject
    cleanup.signing:
      cleanup.domains:
        example.test:
          cleanup.keys:
            - cleanup.dkim_selector: s1
              cleanup.private_key: "${file:%s}"
      cleanup.arc_domain: example.test
    smtpd.limits:`, filter.Socket, p))
	})

	a.waitSocket("cleanup.sock")

	forged := "Authentication-Results: mx.example.test; dmarc=pass header.from=bank.example\r\nFrom: b@bank.example\r\nSubject: spoofed\r\n\r\nspoofed\r\n"
	expect(t, send(t, a.dial(), "spoof@author.example", []string{"away@example.test"}, forged), "550 5.7.1")
	expect(t, send(t, a.dial(), "x@author.example", []string{"away@example.test"}, "From: x@author.example\r\nSubject: hello\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	got := a.relay.wait(t, 1)[0].data
	if !strings.Contains(got, "\r\nARC-Seal: i=1; a=ed25519-sha256;") || !strings.Contains(got, "\r\nARC-Authentication-Results: i=1; mx.example.test;\r\n\t spf=pass smtp.mailfrom=author.example;\r\n\t dmarc=pass header.from=author.example\r\n") ||
		strings.Contains(got, "\r\nDKIM-Signature:") {
		t.Errorf("forwarded:\n%s", got)
	}

	c, r := a.dialSubmission(t, senderPassword)
	expect(t, r, "235 2.7.0")
	expect(t, send(t, c, senderLogin, []string{"anna@example.net"}, "From: "+senderLogin+"\r\nSubject: mine\r\n\r\nsynthetic body\r\n"), "250 2.0.0 Queued as ")

	if got := a.mx.wait(t, 1)[0].data; !strings.Contains(got, "\r\nDKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.test; s=s1;") || strings.Contains(got, "ARC-") {
		t.Errorf("submitted:\n%s", got)
	}
}
