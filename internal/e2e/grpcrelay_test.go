//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/testpki"
)

const relayKey = "synthetic-relay-key-0123456789abcdef"

// relayHost turns a configuration into the receiving side of an internal
// handoff on addr. It relays "far.example" for the handoff listener only.
func relayHost(t *testing.T, ca *testpki.CA, addr, extra string) func(cfg, dir string) string {
	return func(cfg, dir string) string {
		chain, key := ca.Server(t, "localhost").Write(t, t.TempDir())
		secret := filepath.Join(dir, "relay-key")

		if err := os.WriteFile(secret, []byte(relayKey), 0o600); err != nil {
			t.Fatal(err)
		}

		profile := fmt.Sprintf("tls.profiles:\n  handoff:\n    tls.certificates:\n      - tls.chain: \"${file:%s}\"\n        tls.private_key: \"${file:%s}\"\n", chain, key)
		cfg = strings.TrimPrefix(cfg, "tls.profiles:\n")

		return profile + mustReplace(cfg, "    smtpd.limits:\n", fmt.Sprintf(`    grpc.relay:
      grpc.listen: %q
      grpc.tls_profile_ref: handoff
      grpc.allowed_methods: [shared_secret]
      grpc.services:
        source:
          grpc.allowed_methods: [shared_secret]
          grpc.permissions: [submit]
          grpc.secret: "${file:%s}"
          grpc.source_instances: [mx1]
%s    smtpd.limits:
`, addr, secret, extra))
	}
}

// relaySource sends the served domains example.test, far.example and
// closed.example over gRPC to the relay host at addr.
func relaySource(t *testing.T, ca *testpki.CA, addr string) func(cfg, dir string) string {
	return func(cfg, dir string) string {
		caPath, secret := filepath.Join(dir, "handoff-ca.pem"), filepath.Join(dir, "relay-key")
		if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(secret, []byte(relayKey), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg = mustReplace(cfg, "routing.routes:\n", fmt.Sprintf(`routing.routes:
  hub:
    routing.transport: grpc
    grpc.endpoint: %q
    grpc.destination_instance: mx1
    grpc.tls_profile_ref: handoff
    grpc.auth:
      grpc.method: shared_secret
      grpc.service_id: source
      grpc.secret: "${file:%s}"
`, strings.Replace(addr, "127.0.0.1", "localhost", 1), secret))
		cfg = mustReplace(cfg, "      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: mailbox\n",
			"      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: hub\n      - smtpd.domain: \"far.example\"\n        smtpd.route_ref: hub\n      - smtpd.domain: \"closed.example\"\n        smtpd.route_ref: hub\n")

		return fmt.Sprintf("tls.profiles:\n  handoff:\n    tls.ca_file: %q\n", caPath) + cfg
	}
}

const relayFar = `    routing.defaults:
      routing.relayhost_ref: relay
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.destination_in: [final]
        smtpd.action: permit
      - smtpd.when:
          smtpd.listener_in_ref: [grpc]
        smtpd.action: permit
`

// TestGRPCHandoff (M8.1): a message crosses two instances with separate
// queues over gRPC. The content arrives unchanged below two trace fields,
// the relay host's rules decide the external recipient, and the source's
// queue is empty afterwards.
func TestGRPCHandoff(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startConfig(t, "1m", relayHost(t, ca, addr, relayFar))
	src := startConfig(t, "1m", relaySource(t, ca, addr))

	id := queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"a@example.test", "b@example.test", "c@far.example"}, message))

	got := hub.lmtp.wait(t, 1)[0]
	if !slices.Equal(got.to, []string{"a@example.test", "b@example.test"}) || got.from != "sender@example.org" {
		t.Errorf("handed over from %q to %q", got.from, got.to)
	}

	first, rest, _ := strings.Cut(got.data, "\r\nReceived: ")
	if !strings.HasPrefix(first, "Received: from mx1 ([127.0.0.1])\r\n\tby mx.example.test (TLS 1.3 ") || strings.Contains(first, " with ") {
		t.Errorf("relay host's trace field: %q", first)
	}

	if rest = "Received: " + rest; receivedID(t, rest) != id || body(t, rest) != strings.ReplaceAll(message, "\r\n..", "\r\n.") {
		t.Errorf("content changed: %q", rest)
	}

	if far := hub.relay.wait(t, 1)[0]; !slices.Equal(far.to, []string{"c@far.example"}) {
		t.Errorf("relayed to %q", far.to)
	}

	eventually(t, "the source's queue is empty", func() bool { return len(src.spool()) == 0 })

	if n := len(src.logLines("deliver", "handed over")); n != 1 {
		t.Errorf("%d handoffs, want 1", n)
	}
}

// TestGRPCHandoffRefusal (M8.1): the relay host refuses one recipient for
// good; the others are accepted once and the sender gets a report about the
// refused one only.
func TestGRPCHandoffRefusal(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startConfig(t, "1m", relayHost(t, ca, addr, ""))
	src := startConfig(t, "1m", relaySource(t, ca, addr))

	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"a@example.test", "x@closed.example"}, message))

	if got := hub.lmtp.wait(t, 1)[0]; !slices.Equal(got.to, []string{"a@example.test"}) {
		t.Errorf("handed over to %q", got.to)
	}

	report := src.relay.wait(t, 1)[0]
	if report.from != "" || !strings.Contains(report.data, "x@closed.example") || !strings.Contains(report.data, "5.7.1") || strings.Contains(report.data, "Final-Recipient: rfc822; a@example.test") {
		t.Errorf("report %q: %q", report.from, report.data)
	}
}

// TestGRPCHandoffLostReply (M8.1, ARCHITECTURE "Deliberate limit"): the
// relay host publishes and dies before its reply. The source claims neither
// result, waits for the regular retry and only then hands over again: two
// copies, the second no sooner than the retry.
func TestGRPCHandoffLostReply(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startConfig(t, "1m", relayHost(t, ca, addr, ""))
	src := startConfig(t, "4s", relaySource(t, ca, addr))

	hub.arm("cleanup", failpoint.CleanupAfterRelease)

	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"a@example.test"}, message))

	hub.exited("cleanup")
	hub.restart("cleanup")

	got := hub.lmtp.wait(t, 2)
	if gap := got[1].at.Sub(got[0].at); gap < 2*time.Second {
		t.Errorf("second copy after %v, before the regular retry", gap)
	}

	if a, b := receivedID(t, got[0].data), receivedID(t, got[1].data); a == b {
		t.Errorf("both copies are job %s", a)
	}

	eventually(t, "the source's queue is empty", func() bool { return len(src.spool()) == 0 })

	time.Sleep(time.Second)

	if n := hub.lmtp.count(); n != 2 {
		t.Errorf("%d copies, want 2", n)
	}
}

// TestGRPCHandoffOutage (M8.1): without its relay host the message stays in
// the source's queue and goes nowhere else; it is delivered once the host
// is back.
func TestGRPCHandoffOutage(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startConfig(t, "1m", relayHost(t, ca, addr, ""))
	_, _ = hub.stop("receive")

	src := startConfig(t, "2s", relaySource(t, ca, addr))
	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"a@example.test"}, message))

	time.Sleep(3 * time.Second)

	if len(src.spool()) != 1 || src.relay.count()+src.mx.count()+src.lmtp.count() != 0 {
		t.Fatal("the message left the source's queue during the outage")
	}

	hub.restart("receive")
	hub.lmtp.wait(t, 1)
	eventually(t, "the source's queue is empty", func() bool { return len(src.spool()) == 0 })
}

// TestGRPCServiceQuota (M8.1): SMTP submissions under a service's account
// and its handoffs share one quota. The handoff beyond it stays in the
// source's queue.
func TestGRPCServiceQuota(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startAuthenticated(t, "1m", relayHost(t, ca, addr, "          grpc.smtp_accounts: ["+senderAccount+"]\n    routing.per_service:\n      routing.window: 1h\n      routing.max_messages: 2\n"))
	src := startConfig(t, "1m", relaySource(t, ca, addr))

	c, r := hub.dialSubmission(t, senderPassword)
	expect(t, r, "235 2.7.0")
	expect(t, send(t, c, senderLogin, []string{"a@example.test"}, message), "250 2.0.0 Queued as ")

	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"b@example.test"}, message))
	hub.lmtp.wait(t, 2)

	// Used up over both transports: the third message fits neither.
	expect(t, send(t, c, senderLogin, []string{"a@example.test"}, message), "451 4.7.0 ")
	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"c@example.test"}, message))
	eventually(t, "the handoff is refused", func() bool { return len(src.spool()) == 1 })

	time.Sleep(time.Second)

	if n := hub.lmtp.count(); n != 2 || len(src.spool()) != 1 {
		t.Errorf("%d deliveries and %d messages at the source, want 2 and 1", n, len(src.spool()))
	}
}

// TestGRPCRelayReload (M8.1): a reload rotates the listener's certificate
// and a service's key without a restart. The source with the old key is
// refused, keeps its mail and delivers it with the new one.
func TestGRPCRelayReload(t *testing.T) {
	ca := testpki.NewCA(t, "handoff CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	hub := startConfig(t, "1m", relayHost(t, ca, addr, ""))
	src := startConfig(t, "2s", relaySource(t, ca, addr))

	newKey := []byte(strings.Repeat("n", len(relayKey)))
	if err := os.WriteFile(filepath.Join(hub.dir, "relay-key"), newKey, 0o600); err != nil {
		t.Fatal(err)
	}

	hub.hup(t, "receive", "reload activated", 1)

	queuedID(t, send(t, src.dialWhenReady(), "sender@example.org", []string{"a@example.test"}, message))
	eventually(t, "the old key is refused", func() bool { return len(hub.logLines("receive", "relay login refused")) > 0 })

	if hub.lmtp.count() != 0 || len(src.spool()) != 1 {
		t.Fatal("a refused login moved mail")
	}

	if err := os.WriteFile(filepath.Join(src.dir, "relay-key"), newKey, 0o600); err != nil {
		t.Fatal(err)
	}

	src.hup(t, "deliver", "reload activated", 1)
	hub.lmtp.wait(t, 1)
}
