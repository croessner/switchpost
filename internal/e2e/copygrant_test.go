//go:build e2e && unix

package e2e

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/copygrant"
	"github.com/croessner/switchpost/internal/failpoint"
)

// TestPreparedCopyLostReply (M6.1): the reply to a prepared copy is lost
// after its publication, and the forwarding service submits the copy
// again, once more after the queue's restart. Every submission names the
// first job and the peer gets the copy once. The same crash without a
// grant leaves a second job (TestPublicationCrashes, "cleanup dies after
// publication").
func TestPreparedCopyLostReply(t *testing.T) {
	const sender, rcpt = "srs@forward.test", "copy@example.test"

	key := []byte(strings.Repeat("g", copygrant.MinKey))
	port := freePort(t)

	e := startConfig(t, "1m", func(cfg, dir string) string {
		path := filepath.Join(dir, "grant-key")
		if err := os.WriteFile(path, key, 0o600); err != nil {
			t.Fatal(err)
		}

		return mustReplace(cfg, "    smtpd.limits:\n", fmt.Sprintf(`      prepared:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: %d
        smtpd.prepared: true
        smtpd.prepared_client_ip_in: ["127.0.0.1/32"]
        smtpd.prepared_grant_key: "${file:%s}"
    smtpd.limits:
`, port, path))
	})

	const content = "Subject: copy\r\n\r\nsynthetic body\r\n"

	// submit returns the reply after the content; empty when the
	// connection ended without one.
	submit := func() string {
		grant := copygrant.Copy{ID: copygrant.BranchID("p", "ctx", 1, "b"), Digest: sha256.Sum256([]byte(content)),
			Expires: time.Now().Add(time.Hour), Sender: sender, Recipient: rcpt}

		saved := e.smtp
		e.smtp = net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
		c := e.dialWhenReady()
		e.smtp = saved

		expect(t, c.cmd("MAIL FROM:<"+sender+"> "+copygrant.Keyword+"="+grant.Sign(key)), "250 ")
		expect(t, c.cmd("RCPT TO:<"+rcpt+">"), "250 ")
		expect(t, c.cmd("DATA"), "354")

		return c.cmd(strings.TrimSuffix(content, "\r\n") + "\r\n.")
	}

	e.arm("cleanup", failpoint.CleanupAfterRelease)

	if rp := submit(); rp != "" {
		t.Fatalf("reply %q, want none", rp)
	}

	e.exited("cleanup")
	e.restart("cleanup")

	first := receivedID(t, e.lmtp.wait(t, 1)[0].data)

	if id := queuedID(t, submit()); id != first {
		t.Fatalf("second submission %s, first job %s", id, first)
	}

	e.kill("queue")
	e.restart("queue")

	if id := queuedID(t, submit()); id != first {
		t.Fatalf("third submission after a restart %s, first job %s", id, first)
	}

	eventually(t, "the content of the repetitions to go", func() bool { return len(e.spool()) == 0 })
	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("%d deliveries", n)
	}

	if l := e.logLines("queue", "prepared copy repeated"); len(l) != 2 || l[0]["queue_id"] != first {
		t.Fatalf("log of the repetitions: %v", l)
	}

	checkAccounting(t, e)
}
