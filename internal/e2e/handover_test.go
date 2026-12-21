//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestEgressHandover (M4.5e, ARCHITECTURE "Exclusive handover" and the
// acceptance of binding and budget check): an egress may send three
// RCPT commands per hour from its source address. The owner sends one,
// then dies by SIGKILL while its second RCPT waits for the relay's reply,
// its reservation still open. A replacement started while the owner
// runs waits for the counters without sending; after the owner's death
// it takes them over with the open reservation counted as sent, so of
// the three recipients still due exactly one is sent, and the others
// wait for room without an attempt. The source address is the relay's
// view of the connection, 127.0.0.1 throughout.
func TestEgressHandover(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, dir string) string {
		rates := filepath.Join(dir, "rates")
		if err := os.Mkdir(rates, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(rates, "counters.jsonl"), nil, 0o600); err != nil {
			t.Fatal(err)
		}

		return cfg + fmt.Sprintf(`    smtp.source_ip_limits:
      "127.0.0.1":
        smtp.window: "1h"
        smtp.max_recipient_attempts: 3
    smtp.rate_state_directory: "%s"
admin.roles:
  ops:
    admin.permissions: [inspect]
    admin.users: ["%d"]
`, rates, os.Getuid())
	})

	var (
		rcpts atomic.Int32
		stall = make(chan struct{})
	)

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if rcpts.Add(1) == 2 {
			<-stall // the owner dies while this RCPT is open
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	queued := func(n int) string {
		t.Helper()

		reply := send(t, e.dial(), "sender@example.test", []string{fmt.Sprintf("r%d@example.org", n)}, fmt.Sprintf("Subject: handover %d\r\n\r\nsynthetic body\r\n", n))
		expect(t, reply, "250 2.0.0 Queued as ")

		return strings.TrimPrefix(reply, "250 2.0.0 Queued as ")
	}

	queued(1)
	e.relay.wait(t, 1)

	// The replacement starts while the owner can still send, and waits.
	e.alt = map[string]string{"deliver2": e.config}
	e.run(build(t), "deliver2")
	eventually(t, "the replacement waiting", func() bool {
		return len(e.logLines("deliver2", "waiting for egress counters owned by another process")) == 1
	})

	q2 := queued(2)

	eventually(t, "the second RCPT open", func() bool { return rcpts.Load() == 2 })

	// The owner dies with the reservation open; the replacement takes over.
	e.kill("deliver")
	close(stall)

	q3, q4 := queued(3), queued(4)

	eventually(t, "the handover", func() bool { return len(e.logLines("deliver2", "egress counters taken over")) == 1 })
	eventually(t, "the attempt left", func() bool { return rcpts.Load() == 3 })

	// Let a fourth RCPT show up if the window were opened afresh.
	time.Sleep(3 * time.Second)

	if n := rcpts.Load(); n != 3 {
		t.Fatalf("RCPT commands: %d, the window allows 3", n)
	}

	// Exactly one more message was sent after the handover.
	waiting := 0

	for _, qid := range []string{q2, q3, q4} {
		out, errOut, err := e.admin("inspect", qid)
		if err != nil {
			t.Fatalf("inspect %s: %v %s", qid, err, errOut)
		}

		if strings.Contains(out, "budget.wait") {
			waiting++
		}
	}

	// The second recipient's first attempt died with the owner and is
	// not due yet; one of the later two waits for room.
	if n := e.relay.count(); waiting != 1 || n != 2 {
		t.Fatalf("recipients waiting for room: %d, want 1; messages relayed %d, want 2", waiting, n)
	}
}
