//go:build e2e && unix

package e2e

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// queued sends one message and returns its queue ID from the 250 reply.
func queued(t *testing.T, e *env, rcpts []string, content string) queue.QueueID {
	t.Helper()

	got := send(t, e.dial(), "sender@example.org", rcpts, content)
	expect(t, got, "250 2.0.0 Queued as ")

	return queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as "))
}

// signal sends sig to a running role and notes it in the ledger.
func (e *env) signal(role string, sig syscall.Signal) {
	e.t.Helper()

	if err := e.procs[role].Process.Signal(sig); err != nil {
		e.t.Fatal(err)
	}

	e.note("ledger", fmt.Sprintf("%s %s", sig, role))
}

// recipient reads one recipient's state from the store, store-neutral: a
// connection of the test's own for PostgreSQL; for the file store the
// queue stops, the test opens the store and the queue starts again.
func (e *env) recipient(qid queue.QueueID, i int) queue.RecipientInfo {
	e.t.Helper()

	if e.store.pg != nil {
		c := e.store.conn(e.t, context.Background())
		defer c.Close(context.Background())

		var r queue.RecipientInfo

		if err := c.QueryRow(context.Background(), "SELECT state, attempts FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND r = $3",
			e.store.pg.namespace, string(qid), i).Scan(&r.State, &r.Attempts); err != nil {
			e.t.Fatal(err)
		}

		return r
	}

	if _, err := e.stop("queue"); err != nil {
		e.t.Fatal(err)
	}

	st, err := filestore.Open(filestore.Config{Dir: filepath.Join(e.dir, "spool"), Retry: queue.RetryPolicy{
		InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour, JitterPercent: 0,
	}})
	if err != nil {
		e.t.Fatal(err)
	}

	j, ok := st.Job(qid)
	_ = st.Close()

	e.restart("queue")

	if !ok || i >= len(j.Rcpts) {
		e.t.Fatalf("job %s not in the store", qid)
	}

	return j.Rcpts[i]
}

// Two deliver processes compete for the same queue: every recipient of
// many multi-recipient messages reaches the LMTP peer exactly once
// (M2.2 W1).
func TestTwoDeliverProcesses(t *testing.T) {
	e := start(t)

	// The second process greets with another name, so the LMTP dialogues
	// show that both took work.
	b, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	second := filepath.Join(e.dir, "deliver2.yaml")
	if err := os.WriteFile(second, []byte(strings.Replace(string(b), `smtp.ehlo_name: "mx.example.test"`, `smtp.ehlo_name: "mx2.example.test"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	e.alt = map[string]string{"deliver2": second}
	if _, err := e.stop("deliver"); err != nil {
		t.Fatal(err)
	}

	const messages, per = 24, 3

	// A backlog, submitted with deliver stopped; both deliver processes
	// then start on it at once.
	for m := range messages {
		rcpts := make([]string, per)
		for r := range rcpts {
			rcpts[r] = fmt.Sprintf("m%dr%d@example.test", m, r)
		}

		queued(t, e, rcpts, fmt.Sprintf("Subject: race %d\r\n\r\nsynthetic\r\n", m))
	}

	e.restart("deliver")
	e.run(build(t), "deliver2")

	got := map[string]int{}
	ds := e.lmtp.wait(t, messages)

	// Let a late duplicate show up.
	time.Sleep(2 * time.Second)

	ds = e.lmtp.wait(t, len(ds))

	for _, d := range ds {
		for _, r := range d.to {
			got[r]++
		}
	}

	if len(got) != messages*per {
		t.Fatalf("distinct recipients delivered: %d, want %d", len(got), messages*per)
	}

	for r, n := range got {
		if n != 1 {
			t.Fatalf("%s delivered %d times", r, n)
		}
	}

	one, two := e.greetings("LHLO mx.example.test"), e.greetings("LHLO mx2.example.test")
	if one == 0 || two == 0 {
		t.Fatalf("LMTP sessions per deliver process: %d and %d; both must take work", one, two)
	}

	e.note("ledger", fmt.Sprintf("two deliver processes (%d and %d LMTP sessions): %d recipients, each delivered once", one, two, len(got)))
}

// The queue stops answering while the relay withholds its 354, before any
// content and so before the risk marker:
// deliver's renewal fails, the attempt ends before the terminator, and
// once the queue answers again the lease expires without a risk marker
// and the recipient is delivered once (M2.2 W2a).
func TestRenewalLostBeforeRisk(t *testing.T) {
	e := startWith(t, "2s")
	stall := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.before354 = stall
	e.relay.mu.Unlock()

	qid := queued(t, e, []string{"far@relay.example.test"}, message)

	waitFor(t, "deliver at the relay's DATA", func() bool { return e.relayInData() })
	e.signal("queue", syscall.SIGSTOP)

	// Two renewal intervals: the first renewal times out and the attempt
	// ends; the relay saw no terminator.
	time.Sleep(45 * time.Second)

	e.relay.mu.Lock()
	e.relay.before354 = nil
	e.relay.mu.Unlock()
	close(stall)

	if n := e.relay.count(); n != 0 {
		t.Fatalf("relay has %d messages while the queue is stopped", n)
	}

	// The lease runs out (60 s after the last renewal) before the queue
	// answers again.
	time.Sleep(25 * time.Second)
	e.signal("queue", syscall.SIGCONT)

	e.relay.wait(t, 1)
	time.Sleep(3 * time.Second)

	if n := e.relay.count(); n != 1 {
		t.Fatalf("relay deliveries: %d", n)
	}

	if r := e.recipient(qid, 0); r.State != queue.StateRelayed || r.Attempts != 2 {
		t.Fatalf("recipient: %s after %d attempts", r.State, r.Attempts)
	}

	e.note("ledger", "renewal lost before the risk marker: no terminator, delivered once by the next attempt")
}

// The queue stops answering while the relay withholds its final reply:
// the lease expires with the risk marker, the recipient is uncertain, and
// the relay's late 250 reaches a live queue with a stale token, which
// refuses it (M2.2 W2b, exit evidence "a stale result changing a newer attempt").
func TestStaleReportAfterRisk(t *testing.T) {
	e := startWith(t, "10m")
	hold := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.hold = hold
	e.relay.mu.Unlock()

	qid := queued(t, e, []string{"far@relay.example.test"}, message)

	e.relay.wait(t, 1) // the terminator is sent, so the risk is recorded
	e.signal("queue", syscall.SIGSTOP)

	time.Sleep(70 * time.Second)
	e.signal("queue", syscall.SIGCONT)

	// Expiry runs every second once the queue answers again.
	time.Sleep(3 * time.Second)
	close(hold)

	waitFor(t, "deliver's refused report in its log", func() bool { return e.logHas("deliver", "stale") })
	time.Sleep(2 * time.Second)

	if r := e.recipient(qid, 0); r.State != queue.StateUncertain {
		t.Fatalf("recipient after the late 250: %s", r.State)
	}

	if n := e.relay.count(); n != 1 {
		t.Fatalf("relay deliveries: %d", n)
	}

	e.note("ledger", "late 250 after expiry refused as stale; recipient stays uncertain")
}

// relayInData reports a relay session that has received DATA.
func (e *env) relayInData() bool {
	e.noteMu.Lock()
	defer e.noteMu.Unlock()

	for i := len(e.notes) - 1; i >= 0; i-- {
		if strings.Contains(e.notes[i], " relay ") && strings.Contains(e.notes[i], "C: DATA") {
			return true
		}
	}

	return false
}

func (e *env) logHas(role, text string) bool {
	b, err := os.ReadFile(filepath.Join(e.dir, role+".log"))

	return err == nil && strings.Contains(string(b), text)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()

	for range 600 {
		if ok() {
			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for %s", what)
}

// greetings counts the LMTP sessions that began with line.
func (e *env) greetings(line string) int {
	e.noteMu.Lock()
	defer e.noteMu.Unlock()

	n := 0

	for _, l := range e.notes {
		if strings.Contains(l, " lmtp ") && strings.HasSuffix(l, line) {
			n++
		}
	}

	return n
}
