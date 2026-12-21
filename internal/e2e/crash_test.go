//go:build e2e && unix

package e2e

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// outcome is the client's record of one offered message.
type outcome struct {
	id    string // the unique Message-ID local part and recipient
	code  int    // reply to the end of DATA; 0 without a reply
	qid   string // queue ID from a 250
	early bool   // refused before DATA
}

// ledger is the independent client ledger of a crash run.
type ledger struct {
	mu   sync.Mutex
	sent []outcome
}

func (l *ledger) add(o outcome) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.sent = append(l.sent, o)
}

// hit counts the submissions a crash refused or cut.
func (l *ledger) hit() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	n := 0

	for _, o := range l.sent {
		if o.early || o.code != 250 {
			n++
		}
	}

	return n
}

// offer sends one message on a fresh connection and records the result
// without failing the test: during a crash any reply, or none, is
// expected.
func offer(addr, id string) outcome {
	o := outcome{id: id}

	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		o.early = true

		return o
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)

	reply := func() (int, string) {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return 0, ""
			}

			if len(line) >= 4 && line[3] == '-' {
				continue
			}

			var code int

			_, _ = fmt.Sscanf(line, "%d", &code)

			return code, strings.TrimRight(line, "\r\n")
		}
	}
	cmd := func(s string) (int, string) {
		if _, err := c.Write([]byte(s + "\r\n")); err != nil {
			return 0, ""
		}

		return reply()
	}

	if code, _ := reply(); code != 220 {
		o.early = true

		return o
	}

	for _, s := range []string{"EHLO load.example.test", "MAIL FROM:<load@example.org>", "RCPT TO:<" + id + "@example.test>"} {
		if code, _ := cmd(s); code != 250 {
			o.early = true

			return o
		}
	}

	if code, _ := cmd("DATA"); code != 354 {
		o.early = true

		return o
	}

	code, line := cmd(fmt.Sprintf("Message-ID: <%s@load.example.test>\r\nSubject: load\r\n\r\nsynthetic load\r\n.", id))
	o.code = code

	if code == 250 {
		o.qid = strings.TrimPrefix(line, "250 2.0.0 Queued as ")
	}

	return o
}

// load offers messages from workers clients until stop is closed.
func load(addr, run string, workers int, stop <-chan struct{}, l *ledger) *sync.WaitGroup {
	var (
		wg sync.WaitGroup
		n  atomic.Int64
	)

	for w := range workers {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}

				l.add(offer(addr, fmt.Sprintf("%s-w%d-%d", run, w, n.Add(1))))

				// A bounded rate keeps delivery and the run short.
				time.Sleep(20 * time.Millisecond)
			}
		})
	}

	return &wg
}

var messageID = regexp.MustCompile(`Message-ID: <([^@>]+)@load\.example\.test>`)

// crash ends the store's work abruptly: the queue process for the file
// store; for PostgreSQL a backend killed with SIGKILL, after which the
// postmaster ends every session and runs crash recovery from the WAL. The
// queue then fails and is restarted until it serves again.
func (e *env) crash(t *testing.T) time.Duration {
	t.Helper()

	begin := time.Now()

	if e.store.pg == nil {
		e.kill("queue")
		e.restart("queue")

		return time.Since(begin)
	}

	c := e.store.conn(t, context.Background())

	var pid int
	if err := c.QueryRow(context.Background(), "SELECT pid FROM pg_stat_activity WHERE application_name = 'switchpost-queue' LIMIT 1").Scan(&pid); err != nil {
		t.Fatalf("queue backend: %v", err)
	}

	// COPY TO PROGRAM runs as the server's operating system user, on the
	// test's own superuser connection; the store connects as configured.
	_, _ = c.Exec(context.Background(), fmt.Sprintf("COPY (SELECT 1) TO PROGRAM 'kill -9 %d'", pid))
	_ = c.Close(context.Background())

	e.note("ledger", fmt.Sprintf("SIGKILL to a queue database backend (pid %d): crash recovery", pid))
	e.died("queue")

	// The server refuses connections while it recovers; the queue starts
	// once it accepts them again.
	waitFor(t, "the database after crash recovery", func() bool { return e.store.ready() })
	e.restart("queue")

	return time.Since(begin)
}

// stored returns the queue IDs of the jobs that hold content: with
// deliver stopped, every job.
func (e *env) stored() map[string]bool {
	out := map[string]bool{}

	for _, name := range e.spool() {
		if !strings.HasSuffix(name, ".part") {
			out[name] = true
		}
	}

	return out
}

// TestCrashRecoveryUnderLoad crashes the store under concurrent load and
// compares the client's ledger with the store and the LMTP peer (M2.2
// W4; the "failover" of the local durability profile is crash recovery in
// place, a recorded deviation). Phase 1 crashes with deliver stopped and
// checks every acknowledged message has a job; phase 2 crashes with
// deliver running and checks that every acknowledged message is delivered
// once, nothing refused is delivered and nothing is delivered twice.
//
// It cannot show durability across power loss: a killed process leaves
// the operating system's page cache intact, so this exercises WAL and
// journal recovery, not fsync.
func TestCrashRecoveryUnderLoad(t *testing.T) {
	e := startWith(t, "10m")

	// Phase 1: deliver stopped.
	e.kill("deliver")

	var one ledger

	stop := make(chan struct{})
	wg := load(e.smtp, "p1", 6, stop, &one)

	// The file store recovers in about 100 ms, so one crash may meet no
	// submission in flight; crash again, up to five times, until one was
	// refused or cut.
	var (
		took    time.Duration
		crashes int
	)

	for crashes < 5 && one.hit() == 0 {
		time.Sleep(2 * time.Second)

		took = e.crash(t)
		crashes++

		time.Sleep(time.Second)
	}

	time.Sleep(time.Second)
	close(stop)
	wg.Wait()

	jobs := e.stored()
	cut := checkStored(t, one.sent, jobs)

	t.Logf("phase 1: %d crashes, %d offered, %d acknowledged, %d without a reply, recovery %s",
		crashes, len(one.sent), acknowledged(one.sent), cut, took.Round(100*time.Millisecond))

	// Phase 2: deliver running during the crash.
	e.restart("deliver")

	if n := settle(e, acknowledged(one.sent)); n < acknowledged(one.sent) {
		for _, o := range one.sent {
			if o.code == 250 && deliveries(e, o.id) == 0 {
				r := e.recipient(queue.QueueID(o.qid), 0)
				t.Fatalf("phase 1 deliveries stalled at %d of %d acknowledged; %s is %s after %d attempts",
					n, acknowledged(one.sent), o.id, r.State, r.Attempts)
			}
		}
	}

	var two ledger

	stop = make(chan struct{})
	wg = load(e.smtp, "p2", 6, stop, &two)

	time.Sleep(2 * time.Second)

	// Self-test: deliver was delivering phase 2
	// messages when the store crashed, and went on after recovery.
	before := e.lmtp.count()
	took = e.crash(t)

	time.Sleep(2 * time.Second)
	close(stop)
	wg.Wait()

	all := append(append([]outcome(nil), one.sent...), two.sent...)
	waiting := checkDelivered(t, e, all)

	// Phase 1 left len(jobs) jobs, acknowledged or not.
	if before <= len(jobs) || e.lmtp.count() <= before {
		t.Fatalf("deliveries: %d jobs after phase 1, %d at the crash, %d at the end; the crash did not hit running deliveries",
			len(jobs), before, e.lmtp.count())
	}

	t.Logf("phase 2: %d offered, %d acknowledged, %d waiting for their retry after a cut attempt, recovery %s",
		len(two.sent), acknowledged(two.sent), waiting, took.Round(100*time.Millisecond))
	e.note("ledger", fmt.Sprintf("crash recovery under load: phase 1 %d refused, %d without a reply; phase 2 %d waiting after a cut attempt; %d offered, %d acknowledged, none lost, none delivered twice",
		refused(one.sent), cut, waiting, len(all), acknowledged(all)))

	if e.store.pg != nil {
		checkCounters(t, e)
	}
}

func acknowledged(os []outcome) int {
	n := 0

	for _, o := range os {
		if o.code == 250 {
			n++
		}
	}

	return n
}

// checkStored: every 250 has a job; the jobs without a 250 are at most
// the messages that got no reply. It returns that number and fails the
// run if the crash cut nothing in flight.
func checkStored(t *testing.T, sent []outcome, jobs map[string]bool) int {
	t.Helper()

	cut, acked := 0, map[string]bool{}

	for _, o := range sent {
		switch {
		case o.code == 250:
			acked[o.qid] = true

			if !jobs[o.qid] {
				t.Fatalf("acknowledged message %s (%s) has no job after recovery", o.id, o.qid)
			}
		case o.code == 0 && !o.early:
			cut++
		}
	}

	extra := 0

	for q := range jobs {
		if !acked[q] {
			extra++
		}
	}

	if extra > cut {
		t.Fatalf("%d jobs without a 250, but only %d messages without a reply", extra, cut)
	}

	if refused(sent)+cut == 0 {
		t.Fatal("the crash neither refused nor cut a message in flight: the run proves nothing")
	}

	return cut
}

func refused(sent []outcome) int {
	n := 0

	for _, o := range sent {
		if o.code >= 400 || o.early {
			n++
		}
	}

	return n
}

// checkDelivered: a message refused with a reply never reaches the peer,
// none reaches it twice, and every acknowledged message either reached it
// once or is still in the store with a recipient waiting for its retry
// after an attempt cut by the crash (checkWaiting). Retries are ten minutes away, so a second delivery in the
// window would be a blind replay.
func checkDelivered(t *testing.T, e *env, sent []outcome) (waiting int) {
	t.Helper()

	settle(e, acknowledged(sent))

	time.Sleep(3 * time.Second)

	seen := map[string]int{}

	e.lmtp.mu.Lock()
	for _, d := range e.lmtp.messages {
		if m := messageID.FindStringSubmatch(d.data); m != nil {
			seen[m[1]]++
		}
	}
	e.lmtp.mu.Unlock()

	for _, o := range sent {
		n := seen[o.id]

		switch {
		case n > 1:
			t.Fatalf("%s delivered %d times", o.id, n)
		case (o.code >= 400 || o.early) && n != 0:
			t.Fatalf("%s refused (%d) but delivered", o.id, o.code)
		case o.code == 250 && n == 0:
			checkWaiting(t, e, o)

			waiting++
		}
	}

	return waiting
}

// settle waits until the peer has want messages or its count stops
// growing for 20 seconds, and returns the count. Progress, not a fixed
// deadline, bounds the wait, so a slow runner does not fail the run.
func settle(e *env, want int) int {
	last, since := e.lmtp.count(), time.Now()

	for last < want && time.Since(since) < 20*time.Second {
		time.Sleep(250 * time.Millisecond)

		if n := e.lmtp.count(); n != last {
			last, since = n, time.Now()
		}
	}

	return last
}

// checkWaiting: an acknowledged message the peer did not get is still in
// the store with a recipient after a cut attempt: deferred, or uncertain
// after its risk marker. An active recipient holds a lease nobody reports
// on: the crash ate the reply to the lease, or broke the attempt's queue
// connection before any content. Its lease must then run out to deferred
// or uncertain, and the message must still not reach the peer: the next
// retry is ten minutes away.
func checkWaiting(t *testing.T, e *env, o outcome) {
	t.Helper()

	r := e.recipient(queue.QueueID(o.qid), 0)

	for deadline := time.Now().Add(queue.LeaseDuration + 30*time.Second); r.State == queue.StateActive && time.Now().Before(deadline); {
		time.Sleep(5 * time.Second)

		r = e.recipient(queue.QueueID(o.qid), 0)
	}

	if (r.State == queue.StateDeferred || r.State == queue.StateUncertain) && r.Attempts >= 1 && deliveries(e, o.id) == 0 {
		return
	}

	e.dumpLogs()
	t.Fatalf("acknowledged %s (%s) neither delivered nor waiting: %s after %d attempts, %d deliveries", o.id, o.qid, r.State, r.Attempts, deliveries(e, o.id))
}

// deliveries counts the peer's copies of one message.
func deliveries(e *env, id string) int {
	e.lmtp.mu.Lock()
	defer e.lmtp.mu.Unlock()

	n := 0

	for _, d := range e.lmtp.messages {
		if m := messageID.FindStringSubmatch(d.data); m != nil && m[1] == id {
			n++
		}
	}

	return n
}

// checkCounters compares the running counters with a recount of the rows.
func checkCounters(t *testing.T, e *env) {
	t.Helper()

	if !countersMatch(t, e) {
		t.Fatal("counters differ from the rows after recovery")
	}
}

// countersMatch compares the namespace's counters with a recount of its
// rows; marked content counts in the bytes until its blocks are deleted.
func countersMatch(t *testing.T, e *env) bool {
	t.Helper()

	c := e.store.conn(t, context.Background())
	defer c.Close(context.Background())

	var ok bool
	if err := c.QueryRow(context.Background(), `SELECT c.messages = (SELECT count(*) FROM sp_acceptance WHERE namespace = $1 AND state = 'prepared')
			+ (SELECT count(*) FROM sp_job WHERE namespace = $1 AND NOT content_released)
		AND c.bytes = (SELECT coalesce(sum(len), 0) FROM sp_job WHERE namespace = $1 AND NOT content_released)
			+ (SELECT coalesce(sum(b.len), 0) FROM sp_block b JOIN sp_deletion d
				ON d.namespace = b.namespace AND d.qid = b.qid AND d.kind = 'content' WHERE b.namespace = $1)
		AND (SELECT coalesce(sum(pending), 0) FROM sp_deletion WHERE namespace = $1) = (SELECT coalesce(sum(b.len), 0)
			FROM sp_block b JOIN sp_deletion d ON d.namespace = b.namespace AND d.qid = b.qid WHERE b.namespace = $1)
		FROM sp_counter c WHERE c.namespace = $1`, e.store.pg.namespace).Scan(&ok); err != nil {
		t.Logf("counter recount: %v", err)

		return false
	}

	return ok
}
