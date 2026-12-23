package filestore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
)

var start = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

var policy = queue.RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, MaxAttempts: 3, MaxAge: 120 * time.Hour}

type fixture struct {
	t   *testing.T
	dir string
	clk *clock.Manual
	s   *Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	f := &fixture{t: t, dir: t.TempDir(), clk: clock.NewManual(start)}
	f.open(nil)

	return f
}

func (f *fixture) config(sync func(*os.File) error) Config {
	return Config{Dir: f.dir, Clock: f.clk, Retry: policy, Rand: func() float64 { return 0 }, Sync: sync, MaxMessages: 100, MaxBytes: 1 << 20}
}

func (f *fixture) open(sync func(*os.File) error) {
	f.t.Helper()

	s, err := Open(f.config(sync))
	if err != nil {
		f.t.Fatal(err)
	}

	f.s = s
}

func (f *fixture) reopen() {
	f.t.Helper()

	if err := f.s.Close(); err != nil {
		f.t.Fatal(err)
	}

	f.open(nil)
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))

	return hex.EncodeToString(h[:])
}

func env(n int) queue.Envelope {
	e := queue.Envelope{From: "a@x.test"}

	for i := range n {
		addr := strings.Repeat("r", i+1) + "@y.test"
		e.Recipients = append(e.Recipients, queue.Recipient{Original: addr, Effective: addr, Route: "mailbox"})
	}

	return e
}

// accept prepares, writes and publishes one message.
func (f *fixture) accept(content string, n int) (queue.AcceptanceID, queue.QueueID) {
	f.t.Helper()

	acc := queue.NewAcceptanceID()
	if _, err := f.s.Prepare(acc, f.clk.Now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	if _, _, err := f.s.WriteContent(acc, strings.NewReader(content)); err != nil {
		f.t.Fatal(err)
	}

	qid, err := f.s.Publish(acc, env(n), int64(len(content)), sum(content), policy)
	if err != nil {
		f.t.Fatal(err)
	}

	return acc, qid
}

func TestPublishContract(t *testing.T) {
	f := newFixture(t)
	acc, qid := f.accept("hello\r\n", 2)

	if st, q, err := f.s.Clarify(acc, sum("hello\r\n")); err != nil || st != queue.ClarifyReleased || q != qid {
		t.Fatalf("%v %v %v", st, q, err)
	}

	// Idempotent with the same data, a conflict with different data.
	if q, err := f.s.Publish(acc, env(2), 7, sum("hello\r\n"), policy); err != nil || q != qid {
		t.Fatalf("repeat: %v %v", q, err)
	}

	if _, err := f.s.Publish(acc, env(3), 7, sum("hello\r\n"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("other envelope: %v", err)
	}

	if _, err := f.s.Publish(acc, env(2), 7, sum("other!\r\n"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("other checksum: %v", err)
	}

	if _, _, err := f.s.Clarify(acc, sum("x")); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("clarify checksum: %v", err)
	}

	if err := f.s.Abort(acc, start); !errors.Is(err, queue.ErrReleased) {
		t.Fatalf("abort after publish: %v", err)
	}

	if b, _ := os.ReadFile(filepath.Join(f.dir, "content", string(qid))); string(b) != "hello\r\n" {
		t.Fatalf("content %q", b)
	}
}

// One local publication per acceptance ID, also across a restart: a
// repeated Publish returns the same queue ID and adds no job.
func TestOnePublicationPerAcceptance(t *testing.T) {
	f := newFixture(t)
	acc, qid := f.accept("hello\r\n", 2)

	f.reopen()

	if q, err := f.s.Publish(acc, env(2), 7, sum("hello\r\n"), policy); err != nil || q != qid {
		t.Fatalf("repeat after restart: %v %v", q, err)
	}

	if _, err := f.s.Publish(acc, env(2), 7, sum("other!\r\n"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("other checksum after restart: %v", err)
	}

	if n := len(f.s.st.Jobs); n != 1 {
		t.Fatalf("jobs %d, want 1", n)
	}

	if entries, _ := os.ReadDir(filepath.Join(f.dir, "content")); len(entries) != 1 {
		t.Fatalf("content files %d, want 1", len(entries))
	}
}

func TestPublishRefusals(t *testing.T) {
	f := newFixture(t)

	unknown := queue.NewAcceptanceID()
	if _, err := f.s.Publish(unknown, env(1), 1, sum("x"), policy); !errors.Is(err, queue.ErrUnknownAcceptance) {
		t.Fatalf("unknown: %v", err)
	}

	if st, _, _ := f.s.Clarify(unknown, ""); st != queue.ClarifyUnknown {
		t.Fatalf("clarify unknown: %v", st)
	}

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))

	if _, err := f.s.Publish(acc, env(1), 1, sum("x"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("without content: %v", err)
	}

	_, _, _ = f.s.WriteContent(acc, strings.NewReader("abc"))

	if _, err := f.s.Publish(acc, env(1), 3, sum("abd"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("caller checksum differs from stored content: %v", err)
	}

	if _, err := f.s.Publish(acc, env(1), 4, sum("abc"), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("length differs: %v", err)
	}

	if err := f.s.Abort(acc, start); err != nil {
		t.Fatal(err)
	}

	if _, err := f.s.Publish(acc, env(1), 3, sum("abc"), policy); !errors.Is(err, queue.ErrAborted) {
		t.Fatalf("publish after abort: %v", err)
	}

	if _, err := f.s.Prepare(acc, start.Add(time.Hour)); !errors.Is(err, queue.ErrAborted) {
		t.Fatalf("prepare after abort: %v", err)
	}

	if ents, _ := os.ReadDir(filepath.Join(f.dir, "content")); len(ents) != 0 {
		t.Fatalf("content left after abort: %v", ents)
	}

	// An abort for an unknown ID locks it.
	other := queue.NewAcceptanceID()
	if err := f.s.Abort(other, start); err != nil {
		t.Fatal(err)
	}

	if _, err := f.s.Prepare(other, start.Add(time.Hour)); !errors.Is(err, queue.ErrAborted) {
		t.Fatalf("prepare of a locked ID: %v", err)
	}

	if _, err := f.s.Prepare("not-an-id", start); !errors.Is(err, queue.ErrUnknownAcceptance) {
		t.Fatalf("invalid ID: %v", err)
	}
}

func TestRestartAndLock(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("x\r\n", 1)

	if _, err := Open(f.config(nil)); !errors.Is(err, queue.ErrLocked) {
		t.Fatalf("second writer: %v", err)
	}

	f.reopen()

	if j, ok := f.s.Job(qid); !ok || j.Rcpts[0].State != queue.StateReady {
		t.Fatalf("after restart: %+v %v", j, ok)
	}
}

func TestQuotas(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	cfg := f.config(nil)
	cfg.MaxMessages, cfg.MaxBytes = 1, 10

	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	a := queue.NewAcceptanceID()
	if _, err := s.Prepare(a, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Prepare(queue.NewAcceptanceID(), start.Add(time.Hour)); !errors.Is(err, queue.ErrFull) {
		t.Fatalf("message quota: %v", err)
	}

	if _, _, err := s.WriteContent(a, strings.NewReader("01234567890")); !errors.Is(err, queue.ErrFull) {
		t.Fatalf("byte quota: %v", err)
	}

	if _, _, err := s.WriteContent(a, strings.NewReader("0123456789")); err != nil {
		t.Fatalf("at the byte quota: %v", err)
	}
}

func TestSweep(t *testing.T) {
	f := newFixture(t)
	acc := queue.NewAcceptanceID()

	qid, _ := f.s.Prepare(acc, start.Add(time.Minute))
	_, _, _ = f.s.WriteContent(acc, strings.NewReader("x"))

	f.clk.Advance(2 * time.Minute)

	if err := f.s.Sweep(); err != nil {
		t.Fatal(err)
	}

	if st, _, _ := f.s.Clarify(acc, ""); st != queue.ClarifyAborted {
		t.Fatalf("state %v", st)
	}

	if _, err := os.Stat(filepath.Join(f.dir, "content", string(qid)+".part")); !os.IsNotExist(err) {
		t.Fatal("part left")
	}

	// The record is forgotten after the grace period.
	f.clk.Advance(queue.OrphanGrace)

	_ = f.s.Sweep()

	if st, _, _ := f.s.Clarify(acc, ""); st != queue.ClarifyUnknown {
		t.Fatalf("after grace %v", st)
	}
}

func TestDeliveryLifecycle(t *testing.T) {
	f := newFixture(t)
	l, qid := firstAttempt(t, f)

	f.reopen()
	expireUncertain(t, f, l, qid)

	cs := f.s.Candidates(10)
	if len(cs) != 1 || !cs[0].Retry || len(cs[0].Rcpts) != 1 || cs[0].Rcpts[0] != 1 {
		t.Fatalf("retry candidates %+v", cs)
	}

	l2, _ := f.s.Lease(cs[0])
	if err := f.s.Report(queue.Token(l2.Token), []queue.Result{{Recipient: 1, Outcome: queue.OutcomeRelayed}}); err != nil {
		t.Fatal(err)
	}

	j, _ := f.s.Job(qid)
	if !j.ContentReleased || j.Rcpts[1].Attempts != 2 {
		t.Fatalf("final %+v", j)
	}

	// Marked, counted and kept until Reclaim deletes it (M2.5).
	if b, _ := f.s.Deletion(); b != j.Len {
		t.Fatalf("pending deletion %d, want %d", b, j.Len)
	}

	if more, err := f.s.Reclaim(); err != nil || more {
		t.Fatalf("reclaim: %v %v", more, err)
	}

	if _, err := os.Stat(filepath.Join(f.dir, "content", string(qid))); !os.IsNotExist(err) {
		t.Fatal("content kept after all recipients completed")
	}

	if b, at := f.s.Deletion(); b != 0 || !at.IsZero() {
		t.Fatalf("backlog after reclaim: %d %v", b, at)
	}
}

// firstAttempt leases both recipients, reads the content, renews, marks the
// handoff risk and reports recipient 0 delivered.
func firstAttempt(t *testing.T, f *fixture) (Lease, queue.QueueID) {
	t.Helper()

	_, qid := f.accept("body\r\n", 2)

	cs := f.s.Candidates(10)
	if len(cs) != 1 || len(cs[0].Rcpts) != 2 || cs[0].Retry {
		t.Fatalf("candidates %+v", cs)
	}

	l, err := f.s.Lease(cs[0])
	if err != nil || f.s.Cursor() != 1 {
		t.Fatalf("%v cursor %d", err, f.s.Cursor())
	}

	if _, err := f.s.Lease(cs[0]); !errors.Is(err, queue.ErrNotDue) {
		t.Fatalf("double lease: %v", err)
	}

	rc, n, _, err := f.s.OpenContent(queue.Token(l.Token))
	if err != nil || n != 6 {
		t.Fatal(err)
	}

	b, _ := io.ReadAll(rc)
	_ = rc.Close()

	if string(b) != "body\r\n" {
		t.Fatalf("content %q", b)
	}

	f.clk.Advance(50 * time.Second)

	if d, err := f.s.Renew(queue.Token(l.Token)); err != nil || d != f.clk.Now().Add(queue.LeaseDuration) {
		t.Fatalf("renew %v %v", d, err)
	}

	if err := f.s.MarkRisk(queue.Token(l.Token), []int{0, 1}); err != nil {
		t.Fatal(err)
	}

	// Recipient 0 is delivered; 1 has no result yet. A restart keeps both.
	if err := f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250}}); err != nil {
		t.Fatal(err)
	}

	return l, qid
}

// expireUncertain checks the restarted state and lets the lease expire
// with the handoff possible: uncertain, retried later, never immediately.
func expireUncertain(t *testing.T, f *fixture, l Lease, qid queue.QueueID) {
	t.Helper()

	j, _ := f.s.Job(qid)
	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateActive || !j.Rcpts[1].Risk || f.s.Cursor() != 1 {
		t.Fatalf("after restart %+v cursor %d", j.Rcpts, f.s.Cursor())
	}

	f.clk.Advance(2 * time.Minute)

	if err := f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 1, Outcome: queue.OutcomeDelivered}}); !errors.Is(err, queue.ErrStaleToken) {
		t.Fatalf("late result: %v", err)
	}

	if err := f.s.Expire(); err != nil {
		t.Fatal(err)
	}

	j, _ = f.s.Job(qid)
	if j.Rcpts[1].State != queue.StateUncertain || j.Rcpts[1].Due != f.clk.Now().Add(5*time.Minute) {
		t.Fatalf("expired %+v", j.Rcpts[1])
	}

	if cs := f.s.Candidates(10); len(cs) != 0 {
		t.Fatalf("retried immediately: %+v", cs)
	}

	f.clk.Advance(5 * time.Minute)
}

func TestExpiryWithoutRiskAndExhaustion(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("x\r\n", 1)

	for attempt := 1; attempt <= 3; attempt++ {
		cs := f.s.Candidates(1)
		if len(cs) != 1 {
			t.Fatalf("attempt %d: no candidate", attempt)
		}

		if _, err := f.s.Lease(cs[0]); err != nil {
			t.Fatal(err)
		}

		f.clk.Advance(queue.LeaseDuration + time.Second)

		if err := f.s.Expire(); err != nil {
			t.Fatal(err)
		}

		j, _ := f.s.Job(qid)
		if attempt < 3 && (j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != "lease_expired") {
			t.Fatalf("attempt %d: %+v", attempt, j.Rcpts[0])
		}

		f.clk.Advance(4 * time.Hour)
	}

	// Three attempts exhaust MaxAttempts: failed with a pending report, and
	// the content stays until the report exists.
	j, _ := f.s.Job(qid)
	if j.Rcpts[0].State != queue.StateFailed || !j.Rcpts[0].ReportPending || j.ContentReleased {
		t.Fatalf("exhausted %+v", j)
	}
}

func TestStaleTokens(t *testing.T) {
	f := newFixture(t)
	_, _ = f.accept("x\r\n", 2)

	cs := f.s.Candidates(1)
	l, _ := f.s.Lease(Candidate{QID: cs[0].QID, Rcpts: []int{0}})

	bad := []func() error{
		func() error { _, err := f.s.Renew("0123456789abcdef0123456789abcdef"); return err },
		func() error { return f.s.MarkRisk(queue.Token(l.Token), []int{1}) },
		func() error {
			return f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 1, Outcome: queue.OutcomeDelivered}})
		},
		func() error {
			return f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}, {Recipient: 0, Outcome: queue.OutcomeFailed}})
		},
	}

	for i, fn := range bad {
		if err := fn(); !errors.Is(err, queue.ErrStaleToken) {
			t.Fatalf("%d: %v", i, err)
		}
	}
}

func TestFsyncFailureStopsTheStore(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	fail := false

	f.open(func(file *os.File) error {
		if fail {
			return errors.New("injected EIO")
		}

		return file.Sync()
	})

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))
	_, _, _ = f.s.WriteContent(acc, strings.NewReader("x"))

	fail = true

	if _, err := f.s.Publish(acc, env(1), 1, sum("x"), policy); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("publish: %v", err)
	}

	fail = false

	if _, err := f.s.Prepare(queue.NewAcceptanceID(), start.Add(time.Hour)); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("store must stay failed: %v", err)
	}

	if _, _, err := f.s.Clarify(acc, ""); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("clarify must not answer from memory: %v", err)
	}

	// Recovery decides from the journal.
	_ = f.s.lock.Close()
	f.open(nil)

	if st, _, err := f.s.Clarify(acc, ""); err != nil || (st != queue.ClarifyPrepared && st != queue.ClarifyReleased) {
		t.Fatalf("after recovery %v %v", st, err)
	}
}

// copyDir copies a store directory as a crash would leave it.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()

	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)

		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}

		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}

		return os.WriteFile(target, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCrashAtEveryJournalOffset(t *testing.T) {
	f := newFixture(t)
	acc1, _ := f.accept("first\r\n", 2)

	acc2 := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc2, start.Add(time.Hour))
	_, _, _ = f.s.WriteContent(acc2, strings.NewReader("second\r\n"))
	_, _ = f.s.Publish(acc2, env(2), 8, sum("second\r\n"), policy) // two recipients: one result never releases the content, which the copy would lack

	cs := f.s.Candidates(10)
	l, _ := f.s.Lease(cs[0])
	_ = f.s.MarkRisk(queue.Token(l.Token), l.Rcpts)
	_ = f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: l.Rcpts[0], Outcome: queue.OutcomeDelivered}})

	seqs, _ := segments(filepath.Join(f.dir, dirJournal))
	segPath := filepath.Join(f.dir, dirJournal, segmentName(seqs[len(seqs)-1]))

	full, _ := os.ReadFile(segPath)
	if len(full) == 0 {
		t.Fatal("empty journal")
	}

	for cut := 0; cut <= len(full); cut++ {
		dir := filepath.Join(t.TempDir(), "q")
		copyDir(t, f.dir, dir)

		if err := os.WriteFile(filepath.Join(dir, dirJournal, segmentName(seqs[len(seqs)-1])), full[:cut], 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := f.config(nil)
		cfg.Dir = dir

		s, err := Open(cfg)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}

		// Invariants: a released acceptance has its job and its complete
		// content; no content exists without a job.
		for _, acc := range []queue.AcceptanceID{acc1, acc2} {
			st, qid, _ := s.Clarify(acc, "")
			if st != queue.ClarifyReleased {
				continue
			}

			j, ok := s.Job(qid)
			if !ok {
				t.Fatalf("cut %d: released without job", cut)
			}

			if fi, err := os.Stat(filepath.Join(dir, dirContent, string(qid))); !j.ContentReleased && (err != nil || fi.Size() != j.Len) {
				t.Fatalf("cut %d: content %v", cut, err)
			}
		}

		_ = s.Close()
	}
}

func TestCorruptionIsNotATornTail(t *testing.T) {
	f := newFixture(t)
	_, _ = f.accept("x\r\n", 1)
	_, _ = f.accept("y\r\n", 1)

	seqs, _ := segments(filepath.Join(f.dir, dirJournal))
	path := filepath.Join(f.dir, dirJournal, segmentName(seqs[len(seqs)-1]))

	b, _ := os.ReadFile(path)
	b[recordHeader+2] ^= 0xff // inside the first record's payload

	dir := filepath.Join(t.TempDir(), "q")
	copyDir(t, f.dir, dir)

	if err := os.WriteFile(filepath.Join(dir, dirJournal, segmentName(seqs[len(seqs)-1])), b, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := f.config(nil)
	cfg.Dir = dir

	if _, err := Open(cfg); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("%v", err)
	}
}

func TestCheckpointRotation(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	cfg := f.config(nil)
	cfg.SegmentBytes = 512

	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	f.s = s

	var qids []queue.QueueID

	for range 10 {
		_, q := f.accept("m\r\n", 1)
		qids = append(qids, q)
	}

	seqs, _ := segments(filepath.Join(f.dir, dirJournal))
	if len(seqs) != 1 {
		t.Fatalf("old segments kept: %v", seqs)
	}

	_ = f.s.lock.Close() // crash: no final checkpoint

	f.open(nil)

	for _, q := range qids {
		if _, ok := f.s.Job(q); !ok {
			t.Fatalf("job %s lost", q)
		}
	}
}

// TestLegacyRouteBinding: a checkpoint from an
// older build binds its attempted recipients once at recovery; a
// recipient never attempted stays unbound, and state written by this
// build keeps the lost-lease rule.
func TestLegacyRouteBinding(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("hello\r\n", 2)

	l, err := f.s.Lease(Candidate{QID: qid, Route: "mailbox", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: "connect.refused"}}); err != nil {
		t.Fatal(err)
	}

	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}

	// Rewrite the checkpoint as an older build wrote it: no marker, no
	// binding.
	path := filepath.Join(f.dir, checkpoint)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var snap map[string]any
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatal(err)
	}

	st := snap["state"].(map[string]any)
	delete(st, "routes")

	for _, r := range st["jobs"].(map[string]any)[string(qid)].(map[string]any)["rcpts"].([]any) {
		delete(r.(map[string]any), "selected")
	}

	if b, err = json.Marshal(snap); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	f.open(nil)

	j, ok := f.s.Job(qid)
	if !ok || !j.Rcpts[0].Selected || j.Rcpts[1].Selected {
		t.Fatalf("legacy binding: %+v", j.Rcpts)
	}
}

// TestLegacyReportObligation: an obligation an
// older build recorded for a recipient whose paths all ask for no
// failure report is dropped at recovery, and the content it kept is
// released.
func TestLegacyReportObligation(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("hello\r\n", 1)

	l, err := f.s.Lease(Candidate{QID: qid, Route: "mailbox", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Reason: "smtp.rcpt"}}); err != nil {
		t.Fatal(err)
	}

	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}

	// Rewrite the checkpoint: the recipient's only path said NOTIFY=NEVER,
	// yet the obligation is recorded, as the build before WP-2 did.
	path := filepath.Join(f.dir, checkpoint)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var snap map[string]any
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatal(err)
	}

	job := snap["state"].(map[string]any)["jobs"].(map[string]any)[string(qid)].(map[string]any)
	rc := job["env"].(map[string]any)["recipients"].([]any)[0].(map[string]any)
	rc["via"] = []any{map[string]any{"origin": 0, "address": rc["original"], "notify": "NEVER"}}

	if r := job["rcpts"].([]any)[0].(map[string]any); r["report_pending"] != true {
		t.Fatalf("no obligation to start from: %v", r)
	}

	if b, err = json.Marshal(snap); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	f.open(nil)

	j, ok := f.s.Job(qid)
	if !ok || j.Rcpts[0].ReportPending || !j.ContentReleased {
		t.Fatalf("after recovery: %+v released %v", j.Rcpts, j.ContentReleased)
	}
}

// TestReservedSpace (M15.1): below queue.reserve_bytes nothing new is prepared,
// reports excepted; space that cannot be read counts as none.
func TestReservedSpace(t *testing.T) {
	free, ferr := int64(100), error(nil)

	s, err := Open(Config{Dir: t.TempDir(), Retry: policy, Tuning: queue.Tuning{ReserveBytes: 100}, FreeBytes: func(string) (int64, error) { return free, ferr }})
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = s.Close() }()

	prepare := func() error {
		_, err := s.Prepare(queue.NewAcceptanceID(), time.Now().Add(time.Hour))

		return err
	}

	if err := prepare(); err != nil {
		t.Errorf("enough space: %v", err)
	}

	free = 99

	if err := prepare(); !errors.Is(err, queue.ErrFull) {
		t.Errorf("short of space: %v", err)
	}

	if _, err := s.PrepareReport(queue.NewAcceptanceID(), time.Now().Add(time.Hour)); err != nil {
		t.Errorf("a report: %v", err)
	}

	free, ferr = 1000, errors.New("no statfs")

	if err := prepare(); !errors.Is(err, queue.ErrFull) {
		t.Errorf("unreadable: %v", err)
	}
}
