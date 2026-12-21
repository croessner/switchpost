package filestore

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Byte quota counts content of prepared acceptances too (review M1).
func TestQuotaAcrossPreparedAcceptances(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	cfg := f.config(nil)
	cfg.MaxBytes = 100

	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var accs []queue.AcceptanceID

	for i := range 3 {
		acc := queue.NewAcceptanceID()
		_, _ = s.Prepare(acc, start.Add(time.Hour))
		accs = append(accs, acc)

		_, _, err := s.WriteContent(acc, strings.NewReader(strings.Repeat("x", 45)))
		if i < 2 && err != nil {
			t.Fatalf("write %d: %v", i, err)
		}

		if i == 2 && !errors.Is(err, queue.ErrFull) {
			t.Fatalf("third write over the quota: %v", err)
		}
	}

	// Aborting returns the reservation; publishing moves it to the jobs.
	if err := s.Abort(accs[0], start); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.WriteContent(accs[2], strings.NewReader(strings.Repeat("x", 45))); err != nil {
		t.Fatalf("after abort: %v", err)
	}

	if _, err := s.Publish(accs[1], env(1), 45, sum(strings.Repeat("x", 45)), policy); err != nil {
		t.Fatal(err)
	}

	if s.st.Bytes+s.reserved != 90 {
		t.Fatalf("bytes %d reserved %d", s.st.Bytes, s.reserved)
	}
}

// No attempt starts after the lifetime; open recipients expire at its end
// (review M2).
func TestNoAttemptAfterLifetime(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("x\r\n", 2)

	f.clk.Advance(policy.MaxAge - time.Minute)

	cs := f.s.Candidates(10)
	if len(cs) != 1 {
		t.Fatal("due before the end of the lifetime")
	}

	l, err := f.s.Lease(cs[0])
	if err != nil || l.FixedEnd != start.Add(policy.MaxAge) {
		t.Fatalf("fixed end %v %v", l.FixedEnd, err)
	}

	_ = f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDeferred}})

	j, _ := f.s.Job(qid)
	if j.Rcpts[0].State != queue.StateDeferred || !j.Rcpts[0].Due.Equal(start.Add(policy.MaxAge)) {
		t.Fatalf("next attempt not capped at the lifetime: %+v", j.Rcpts[0])
	}

	f.clk.Advance(2 * time.Minute)

	if cs := f.s.Candidates(10); len(cs) != 0 {
		t.Fatalf("candidates after the lifetime: %+v", cs)
	}

	if _, err := f.s.Lease(Candidate{QID: qid, Route: "mailbox", Rcpts: []int{0}}); !errors.Is(err, queue.ErrNotDue) {
		t.Fatalf("lease after the lifetime: %v", err)
	}

	if err := f.s.Expire(); err != nil {
		t.Fatal(err)
	}

	j, _ = f.s.Job(qid)
	if j.Rcpts[0].State != queue.StateFailed || !j.Rcpts[0].ReportPending || j.Rcpts[0].Reason != "expired" {
		t.Fatalf("open recipient: %+v", j.Rcpts[0])
	}

	// Recipient 1 is still leased; its lease ends at the lifetime.
	if j.Rcpts[1].State != queue.StateFailed {
		t.Fatalf("leased recipient after the fixed end: %+v", j.Rcpts[1])
	}
}

// A released acceptance is kept while its job lives; a late Abort is
// refused (review M3). A finished job is forgotten with it.
func TestForgetOnlyFinishedJobs(t *testing.T) {
	f := newFixture(t)
	acc, qid := f.accept("x\r\n", 1)

	f.clk.Advance(2*time.Hour + queue.OrphanGrace)
	_ = f.s.Sweep()

	if err := f.s.Abort(acc, f.clk.Now()); !errors.Is(err, queue.ErrReleased) {
		t.Fatalf("late abort: %v", err)
	}

	cs := f.s.Candidates(1)
	l, _ := f.s.Lease(cs[0])
	_ = f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered}})

	// The job stays while its content is marked for deletion (M2.5).
	_ = f.s.Sweep()

	if _, ok := f.s.Job(qid); !ok {
		t.Fatal("job forgotten before its content was deleted")
	}

	_, _ = f.s.Reclaim()
	_ = f.s.Sweep()

	if _, ok := f.s.Job(qid); ok {
		t.Fatal("finished job kept")
	}

	if st, _, _ := f.s.Clarify(acc, ""); st != queue.ClarifyUnknown {
		t.Fatalf("acceptance %v", st)
	}

	f.reopen()

	if _, ok := f.s.Job(qid); ok {
		t.Fatal("finished job back after restart")
	}
}

// A null reverse-path gets no report obligation (review m6).
func TestNullSenderNoReport(t *testing.T) {
	f := newFixture(t)

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))
	_, _, _ = f.s.WriteContent(acc, strings.NewReader("x\r\n"))

	e := env(1)
	e.From = ""

	qid, err := f.s.Publish(acc, e, 3, sum("x\r\n"), policy)
	if err != nil {
		t.Fatal(err)
	}

	l, _ := f.s.Lease(f.s.Candidates(1)[0])
	_ = f.s.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550}})

	if j, _ := f.s.Job(qid); j.Rcpts[0].ReportPending || !j.ContentReleased {
		t.Fatalf("%+v", j)
	}
}

func appendToLastSegment(t *testing.T, dir string, b []byte) string {
	t.Helper()

	seqs, _ := segments(filepath.Join(dir, dirJournal))
	path := filepath.Join(dir, dirJournal, segmentName(seqs[len(seqs)-1]))

	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = fh.Write(b)
	_ = fh.Close()

	return path
}

// A zero-filled tail is torn; zeros inside a record stream are not
// (review m1). A missing segment refuses to start (review m2).
func TestRecoveryShapes(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("x\r\n", 1)
	_ = f.s.lock.Close() // crash

	appendToLastSegment(t, f.dir, make([]byte, 100))
	f.open(nil)

	if _, ok := f.s.Job(qid); !ok {
		t.Fatal("job lost after a zero tail")
	}

	_ = f.s.lock.Close()

	seqs, _ := segments(filepath.Join(f.dir, dirJournal))
	_ = os.Remove(filepath.Join(f.dir, dirJournal, segmentName(seqs[len(seqs)-1])))

	if _, err := Open(f.config(nil)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing segment: %v", err)
	}

	if _, err := os.Stat(filepath.Join(f.dir, dirContent, string(qid))); err != nil {
		t.Fatal("content removed by a refused recovery")
	}
}

func TestUnknownContentQuarantined(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	stray := queue.NewAcceptanceID()
	_ = os.WriteFile(filepath.Join(f.dir, dirContent, string(stray)), []byte("?"), 0o600)

	f.open(nil)

	if _, err := os.Stat(filepath.Join(f.dir, "quarantine", string(stray))); err != nil {
		t.Fatalf("not quarantined: %v", err)
	}
}

// After fail-stop nothing is answered from memory (review m3); a policy
// that would replay at once is refused (review m4).
func TestFailedAndPolicy(t *testing.T) {
	f := newFixture(t)
	_, _ = f.accept("x\r\n", 1)
	_ = f.s.Close()

	if cs := f.s.Candidates(10); cs != nil || f.s.Sweep() == nil {
		t.Fatal("closed store answered")
	}

	if _, ok := f.s.Job("x"); ok {
		t.Fatal("job after close")
	}

	cfg := f.config(nil)
	cfg.Retry = queue.RetryPolicy{}

	if _, err := Open(cfg); !errors.Is(err, queue.ErrPolicy) {
		t.Fatalf("zero policy: %v", err)
	}

	f.open(nil)

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))
	_, _, _ = f.s.WriteContent(acc, strings.NewReader("x"))

	if _, err := f.s.Publish(acc, env(1), 1, sum("x"), queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Minute}); !errors.Is(err, queue.ErrPolicy) {
		t.Fatalf("publish without lifetime: %v", err)
	}
}

// Lease derives route and class from the state (review m5); deadlines are
// clamped (review m7).
func TestLeaseChecksAndClamps(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("x\r\n", 1)

	if _, err := f.s.Lease(Candidate{QID: qid, Route: "other", Rcpts: []int{0}}); !errors.Is(err, queue.ErrNotDue) {
		t.Fatalf("route mismatch: %v", err)
	}

	l, err := f.s.Lease(Candidate{QID: qid, Route: "mailbox", Rcpts: []int{0}, Retry: true})
	if err != nil {
		t.Fatal(err)
	}

	l.Rcpts[0] = 99 // the returned lease is a copy

	if f.s.st.Leases[l.Token].Rcpts[0] != 0 {
		t.Fatal("lease shares state")
	}

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(1000*time.Hour))

	if a := f.s.st.Accs[string(acc)]; !a.Deadline.Equal(start.Add(maxPrepare)) {
		t.Fatalf("deadline %v", a.Deadline)
	}
}

// An abort during a content write returns the whole reservation and the
// writer gets an error, not stored values.
func TestAbortDuringWrite(t *testing.T) {
	f := newFixture(t)

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))

	pr, pw := io.Pipe()
	done := make(chan error, 1)

	go func() {
		_, _, err := f.s.WriteContent(acc, pr)
		done <- err
	}()

	if _, err := pw.Write([]byte(strings.Repeat("x", 1000))); err != nil {
		t.Fatal(err)
	}

	if err := f.s.Abort(acc, start); err != nil {
		t.Fatal(err)
	}

	// The next chunk reaches the detached part: the writer stops there and
	// no longer reads the pipe.
	go func() {
		_, _ = pw.Write([]byte(strings.Repeat("y", 1000)))
		_ = pw.Close()
	}()

	if err := <-done; !errors.Is(err, queue.ErrAborted) {
		t.Fatalf("write of an aborted acceptance: %v", err)
	}

	_ = pr.Close()

	f.s.mu.Lock()
	defer f.s.mu.Unlock()

	if f.s.reserved != 0 || len(f.s.parts) != 0 {
		t.Fatalf("reserved %d parts %d", f.s.reserved, len(f.s.parts))
	}
}

// A failed write leaves nothing publishable, and Publish needs a real
// checksum.
func TestFailedWriteNotPublishable(t *testing.T) {
	f := newFixture(t)

	acc := queue.NewAcceptanceID()
	_, _ = f.s.Prepare(acc, start.Add(time.Hour))

	if _, _, err := f.s.WriteContent(acc, iotest.ErrReader(errors.New("broken"))); err == nil {
		t.Fatal("broken reader accepted")
	}

	if _, err := f.s.Publish(acc, env(1), 0, "", policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("publish after a failed write: %v", err)
	}

	_, _, _ = f.s.WriteContent(acc, strings.NewReader("x"))

	if _, err := f.s.Publish(acc, env(1), 1, strings.ToUpper(sum("x")), policy); !errors.Is(err, queue.ErrConflict) {
		t.Fatalf("upper-case checksum: %v", err)
	}
}

// A null-sender job whose last attempt ends by lease expiry releases its
// content and is forgotten after the grace.
func TestNullSenderLeaseExpiryReleases(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	cfg := f.config(nil)
	cfg.Retry.MaxAttempts = 1

	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	acc := queue.NewAcceptanceID()
	_, _ = s.Prepare(acc, start.Add(time.Hour))
	_, _, _ = s.WriteContent(acc, strings.NewReader("x\r\n"))

	e := env(1)
	e.From = ""

	p := cfg.Retry

	qid, err := s.Publish(acc, e, 3, sum("x\r\n"), p)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Lease(s.Candidates(1)[0]); err != nil {
		t.Fatal(err)
	}

	f.clk.Advance(queue.LeaseMaxAttempt + time.Minute)

	if err := s.Expire(); err != nil {
		t.Fatal(err)
	}

	j, _ := s.Job(qid)
	if !j.Rcpts[0].State.Final() || !j.ContentReleased {
		t.Fatalf("after expiry: %+v", j)
	}

	// Forgotten once the acceptance's prepare deadline plus grace passed
	// and the content is deleted.
	f.clk.Advance(2 * queue.OrphanGrace)

	if _, err := s.Reclaim(); err != nil {
		t.Fatal(err)
	}

	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}

	if _, ok := s.Job(qid); ok {
		t.Fatal("finished job kept")
	}
}
