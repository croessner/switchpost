package receive

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeExternal is a test adapter with a fixed answer, delay or error.
type fakeExternal struct {
	action  string
	err     error
	delay   time.Duration
	calls   atomic.Int32
	content bool
}

func (f *fakeExternal) kind() string       { return "test" }
func (f *fakeExternal) needsContent() bool { return f.content }

func (f *fakeExternal) call(ctx context.Context, _ extRequest) (extResult, error) {
	f.calls.Add(1)

	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return extResult{}, ctx.Err()
	}

	return extResult{action: f.action}, f.err
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.String()
}

func testStageRules() (*rules, *syncBuffer) {
	var logs syncBuffer

	return &rules{log: slog.New(slog.NewTextHandler(&logs, nil)), obs: newObserver()}, &logs
}

func extStage(entries ...stageRule) *stage {
	return &stage{name: "before_data", permit: true, rules: entries}
}

func extRule(id, mode string, e *extEntry) stageRule {
	return stageRule{id: id, mode: mode, rcptGT: -1, ext: e}
}

// TestExternalEntries: results, overrides, on_error, unknown actions and
// the adapter's own reply within its class.
func TestExternalEntries(t *testing.T) {
	r, _ := testStageRules()
	defer r.obs.close()

	cases := map[string]struct {
		e      *extEntry
		action string
		reply  int
	}{
		"permit":              {&extEntry{ext: &fakeExternal{action: "permit"}}, "permit", 0},
		"reject":              {&extEntry{ext: &fakeExternal{action: "reject"}}, "reject", 554},
		"defer":               {&extEntry{ext: &fakeExternal{action: "defer"}}, "defer", 451},
		"continue to default": {&extEntry{ext: &fakeExternal{action: "continue"}}, "permit", 0},
		"override":            {&extEntry{ext: &fakeExternal{action: "permit"}, overrides: map[string]string{"permit": "continue"}}, "permit", 0},
		"failure defers":      {&extEntry{ext: &fakeExternal{err: errors.New("down")}}, "defer", 451},
		"failure continues":   {&extEntry{ext: &fakeExternal{err: errors.New("down")}, onError: "continue"}, "permit", 0},
		"unknown action":      {&extEntry{ext: &fakeExternal{action: "accept"}}, "defer", 451},
		"defer if permit":     {&extEntry{ext: &fakeExternal{action: "defer_if_permit"}}, "defer", 451},
		"defer if reject":     {&extEntry{ext: &fakeExternal{action: "defer_if_reject"}}, "permit", 0},
	}

	for name, c := range cases {
		st := extStage(extRule("x", "enforce", c.e))

		res := st.decide(context.Background(), r, stageFacts{}, extRequest{})
		if rp := res.replyFor(replyDataDenied, replyDataDefer); res.action != c.action || rp.Code != c.reply {
			t.Errorf("%s: %s %d", name, res.action, rp.Code)
		}
	}

	// An override to continue reaches the next entry.
	next := &fakeExternal{action: "reject"}
	st := extStage(
		extRule("ok", "enforce", &extEntry{ext: &fakeExternal{action: "permit"}, overrides: map[string]string{"permit": "continue"}}),
		extRule("next", "enforce", &extEntry{ext: next}),
	)

	if res := st.decide(context.Background(), r, stageFacts{}, extRequest{}); res.action != "reject" || next.calls.Load() != 1 {
		t.Fatalf("override to continue: %s", res.action)
	}

	// defer_if_reject turns a later explicit reject into defer, and
	// defer_if_permit a later permit; the other result passes.
	for name, c := range map[string]struct{ first, then, want string }{
		"if reject, reject":  {"defer_if_reject", "reject", "defer"},
		"if reject, permit":  {"defer_if_reject", "permit", "permit"},
		"if permit, permit":  {"defer_if_permit", "permit", "defer"},
		"if permit, reject":  {"defer_if_permit", "reject", "reject"},
		"if permit, default": {"defer_if_permit", "continue", "defer"},
	} {
		st := extStage(extRule("a", "enforce", &extEntry{ext: &fakeExternal{action: c.first}}), extRule("b", "enforce", &extEntry{ext: &fakeExternal{action: c.then}}))
		if res := st.decide(context.Background(), r, stageFacts{}, extRequest{}); res.action != c.want {
			t.Errorf("%s: %s", name, res.action)
		}
	}
}

// TestStageBudget: a call that outlives the stage budget is a temporary
// failure, never a permit.
func TestStageBudget(t *testing.T) {
	r, _ := testStageRules()
	defer r.obs.close()

	st := extStage(extRule("slow", "enforce", &extEntry{ext: &fakeExternal{action: "permit", delay: time.Hour}}))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if res := st.decide(ctx, r, stageFacts{}, extRequest{}); res.action != "defer" {
		t.Fatalf("exhausted budget: %s", res.action)
	}
}

// TestObservationHasNoEffect: the same stage with the entry absent,
// observed answering reject, observed and slow, and observed and failing
// decides the same and returns at once; a full queue drops and counts.
func TestObservationHasNoEffect(t *testing.T) {
	r, logs := testStageRules()
	defer r.obs.close()

	final := extRule("final", "enforce", &extEntry{ext: &fakeExternal{action: "defer"}})
	base := extStage(final).decide(context.Background(), r, stageFacts{}, extRequest{})

	for name, e := range map[string]*fakeExternal{
		"rejecting": {action: "reject"},
		"slow":      {action: "reject", delay: 200 * time.Millisecond},
		"failing":   {err: errors.New("down")},
	} {
		start := time.Now()
		res := extStage(extRule("watch", "observe", &extEntry{ext: e}), final).decide(context.Background(), r, stageFacts{}, extRequest{})

		if res.action != base.action || time.Since(start) > 100*time.Millisecond {
			t.Errorf("%s: %+v after %v, want %+v", name, res, time.Since(start), base)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "intended=reject") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if !strings.Contains(logs.String(), "stage entry observed") {
		t.Fatalf("observation not logged:\n%s", logs)
	}

	// A full queue drops further observations without waiting.
	block := make(chan struct{})

	o := &observer{jobs: make(chan func(context.Context), 1)}
	o.jobs <- func(context.Context) { <-block }

	if o.submit(func(context.Context) {}) || o.dropped.Load() != 1 {
		t.Fatal("full queue did not drop")
	}

	close(block)

	// Closing cancels a running call and drops the queued ones; a later
	// submit is dropped, not a send on a closed channel.
	slow := newObserver()
	started := make(chan struct{})

	slow.submit(func(ctx context.Context) { close(started); <-ctx.Done() })
	<-started

	for range 8 {
		slow.submit(func(ctx context.Context) { <-ctx.Done() })
	}

	done := make(chan struct{})

	go func() { slow.close(); close(done) }()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close waited for queued observations")
	}

	if slow.submit(func(context.Context) {}) || slow.dropped.Load() == 0 {
		t.Fatal("submit after close was not dropped")
	}

	slow.close()
}

// contentExternal checks that it sees the whole message.
type contentExternal struct {
	fakeExternal
	saw string
}

func (c *contentExternal) call(ctx context.Context, req extRequest) (extResult, error) {
	if req.content == nil {
		return extResult{}, errors.New("no content")
	}

	b := make([]byte, req.size)
	if _, err := req.content.ReadAt(b, 0); err != nil {
		return extResult{}, err
	}

	c.saw = string(b)

	return c.fakeExternal.call(ctx, req)
}

// TestSpoolPath: with a content entry, receive spools the message, the
// entry reads all of it, a refusal publishes nothing and an accepted
// message reaches the queue intact; the spool file is removed.
func TestSpoolPath(t *testing.T) {
	var p *Policy

	c := &contentExternal{fakeExternal: fakeExternal{action: "reject", content: true}}
	addrs, st := pipelineOpts(t, nil, func(o *RoleOptions) {
		o.testPolicy = func(pp *Policy) {
			p = pp
			pp.Rules.endOfMessage.rules = []stageRule{extRule("scan", "enforce", &extEntry{ext: c})}
		}
	})

	s := dial(t, addrs["mx"])
	s.ehlo()

	send := func() string {
		expect(t, s.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, s.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, s.cmd("DATA"), "354")

		return s.cmd("Subject: spool\r\n\r\nsynthetic body\r\n.")
	}

	expect(t, send(), "550 5.7.1")

	if !strings.Contains(c.saw, "Subject: spool\r\n\r\nsynthetic body\r\n") || len(st.Candidates(100)) != 0 {
		t.Fatalf("refusal: saw %q", c.saw)
	}

	c.action = "continue"

	expect(t, send(), "250 ")

	if len(st.Candidates(100)) != 1 {
		t.Fatal("accepted message not queued")
	}

	// RSET after a delivered message gives nothing up; the next one
	// queues as well.
	expect(t, s.cmd("RSET"), "250 ")
	expect(t, send(), "250 ")

	q := st.Candidates(100)
	if len(q) != 2 || !strings.Contains(readStored(t, st, string(q[0].QID)), "Subject: spool\r\n\r\nsynthetic body\r\n") {
		t.Fatalf("messages not queued intact: %d", len(q))
	}

	left, _ := os.ReadDir(p.SpoolDir)
	if len(left) != 0 {
		t.Fatalf("spool leftovers: %d", len(left))
	}
}

// TestSpoolUnavailable: without a usable spool the message is deferred
// and nothing is queued.
func TestSpoolUnavailable(t *testing.T) {
	c := &contentExternal{fakeExternal: fakeExternal{action: "continue", content: true}}
	addrs, st := pipelineOpts(t, nil, func(o *RoleOptions) {
		o.testPolicy = func(pp *Policy) {
			pp.SpoolDir = "/dev/null/spool"
			pp.Rules.endOfMessage.rules = []stageRule{extRule("scan", "enforce", &extEntry{ext: c})}
		}
	})

	s := dial(t, addrs["mx"])
	s.ehlo()
	expect(t, s.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, s.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, s.cmd("DATA"), "354")
	expect(t, s.cmd("Subject: spool\r\n\r\nsynthetic body\r\n."), "451 ")

	if len(st.Candidates(100)) != 0 || c.calls.Load() != 0 {
		t.Fatal("message without spool reached the queue or the adapter")
	}
}

// TestObservedContentEntry: an observed entry that would read content
// keeps the streaming path, so even a broken spool changes nothing.
func TestObservedContentEntry(t *testing.T) {
	c := &contentExternal{fakeExternal: fakeExternal{action: "reject", content: true}}
	addrs, st := pipelineOpts(t, nil, func(o *RoleOptions) {
		o.testPolicy = func(pp *Policy) {
			pp.SpoolDir = "/dev/null/spool"
			pp.Rules.endOfMessage.rules = []stageRule{extRule("scan", "observe", &extEntry{ext: c})}
		}
	})

	s := dial(t, addrs["mx"])
	s.ehlo()
	expect(t, s.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, s.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, s.cmd("DATA"), "354")
	expect(t, s.cmd("Subject: spool\r\n\r\nsynthetic body\r\n."), "250 ")

	if len(st.Candidates(100)) != 1 {
		t.Fatal("message not queued")
	}
}

// TestSpoolDirectoryChecks: the spool must be a private directory of
// this user; a symbolic link or an open mode is refused, and clearing
// never follows a link or removes a subdirectory.
func TestSpoolDirectoryChecks(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	keep := filepath.Join(target, "keep")

	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := clearSpool(link); !errors.Is(err, errUnsafeSpool) {
		t.Fatalf("link: %v", err)
	}

	if _, err := os.Stat(keep); err != nil {
		t.Fatal("clearing followed the link")
	}

	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := checkSpool(open); !errors.Is(err, errUnsafeSpool) {
		t.Fatalf("open mode: %v", err)
	}

	if err := os.Mkdir(filepath.Join(target, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := clearSpool(target); err == nil {
		t.Fatal("subdirectory accepted")
	}

	if err := clearSpool(filepath.Join(base, "absent")); err != nil {
		t.Fatalf("absent: %v", err)
	}
}
