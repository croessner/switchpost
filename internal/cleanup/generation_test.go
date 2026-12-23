package cleanup

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// staticPolicy is a before_queue stage with one static rule.
func staticPolicy(action string) *Policy {
	ic := config.Instance{BeforeQueueRules: []config.CleanupRule{{ID: action, Action: action}}}

	return NewPolicy(ic, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestActivateGeneration (M3.6 WP-1): a message pins the generation of
// its begin, so a reload between begin and content leaves it to the old
// rules; the next message meets the new ones, and the replaced
// generation closes only after its last message.
func TestActivateGeneration(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	// Generation 1 stages and permits, so its decision is taken after the
	// content, when generation 2 is already active.
	f := newCleanup(t, dir, qs, func(c *Config) { c.StagingDir, c.StagingMax, c.Policy = staging, 1<<20, staticPolicy("permit") })

	closed := make(chan uint64, 4)
	f.svc.closed = func(id uint64) { closed <- id }

	r := f.dial()

	// A message begins under generation 1.
	r.send(cleanupwire.OpBegin, begin("one@example.test"))

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin: %q", m.Op)
	}

	f.svc.Activate(Update{ID: 2, Policy: staticPolicy("reject"), MaxRecipients: 1, StagingMax: 1 << 20, Handoff: 2 * time.Second})

	select {
	case id := <-closed:
		t.Fatalf("generation %d closed while a message pins it", id)
	default:
	}

	r.content(message, 0)

	if m := r.read(); m.Op != cleanupwire.OpReleased {
		t.Fatalf("pinned message: %q", m.Op)
	}

	select {
	case id := <-closed:
		if id != 1 {
			t.Fatalf("closed %d", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the replaced generation stayed open")
	}

	// The next message meets generation 2: its rule and its limit.
	r2 := f.dial()
	if _, reason := sendStaged(t, r2, message); !strings.HasSuffix(reason, "/cleanup.policy_denied") {
		t.Fatalf("new generation: %q", reason)
	}

	r3 := f.dial()
	r3.send(cleanupwire.OpBegin, begin("a@example.test", "b@example.test"))

	if code := r3.errCode(r3.read()); code != cleanupwire.CodeContent {
		t.Fatalf("recipient limit of generation 2: %q", code)
	}

	if f.svc.Generation() != 2 {
		t.Fatalf("generation %d", f.svc.Generation())
	}
}

// TestReloadRefused (M3.6 WP-1): a candidate that fails to load, changes
// a value the running service cannot take over, or names a Lua binding
// that cannot start is refused, and the active generation stays.
func TestReloadRefused(t *testing.T) {
	base := config.Instance{MaxFinalRecipient: 10}
	base.Staging.MaxConcurrent, base.Staging.MaxBytes = 4, 1<<20

	svc, err := New(Config{Parallel: 1, MaxConcurrent: 4, MaxRecipients: 10, StagingMax: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}

	next := base

	var loadErr error

	r := &reloader{o: RoleOptions{Instance: "mx1", Config: base, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Candidates: func() (Candidate, error) {
		return Candidate{Config: next}, loadErr
	}}, svc: svc}

	loadErr = io.ErrUnexpectedEOF

	if err := r.reload(t.Context()); err == nil {
		t.Fatal("a failed load activated")
	}

	loadErr = nil
	next.Staging.MaxConcurrent = 8

	if err := r.reload(t.Context()); err == nil || !strings.Contains(err.Error(), "cleanup.max_concurrent_messages") {
		t.Fatalf("limiter change: %v", err)
	}

	next = base
	next.BeforeQueueRules = []config.CleanupRule{{LuaRef: "missing"}}
	next.LuaBindings = map[string]config.LuaBinding{"missing": {APIVersion: 1, Language: "lua51", File: "nope.lua", Stage: "cleanup.before_queue"}}

	if err := r.reload(t.Context()); err == nil {
		t.Fatal("a binding without its script activated")
	}

	if svc.Generation() != 1 {
		t.Fatalf("generation %d after refusals", svc.Generation())
	}

	next = base
	next.MaxFinalRecipient = 3
	next.HandoffTimeout = config.Duration(7 * time.Second)

	if _, g := svc.gens.Current(); g.handoff != 0 {
		t.Fatalf("start handoff %v", g.handoff)
	}

	if err := r.reload(t.Context()); err != nil || svc.Generation() != 2 || svc.limit() != 3 {
		t.Fatalf("valid candidate: %v, generation %d", err, svc.Generation())
	}

	if _, g := svc.gens.Current(); g.handoff != 7*time.Second {
		t.Fatalf("handoff of generation 2: %v", g.handoff)
	}

	svc.Close()
}

// TestPrepareStagingLiteral: the staging directory is
// read literally, so glob metacharacters in its name never reach another
// directory.
func TestPrepareStagingLiteral(t *testing.T) {
	root := t.TempDir()
	odd, other := filepath.Join(root, "mail[1]"), filepath.Join(root, "mail1")

	for _, d := range []string{odd, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(d, "msg-left"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := prepareStaging(odd); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(odd, "msg-left")); !os.IsNotExist(err) {
		t.Fatalf("left file stays: %v", err)
	}

	if _, err := os.Stat(filepath.Join(other, "msg-left")); err != nil {
		t.Fatalf("other directory touched: %v", err)
	}
}

// TestNoticeDrainBounded: queued notices run at close
// until the drain deadline; after it they are dropped, not waited for.
func TestNoticeDrainBounded(t *testing.T) {
	p := &Policy{notices: make(chan func(), 4), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ran := 0

	for range 3 {
		p.notices <- func() { ran++ }
	}

	p.drain(time.Now().Add(time.Minute))

	if ran != 3 {
		t.Fatalf("ran %d before the deadline", ran)
	}

	for range 3 {
		p.notices <- func() { ran++ }
	}

	p.drain(time.Now().Add(-time.Second))

	if ran != 3 {
		t.Fatalf("ran %d after the deadline", ran)
	}
}

// TestScrapeTLSChanged: a changed client CA path, a
// renamed profile or a profile added or removed needs a restart; the
// same profile does not.
func TestScrapeTLSChanged(t *testing.T) {
	p := config.TLSProfile{ClientAuth: "require_and_verify", ClientCAFile: "/etc/switchpost/scrape-ca.pem",
		Certificates: []config.TLSCertificate{{Chain: config.SecretFile("/etc/switchpost/chain.pem"), PrivateKey: config.SecretFile("/etc/switchpost/key.pem")}}}
	same := p
	same.Certificates = []config.TLSCertificate{{Chain: config.SecretFile("/etc/switchpost/chain.pem"), PrivateKey: config.SecretFile("/etc/switchpost/key.pem")}}
	ca := p
	ca.ClientCAFile = "/etc/switchpost/other-ca.pem"
	key := p
	key.Certificates = []config.TLSCertificate{{Chain: config.SecretFile("/etc/switchpost/chain.pem"), PrivateKey: config.SecretFile("/etc/switchpost/key2.pem")}}

	for name, tc := range map[string]struct {
		next map[string]config.TLSProfile
		want bool
	}{
		"same":      {map[string]config.TLSProfile{"scrape": same}, false},
		"client CA": {map[string]config.TLSProfile{"scrape": ca}, true},
		"key path":  {map[string]config.TLSProfile{"scrape": key}, true},
		"renamed":   {map[string]config.TLSProfile{"metrics": p}, true},
		"removed":   {nil, true},
		"added":     {map[string]config.TLSProfile{"scrape": p, "metrics": p}, true},
	} {
		if got := scrapeTLSChanged(map[string]config.TLSProfile{"scrape": p}, tc.next); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}

	if scrapeTLSChanged(nil, map[string]config.TLSProfile{}) {
		t.Error("no profile before and after")
	}

	if !scrapeTLSChanged(nil, map[string]config.TLSProfile{"scrape": p}) {
		t.Error("a profile added to none")
	}
}

// reload activates the candidate as SIGHUP does.
func (r *reloader) reload(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	c := r.control()

	go c.Run(ctx, nil)

	_, err := c.Activate(ctx, "1")

	return err
}
