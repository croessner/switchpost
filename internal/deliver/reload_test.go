package deliver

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
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/smtp"
)

// TestAttemptPinsGeneration (M3.6 WP-1): an attempt in flight keeps the
// generation of its start; the replaced generation closes only after the
// attempt reported, and the next attempt uses the new route.
func TestAttemptPinsGeneration(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	atDot := make(chan struct{}, 1)

	old := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string {
		atDot <- struct{}{}

		<-release

		return []string{"250 2.0.0 queued"}
	}}
	oldAddr := old.listen(t, "tcp", "127.0.0.1:0")
	moved := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	movedAddr := moved.listen(t, "tcp", "127.0.0.1:0")

	first := f.publish("a@example.test", message, "relay", "x@remote.test")

	svc := New(Config{
		Instance: "mx1", QueueSocket: f.qsock, QueueUID: ipc.ServerUID(-1), LocalName: "out.example.test", Parallel: 1,
		Routes: map[string]Route{"relay": {NextHop: oldAddr}},
		Client: func(c *smtp.ClientConfig) { c.DataFinalTimeout = 10 * time.Second },
	})

	closed := make(chan uint64, 2)
	svc.closed = func(id uint64) { closed <- id }

	serve(t, func(ctx context.Context) { _ = svc.Run(ctx, ctx) })

	<-atDot
	svc.Activate(Update{ID: 2, Routes: map[string]Route{"relay": {NextHop: movedAddr}}, LocalName: "out.example.test"})

	select {
	case id := <-closed:
		t.Fatalf("generation %d closed during its attempt", id)
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	f.waitFinal(first, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	select {
	case id := <-closed:
		if id != 1 {
			t.Fatalf("closed %d", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced generation stayed open")
	}

	second := f.publish("a@example.test", message, "relay", "y@remote.test")
	if j := f.waitFinal(second, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("second %+v", j.Rcpts)
	}

	moved.mu.Lock()
	defer moved.mu.Unlock()

	if len(moved.messages) != 1 {
		t.Fatalf("moved hop got %d", len(moved.messages))
	}
}

// TestDeliverReload (M3.6 WP-1): a changed fixed next hop activates a new
// generation; a load failure, a route change the queue also holds, or a
// limit window beyond the open budgets is refused and the active
// generation stays.
func TestDeliverReload(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := config.Config{
		Instances: map[string]config.Instance{"mx1": {Hostname: "mx.example.test"}},
		Routes: map[string]config.Route{
			"relay": {NextHop: "relay.example.test:25", TLSPolicy: "none"},
			"out":   {NextHop: "mx", TLSPolicy: "none"},
			"forward": {Transport: "srsmail", NextHop: "unix:/run/srsmail/api.sock", SRSMail: config.SRSMailRoute{Token: config.SecretFile(token), Instance: "mx-1",
				Route: "egress", MaxMessageBytes: 4096, WorkingSetBytes: 1 << 20}},
		},
	}

	routes, err := buildRoutes(base, base.Instances["mx1"], nil)
	if err != nil {
		t.Fatal(err)
	}

	svc := New(Config{Routes: routes})

	var (
		next    config.Config
		loadErr error
	)

	r := &reloader{o: RoleOptions{Instance: "mx1", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Candidates: func() (Candidate, error) {
		return Candidate{Config: next}, loadErr
	}}, svc: svc, active: routes}

	with := func(edit func(*config.Config)) config.Config {
		c := base
		c.Routes = map[string]config.Route{}

		for k, v := range base.Routes {
			c.Routes[k] = v
		}

		c.Instances = map[string]config.Instance{"mx1": base.Instances["mx1"]}
		edit(&c)

		return c
	}

	refused := func(what, want string) {
		t.Helper()

		err := r.reload(t.Context())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", what, err)
		}

		if svc.Generation() != 1 {
			t.Fatalf("%s: generation %d", what, svc.Generation())
		}
	}

	loadErr = io.ErrUnexpectedEOF

	refused("load failure", "unexpected EOF")

	loadErr = nil

	next = with(func(c *config.Config) { c.Routes["relay"] = config.Route{NextHop: "mx", TLSPolicy: "none"} })

	refused("fixed to mx", "routing.routes.relay")

	next = with(func(c *config.Config) { delete(c.Routes, "out") })

	refused("removed route", "routing.routes.out")

	next = with(func(c *config.Config) {
		ic := c.Instances["mx1"]
		ic.EHLOName = "other.example.test"
		c.Instances["mx1"] = ic
	})

	refused("egress identity", "egress identity")

	next = with(func(c *config.Config) {
		c.RateLimits = map[string]config.RateProfile{"slow": {Windows: []config.RateWindow{{Window: config.Duration(time.Hour), MaxRecipientAttempts: 5}}}}
		rt := c.Routes["out"]
		rt.DefaultDestinationLimit = "slow"
		c.Routes["out"] = rt
	})

	refused("budget window", "egress budgets")

	// The queue leases one recipient on a route with Delivered-To or
	// X-Original-To (M4.1 WP-1).
	next = with(func(c *config.Config) {
		rt := c.Routes["out"]
		rt.DeliveryHeaders.XOriginalTo = true
		c.Routes["out"] = rt
	})

	refused("per-recipient headers", "per-recipient headers")

	// srsmail's working set spans generations (M6.1).
	next = with(func(c *config.Config) {
		rt := c.Routes["forward"]
		rt.SRSMail.WorkingSetBytes = 2 << 20
		c.Routes["forward"] = rt
	})

	refused("working set", "working_set_bytes")

	next = with(func(c *config.Config) {
		c.Routes["relay"] = config.Route{NextHop: "hub.example.test:587", TLSPolicy: "none"}
	})

	if err := r.reload(t.Context()); err != nil || svc.Generation() != 2 {
		t.Fatalf("next hop change: %v, generation %d", err, svc.Generation())
	}

	if _, g := svc.gens.Current(); g.routes["relay"].NextHop != "hub.example.test:587" {
		t.Fatalf("active route %+v", g.routes["relay"])
	}

	if _, g := svc.gens.Current(); g.routes["forward"].SRSMail.Budget != routes["forward"].SRSMail.Budget {
		t.Fatal("srsmail working set not handed on")
	}

	svc.Close()
}

// TestPeerLimits (RFC 9422, M3.6 WP-3a): a peer with RCPTMAX=1 gets one
// RCPT per transaction; the recipient left out is due again at once
// without an attempt and is delivered in a later transaction.
func TestPeerLimits(t *testing.T) {
	f := newFixture(t)
	p := &peer{limits: "LIMITS RCPTMAX=1", rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test", "y@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })

	for _, r := range j.Rcpts {
		if r.State != queue.StateRelayed || r.Attempts != 1 {
			t.Fatalf("recipients %+v", j.Rcpts)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 2 || len(p.rcpts) != 2 {
		t.Fatalf("peer got %d messages, RCPT %q", len(p.messages), p.rcpts)
	}
}

// TestPeerLimitsNoProgress: when no recipient sent in
// the transaction was accepted, a recipient left out by LIMITS waits for
// the initial interval instead of being due at once, without a failure.
func TestPeerLimitsNoProgress(t *testing.T) {
	f := newFixture(t)
	p := &peer{limits: "LIMITS RCPTMAX=1", rcpt: func(string) string { return "451 4.3.0 later" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test", "y@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[1].Reason == queue.ReasonLimited })

	if r := j.Rcpts[1]; r.Attempts != 0 || r.Failures != 0 || !r.Due.After(time.Now()) {
		t.Fatalf("limited recipient %+v", r)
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
