//go:build unix

package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

var start = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

var policy = queue.RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, MaxAttempts: 10, MaxAge: 120 * time.Hour}

type fixture struct {
	t       *testing.T
	clk     *clock.Manual
	store   *filestore.Store
	run     string
	spool   string
	svc     *Service
	cancel  context.CancelFunc
	done    chan struct{}
	failed  chan error
	limits  Limits
	outage  Outage
	ingestP string
	deliveP string
	drain   time.Duration
	request time.Duration
	// wrap decorates the store the service uses.
	wrap func(queue.Store) queue.Store
	// bindings are the routes' egress identities (Config.Bindings).
	bindings map[string]string
	// oneRecipient is Config.OneRecipient.
	oneRecipient map[string]bool
	srsModes     map[string]string
	srsMarkers   map[string]string
	// recipientCaps is Config.RecipientCaps.
	recipientCaps map[string]int
	// reports enables the generated reports (Config.Reports).
	reports *Reports
	// dsnMaxAge is Config.DSNMaxAge.
	dsnMaxAge time.Duration
	// softBounce is Config.SoftBounce; onReport is Config.OnReport.
	softBounce bool
	onReport   func(Reported)
	// advice and classes are Config.Advice and Config.Classes.
	advice  Advisor
	classes map[string]int
	// tick overrides Config.Tick (one hour).
	tick time.Duration
	// reclaimEvery is Config.ReclaimEvery.
	reclaimEvery time.Duration
	waitMu       sync.Mutex
	waits        []string
}

func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "sq")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

func newFixture(t *testing.T, lim Limits) *fixture {
	t.Helper()

	return newWrappedFixture(t, lim, nil)
}

func newWrappedFixture(t *testing.T, lim Limits, wrap func(queue.Store) queue.Store) *fixture {
	t.Helper()

	f := &fixture{t: t, clk: clock.NewManual(start), limits: lim, failed: make(chan error, 1), wrap: wrap}
	base := shortDir(t)
	f.run, f.spool = filepath.Join(base, "run"), filepath.Join(base, "spool")
	f.ingestP, f.deliveP = filepath.Join(f.run, "qi.sock"), filepath.Join(f.run, "qd.sock")

	st, err := filestore.Open(filestore.Config{Dir: f.spool, Clock: f.clk, Retry: policy, Rand: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}

	f.store = st
	f.start()

	t.Cleanup(func() {
		f.stop()
		_ = f.store.Close()
	})

	return f
}

func (f *fixture) start() {
	f.t.Helper()

	in, err := ipc.Listen(ipc.ListenConfig{Path: f.ingestP})
	if err != nil {
		f.t.Fatal(err)
	}

	de, err := ipc.Listen(ipc.ListenConfig{Path: f.deliveP})
	if err != nil {
		f.t.Fatal(err)
	}

	store := f.store.Contract()
	if f.wrap != nil {
		store = f.wrap(store)
	}

	f.svc = New(Config{
		Store: store, ReclaimEvery: f.reclaimEvery, Clock: f.clk, Retry: policy, DSNMaxAge: f.dsnMaxAge, Limits: f.limits, Outage: f.outage, Instance: "mx1", Tick: cmp.Or(f.tick, time.Hour), Drain: f.drain, RequestTimeout: f.request,
		OnFailed: func(err error) { f.failed <- err }, Bindings: f.bindings, OneRecipient: f.oneRecipient, SRSModes: f.srsModes, SRSMarkers: f.srsMarkers, RecipientCaps: f.recipientCaps, Reports: f.reports, SoftBounce: f.softBounce, OnReport: f.onReport, Advice: f.advice, Classes: f.classes,
		OnBindingWait: func(_, route, bound, current string) {
			f.waitMu.Lock()
			defer f.waitMu.Unlock()

			f.waits = append(f.waits, route+" "+bound+" -> "+current)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	f.cancel, f.done = cancel, make(chan struct{})

	go func() {
		defer close(f.done)

		_ = f.svc.Run(ctx, in, de)
	}()
}

func (f *fixture) stop() {
	if f.cancel != nil {
		f.cancel()
		<-f.done
		f.cancel = nil
	}
}

// client is a test peer of one socket.
type client struct {
	t *testing.T
	c *ipc.Conn
}

func (f *fixture) dial(path, role string) *client {
	f.t.Helper()

	c, err := ipc.Dial(context.Background(), path, time.Second, ipc.ServerUID(-1))
	if err != nil {
		f.t.Fatal(err)
	}

	f.t.Cleanup(func() { _ = c.Close() })

	if _, err := ipc.ClientHandshake(c, time.Now(), time.Second, ipc.Hello{Role: role, Instance: "mx1"}); err != nil {
		f.t.Fatal(err)
	}

	return &client{t: f.t, c: c}
}

func (c *client) send(op string, body any) {
	c.t.Helper()

	if err := c.c.WriteMessage(op, body); err != nil {
		c.t.Fatal(err)
	}

	if err := c.c.Flush(); err != nil {
		c.t.Fatal(err)
	}
}

// call sends a request and decodes the reply into out (nil for none). It
// returns the reply op and, for an error reply, its code.
func (c *client) call(op string, body, out any) (string, string) {
	c.t.Helper()

	c.send(op, body)

	return c.read(out)
}

func (c *client) read(out any) (string, string) {
	c.t.Helper()

	_ = c.c.SetDeadline(time.Now().Add(5 * time.Second))

	m, err := c.c.ReadMessage()
	if err != nil {
		c.t.Fatal(err)
	}

	if m.Op == queuewire.OpError {
		var e queuewire.Error

		_ = ipc.DecodeBody(m, &e)

		return m.Op, e.Code
	}

	if out != nil {
		if err := ipc.DecodeBody(m, out); err != nil {
			c.t.Fatal(err)
		}
	}

	return m.Op, ""
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))

	return hex.EncodeToString(h[:])
}

func wireEnv(rcpts ...string) queuewire.Envelope {
	e := queuewire.Envelope{From: "a@x.test", Ret: wireRet, RequireTLS: wireRequireTLS}

	for i, r := range rcpts {
		rc := queuewire.Recipient{Original: r, Effective: r, Route: "relay"}
		if wireNotify != "" {
			rc.Via = []queuewire.Via{{Origin: i, Address: r, Notify: wireNotify, ORCPT: "rfc822;" + r}}
		}

		if i < len(wireVias) {
			rc.Via = wireVias[i]
		}

		e.Recipients = append(e.Recipients, rc)
	}

	return e
}

// wireNotify, when set, gives every wireEnv recipient this NOTIFY.
var wireNotify string

// wireVias, when set, gives the wireEnv recipients these paths.
var wireVias [][]queuewire.Via

// wireRet and wireRequireTLS set the MAIL parameters RET and REQUIRETLS
// of wireEnv (M3.5 WP-5a).
var (
	wireRet        string
	wireRequireTLS bool
)

// accept runs the whole ingest protocol for one message.
func (c *client) accept(content string, rcpts ...string) (string, string) {
	c.t.Helper()

	return c.acceptEnv(content, wireEnv(rcpts...))
}

// acceptEnv publishes content with the envelope e.
func (c *client) acceptEnv(content string, e queuewire.Envelope) (string, string) {
	c.t.Helper()

	acc := queuewire.NewID()

	var p queuewire.Prepared
	if op, code := c.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, &p); op != queuewire.OpPrepared {
		c.t.Fatalf("prepare: %s", code)
	}

	c.stream(acc, content, int64(len(content)), sum(content))

	var st queuewire.Stored
	if op, code := c.read(&st); op != queuewire.OpStored || st.SHA256 != sum(content) {
		c.t.Fatalf("content: %s %s", op, code)
	}

	var r queuewire.Released
	if op, code := c.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: e, RecipientCount: len(e.Recipients), Length: int64(len(content)), SHA256: sum(content)}, &r); op != queuewire.OpReleased || r.QueueID != p.QueueID {
		c.t.Fatalf("publish: %s %s", op, code)
	}

	return acc, r.QueueID
}

func (c *client) stream(acc, content string, length int64, sha string) {
	c.t.Helper()

	_ = c.c.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: acc})
	_ = c.c.WriteContent([]byte(content))
	_ = c.c.WriteMessage(queuewire.OpEnd, queuewire.End{Length: length, SHA256: sha})

	if err := c.c.Flush(); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) fetch(token string) (string, string) {
	c.t.Helper()

	c.send(queuewire.OpFetch, queuewire.Fetch{Token: token})

	cr := c.c.Content(queuewire.OpEnd)
	b, err := io.ReadAll(cr)

	last, _ := cr.Last()

	if err != nil {
		var e queuewire.Error

		_ = ipc.DecodeBody(last, &e)

		return string(b), e.Code
	}

	return string(b), ""
}

func TestIngestAndDeliver(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	acc, qid := in.accept("Subject: t\r\n\r\nbody\r\n", "b@y.test", "c@z.test")

	var st queuewire.State
	if op, _ := in.call(queuewire.OpClarify, queuewire.Clarify{Acceptance: acc}, &st); op != queuewire.OpState || st.State != queuewire.StateReleased || st.QueueID != qid {
		t.Fatalf("clarify %+v", st)
	}

	if op, code := in.call(queuewire.OpAbort, queuewire.Abort{Acceptance: acc}, nil); op != queuewire.OpError || code != queuewire.CodeReleased {
		t.Fatalf("abort after publish: %s %s", op, code)
	}

	deliverAll(t, f, qid)
}

// deliverAll reserves, fetches, marks the risk and reports both recipients
// of job qid relayed.
func deliverAll(t *testing.T, f *fixture, qid string) {
	t.Helper()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease
	if op, code := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || len(l.Recipients) != 2 || l.QueueID != qid {
		t.Fatalf("reserve: %s %s %+v", op, code, l)
	}

	if body, code := de.fetch(l.Token); code != "" || body != "Subject: t\r\n\r\nbody\r\n" {
		t.Fatalf("fetch %q %s", body, code)
	}

	if op, _ := de.call(queuewire.OpRisk, queuewire.Risk{Token: l.Token, Recipients: []int{0, 1}}, nil); op != queuewire.OpRiskOK {
		t.Fatal(op)
	}

	res := []queuewire.Result{{Recipient: 0, Outcome: queuewire.OutcomeRelayed, Code: 250}, {Recipient: 1, Outcome: queuewire.OutcomeRelayed, Code: 250}}
	if op, code := de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: res}, nil); op != queuewire.OpReported {
		t.Fatalf("report %s", code)
	}

	if j, _ := f.store.Job(queue.QueueID(qid)); !j.ContentReleased {
		t.Fatalf("job %+v", j)
	}

	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("idle: %s", op)
	}

	if op, code := de.call(queuewire.OpRenew, queuewire.Renew{Token: l.Token}, nil); code != queuewire.CodeStale {
		t.Fatalf("renew after completion: %s %s", op, code)
	}
}

func TestIngestRefusals(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	// Publish and content for an unknown acceptance are refused, never
	// created.
	unknown := queuewire.NewID()
	if _, code := in.call(queuewire.OpPublish, queuewire.Publish{Acceptance: unknown, Envelope: wireEnv("b@y.test"), RecipientCount: 1, Length: 1, SHA256: sum("x")}, nil); code != queuewire.CodeUnknown {
		t.Fatalf("publish unknown: %s", code)
	}

	in.stream(unknown, "x", 1, sum("x"))

	if _, code := in.read(nil); code != queuewire.CodeUnknown {
		t.Fatalf("content unknown: %s", code)
	}

	// An end frame that disagrees with the bytes is a conflict.
	acc := queuewire.NewID()
	_, _ = in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil)
	in.stream(acc, "abc", 3, sum("abd"))

	if _, code := in.read(nil); code != queuewire.CodeConflict {
		t.Fatalf("end mismatch: %s", code)
	}

	if _, code := in.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: wireEnv("b@y.test"), RecipientCount: 1, Length: 3, SHA256: sum("abd")}, nil); code != queuewire.CodeConflict {
		t.Fatalf("publish of unmatched content: %s", code)
	}

	if op, _ := in.call(queuewire.OpAbort, queuewire.Abort{Acceptance: acc}, nil); op != queuewire.OpAborted {
		t.Fatal(op)
	}

	if _, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); code != queuewire.CodeAborted {
		t.Fatalf("prepare after abort: %s", code)
	}

	if _, code := in.call("bogus", nil, nil); code != queuewire.CodeProtocol {
		t.Fatalf("unknown op: %s", code)
	}
}

// A content stream that breaks before its end frame publishes nothing.
func TestIngestBrokenStream(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	acc := queuewire.NewID()
	_, _ = in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil)
	_ = in.c.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: acc})
	_ = in.c.WriteContent([]byte("partial"))
	_ = in.c.Flush()
	_ = in.c.Close()

	in2 := f.dial(f.ingestP, queuewire.RoleCleanup)
	if _, code := in2.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: wireEnv("b@y.test"), RecipientCount: 1, Length: 7, SHA256: sum("partial")}, nil); code != queuewire.CodeConflict {
		t.Fatalf("publish after broken stream: %s", code)
	}
}

func TestHandshakeRole(t *testing.T) {
	f := newFixture(t, Limits{})

	c, err := ipc.Dial(context.Background(), f.ingestP, time.Second, ipc.ServerUID(-1))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := ipc.ClientHandshake(c, time.Now(), time.Second, ipc.Hello{Role: queuewire.RoleDeliver, Instance: "mx1"}); !errors.Is(err, ipc.ErrRefused) {
		t.Fatalf("deliver on the ingest socket: %v", err)
	}
}

// lostBlocks is a store whose content ends in a gap.
type lostBlocks struct{ queue.Store }

func (s lostBlocks) OpenContent(ctx context.Context, token queue.Token) (io.ReadCloser, int64, string, error) {
	rc, n, sum, err := s.Store.OpenContent(ctx, token)
	if err != nil {
		return nil, 0, "", err
	}

	_ = rc.Close()

	return io.NopCloser(io.MultiReader(strings.NewReader("he"), iotest.ErrReader(io.ErrUnexpectedEOF))), n, sum, nil
}

// TestFetchLostBlocks: content with a gap under a valid lease holds the job, like
// content that fails its checksum.
func TestFetchLostBlocks(t *testing.T) {
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store { return lostBlocks{s} })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	_, qid := in.accept("hello\r\n", "b@y.test")
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease

	_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, &l)

	if _, code := de.fetch(l.Token); code != queuewire.CodeIntegrity {
		t.Fatalf("content with a gap: %q", code)
	}

	if j, _ := f.store.Job(queue.QueueID(qid)); !j.Held {
		t.Error("the job is not held")
	}
}

func TestFetchIntegrity(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	_, qid := in.accept("hello\r\n", "b@y.test")

	if err := os.WriteFile(filepath.Join(f.spool, "content", qid), []byte("hellO\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease

	_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, &l)

	if _, code := de.fetch(l.Token); code != queuewire.CodeIntegrity {
		t.Fatalf("corrupted content: %q", code)
	}

	// The job is held: after the report and the backoff no new lease
	// starts, and the hold survives a restart.
	_, _ = de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{{Recipient: 0, Outcome: queuewire.OutcomeDeferred}}}, nil)

	f.stop()
	_ = f.store.Close()

	st, err := filestore.Open(filestore.Config{Dir: f.spool, Clock: f.clk, Retry: policy, Rand: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}

	f.store = st
	f.start()
	f.clk.Advance(time.Hour)

	if j, _ := st.Job(queue.QueueID(qid)); !j.Held {
		t.Fatal("hold lost across restart")
	}

	// Time on hold never ends the recipient (ARCHITECTURE §5, M2.3).
	f.clk.Advance(policy.MaxAge + time.Hour)

	if err := st.Expire(); err != nil {
		t.Fatal(err)
	}

	if j, _ := st.Job(queue.QueueID(qid)); j.Rcpts[0].State.Final() || !j.Held {
		t.Fatalf("held recipient after its old lifetime: %+v", j.Rcpts[0])
	}

	de = f.dial(f.deliveP, queuewire.RoleDeliver)
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("held job reserved: %s", op)
	}
}

func TestLimits(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 10, PerRoute: 2, PerDomain: 1})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	in.accept("1\r\n", "a@one.test")
	in.accept("2\r\n", "b@one.test", "c@two.test")
	in.accept("3\r\n", "d@three.test")

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l1, l2 queuewire.Lease

	_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, &l1)
	_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, &l2)

	// A domain is never in two leases at once (limit 1): a bundle keeps
	// only recipients whose domain has room.
	domains := map[string]int{}

	for _, l := range []queuewire.Lease{l1, l2} {
		seen := map[string]bool{}

		for _, r := range l.Recipients {
			if d := queue.Domain(r.Address); !seen[d] {
				seen[d] = true
				domains[d]++
			}
		}
	}

	for d, n := range domains {
		if n > 1 {
			t.Fatalf("domain %s leased %d times", d, n)
		}
	}

	// The route is at its limit of two.
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("route limit: %s", op)
	}
}

func TestMaxActive(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 1})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	in.accept("1\r\n", "a@one.test")
	in.accept("2\r\n", "b@two.test")

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, nil)

	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("max active at the boundary: %s", op)
	}
}

// With one slot, new work and retries alternate 3:1 by the durable
// cursor over full cycles, and the cursor survives a restart.
func TestNewRetryRatio(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 1})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	// Four retries: lease and defer each once.
	for i := range 4 {
		in.accept("r\r\n", "r@retry.test")

		var l queuewire.Lease
		if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease {
			t.Fatalf("retry setup %d: %s", i, op)
		}

		_, _ = de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{{Recipient: l.Recipients[0].Index, Outcome: queuewire.OutcomeDeferred}}}, nil)
	}

	for range 12 {
		in.accept("n\r\n", "n@new.test")
	}

	f.clk.Advance(5 * time.Minute) // the retries are due

	var pattern strings.Builder

	for k := range 8 {
		if k == 4 {
			// Restart between cycles: the cursor is durable.
			f.stop()
			in = f.restart()
			de = f.dial(f.deliveP, queuewire.RoleDeliver)
		}

		var l queuewire.Lease
		if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease {
			t.Fatalf("reserve %d: %s", k, op)
		}

		if strings.HasPrefix(l.Recipients[0].Address, "r@") {
			pattern.WriteByte('R')
		} else {
			pattern.WriteByte('N')
		}

		_, _ = de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{{Recipient: l.Recipients[0].Index, Outcome: queuewire.OutcomeRelayed}}}, nil)
	}

	// The cursor stood at 4 after the setup: positions 4..11.
	if pattern.String() != "NNNRNNNR" {
		t.Fatalf("pattern %s", pattern.String())
	}

	_ = in
}

func (f *fixture) restart() *client {
	f.t.Helper()

	_ = f.store.Close()

	st, err := filestore.Open(filestore.Config{Dir: f.spool, Clock: f.clk, Retry: policy, Rand: func() float64 { return 0 }})
	if err != nil {
		f.t.Fatal(err)
	}

	f.store = st
	f.start()

	return f.dial(f.ingestP, queuewire.RoleCleanup)
}

func TestWithinDomains(t *testing.T) {
	c := filestore.Candidate{Rcpts: []int{0, 1, 2}, Addrs: []string{"a@One.test", "b@two.test", "c@one.test"}}
	withinDomains(&c, map[string]int{"one.test": 1}, 1)

	if len(c.Rcpts) != 1 || c.Rcpts[0] != 1 || c.Addrs[0] != "b@two.test" {
		t.Fatalf("%+v", c)
	}

	c = filestore.Candidate{Rcpts: []int{0, 1, 2}, Addrs: []string{"a@One.test", "b@two.test", "c@one.test"}}
	withinDomains(&c, map[string]int{"one.test": 1}, 2)

	if len(c.Rcpts) != 3 {
		t.Fatalf("below the limit: %+v", c)
	}
}

// TestFirstDomain (M3.4 WP-2b): a lease of an mx route carries the
// recipients of one domain; the others stay due.
func TestFirstDomain(t *testing.T) {
	c := filestore.Candidate{Rcpts: []int{0, 1, 2, 3}, Addrs: []string{"a@One.test", "b@two.test", "c@one.TEST", "d@three.test"}}
	firstDomain(&c)

	if !slices.Equal(c.Rcpts, []int{0, 2}) || !slices.Equal(c.Addrs, []string{"a@One.test", "c@one.TEST"}) {
		t.Fatalf("%+v", c)
	}

	empty := filestore.Candidate{}
	firstDomain(&empty)
}

func TestRetryTurn(t *testing.T) {
	for cursor, want := range []bool{false, false, false, true, false} {
		if retryTurn(int64(cursor)) != want {
			t.Fatalf("cursor %d", cursor)
		}
	}
}

// bulk publishes n messages straight into the store, faster than the
// protocol; with retry each recipient is attempted and deferred once.
func (f *fixture) bulk(n int, rcpt string, retry bool) {
	f.t.Helper()

	e := queue.Envelope{From: "a@x.test", Recipients: []queue.Recipient{{Original: rcpt, Effective: rcpt, Route: "relay"}}}

	for range n {
		acc := queue.NewAcceptanceID()
		if _, err := f.store.Prepare(acc, f.clk.Now().Add(time.Hour)); err != nil {
			f.t.Fatal(err)
		}

		if _, _, err := f.store.WriteContent(acc, strings.NewReader("x\r\n")); err != nil {
			f.t.Fatal(err)
		}

		if _, err := f.store.Publish(acc, e, 3, sum("x\r\n"), policy); err != nil {
			f.t.Fatal(err)
		}
	}

	if !retry {
		return
	}

	for {
		cs := f.store.Select(1, func(c *filestore.Candidate) bool { return !c.Retry })
		if len(cs) == 0 {
			return
		}

		l, err := f.store.Lease(cs[0])
		if err != nil {
			f.t.Fatal(err)
		}

		if err := f.store.Report(queue.Token(l.Token), []queue.Result{{Recipient: l.Rcpts[0], Outcome: queue.OutcomeDeferred}}); err != nil {
			f.t.Fatal(err)
		}
	}
}

// A backlog of due retries larger than any window does not hide new mail
// at a "new" position, nor new mail a retry.
func TestNoStarvationBehindBacklog(t *testing.T) {
	f := newFixture(t, Limits{})
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	f.bulk(300, "r@retry.test", true)
	f.clk.Advance(5 * time.Minute) // retries due
	f.bulk(1, "n@new.test", false)

	for f.store.Cursor()%4 == 3 {
		f.bulk(1, "pad@new.test", false)

		var l queuewire.Lease

		_, _ = de.call(queuewire.OpReserve, queuewire.Reserve{}, &l)
	}

	var l queuewire.Lease
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || l.Recipients[0].Address != "n@new.test" {
		t.Fatalf("new mail behind retries: %s %+v", op, l.Recipients)
	}
}

// A destination at its limit with a large backlog does not block work for
// other destinations.
func TestBlockedDestinationSkipped(t *testing.T) {
	f := newFixture(t, Limits{PerDomain: 1})
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	f.bulk(300, "s@slow.test", false)

	var first queuewire.Lease
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &first); op != queuewire.OpLease {
		t.Fatalf("first: %s", op)
	}

	f.clk.Advance(time.Second)
	f.bulk(1, "f@fast.test", false)

	var l queuewire.Lease
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || l.Recipients[0].Address != "f@fast.test" {
		t.Fatalf("other destination: %s %+v", op, l.Recipients)
	}
}

// An envelope at the recipient limit with maximum-length addresses is
// published through batches; a malformed one is refused (N5).
func TestLargeEnvelope(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	const n = 1000

	local := strings.Repeat("l", 64)
	rcpts := make([]queuewire.Recipient, 0, n)

	for i := range n {
		addr := fmt.Sprintf("%s%04d@%s.test", local, i, strings.Repeat("d", queuewire.MaxAddress-len(local)-4-6))
		rcpts = append(rcpts, queuewire.Recipient{Original: addr, Effective: addr, Route: strings.Repeat("r", queuewire.MaxRoute)})
	}

	if len(rcpts[0].Effective) != queuewire.MaxAddress {
		t.Fatalf("address length %d", len(rcpts[0].Effective))
	}

	publish := func(rs []queuewire.Recipient) (string, string) {
		acc := queuewire.NewID()

		var p queuewire.Prepared
		if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, &p); op != queuewire.OpPrepared {
			t.Fatalf("prepare: %s", code)
		}

		in.stream(acc, "x\r\n", 3, sum("x\r\n"))

		if op, code := in.read(nil); op != queuewire.OpStored {
			t.Fatalf("content: %s", code)
		}

		total := len(rs)

		for len(rs) > queuewire.MaxRecipientsPerFrame {
			in.send(queuewire.OpRecipients, queuewire.Recipients{Acceptance: acc, Recipients: rs[:queuewire.MaxRecipientsPerFrame]})
			rs = rs[queuewire.MaxRecipientsPerFrame:]
		}

		return in.call(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: queuewire.Envelope{From: "a@x.test", Recipients: rs}, RecipientCount: total, Length: 3, SHA256: sum("x\r\n")}, nil)
	}

	if op, code := publish(rcpts); op != queuewire.OpReleased {
		t.Fatalf("large envelope: %s %s", op, code)
	}

	// Every lease of the large job fits a frame.
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease
	if op, code := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || len(l.Recipients) != queue.MaxBundle {
		t.Fatalf("lease: %s %s", op, code)
	}

	bad := []queuewire.Recipient{{Original: "a@x.test", Effective: "a@x.test"}}
	if op, code := publish(bad); op != queuewire.OpError || code != queuewire.CodeProtocol {
		t.Fatalf("empty route: %s %s", op, code)
	}

	bad = []queuewire.Recipient{{Original: "a@x.test", Effective: "a\r\n@x.test", Route: "relay"}}
	if op, code := publish(bad); op != queuewire.OpError || code != queuewire.CodeProtocol {
		t.Fatalf("control character: %s %s", op, code)
	}
}

// A Publish whose batches were consumed by a refused attempt cannot
// publish a partial list; JSON escaping does not grow a
// lease beyond one frame (Q2).
func TestBatchesNotPartial(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	acc := queuewire.NewID()
	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	in.stream(acc, "x\r\n", 3, sum("x\r\n"))

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("content: %s", code)
	}

	amp := strings.Repeat("&", 230)

	var batch []queuewire.Recipient

	for i := range queuewire.MaxRecipientsPerFrame {
		a := fmt.Sprintf("%s%02d@x.test", amp, i)
		batch = append(batch, queuewire.Recipient{Original: a, Effective: a, Route: "relay"})
	}

	in.send(queuewire.OpRecipients, queuewire.Recipients{Acceptance: acc, Recipients: batch})

	own := wireEnv("last@x.test")
	pub := queuewire.Publish{Acceptance: acc, Envelope: own, RecipientCount: 51, Length: 3, SHA256: sum("x\r\nwrong")}

	if _, code := in.call(queuewire.OpPublish, pub, nil); code != queuewire.CodeConflict {
		t.Fatalf("wrong checksum: %s", code)
	}

	pub.SHA256 = sum("x\r\n")
	if _, code := in.call(queuewire.OpPublish, pub, nil); code != queuewire.CodeProtocol {
		t.Fatalf("publish without its batches: %s", code)
	}

	in.send(queuewire.OpRecipients, queuewire.Recipients{Acceptance: acc, Recipients: batch})

	if op, code := in.call(queuewire.OpPublish, pub, nil); op != queuewire.OpReleased {
		t.Fatalf("complete publish: %s", code)
	}

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease
	if op, code := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || len(l.Recipients) != queue.MaxBundle {
		t.Fatalf("lease with escaped characters: %s %s %d", op, code, len(l.Recipients))
	}
}

// After a stop no new lease starts, but a worker in flight can still
// report on its connection until its lease ends.
func TestDrainLetsLeasesReport(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()

	f.drain = 10 * time.Second
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	in.accept("a\r\n", "a@x.test")
	in.accept("b\r\n", "b@x.test")

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease
	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease {
		t.Fatalf("reserve: %s", op)
	}

	t0 := time.Now()

	f.cancel()

	time.Sleep(100 * time.Millisecond)

	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("lease granted while draining: %s", op)
	}

	if op, code := de.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: []queuewire.Result{{Recipient: 0, Outcome: queuewire.OutcomeRelayed}}}, nil); op != queuewire.OpReported {
		t.Fatalf("report while draining: %s %s", op, code)
	}

	<-f.done
	f.cancel = nil

	if time.Since(t0) > 5*time.Second {
		t.Fatalf("drain did not end with the last lease: %v", time.Since(t0))
	}
}

// The request timeout bounds each content frame, not the transfer: a
// slow but steady content stream longer than the timeout is stored;
// a stall longer than it still ends the request.
func TestSlowContentStored(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()

	// 8 frames 150 ms apart take 1.2 s, twice the timeout; the gap
	// leaves headroom for a slow race-enabled CI runner (it failed there
	// once at 300 ms).
	f.request = 600 * time.Millisecond
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	acc := queuewire.NewID()
	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	chunk := strings.Repeat("z", ipc.MaxContent-2) + "\r\n"
	_ = in.c.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: acc})

	var all strings.Builder

	for range 8 {
		_ = in.c.WriteContent([]byte(chunk))
		_ = in.c.Flush()

		all.WriteString(chunk)
		time.Sleep(150 * time.Millisecond)
	}

	_ = in.c.WriteMessage(queuewire.OpEnd, queuewire.End{Length: int64(all.Len()), SHA256: sum(all.String())})
	_ = in.c.Flush()

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("slow content: %s %s", op, code)
	}

	_ = in.c.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: queuewire.NewID()})
	_ = in.c.WriteContent([]byte(chunk))
	_ = in.c.Flush()

	time.Sleep(2 * time.Second)

	if _, err := in.c.ReadMessage(); err == nil {
		t.Fatal("stalled content kept the request open")
	}
}

// unknownPublish applies Publish and then reports an unknown outcome, as
// a database whose commit reply was lost.
type unknownPublish struct{ queue.Store }

func (u unknownPublish) Publish(ctx context.Context, acc queue.AcceptanceID, env queue.Envelope, n int64, sum string, p queue.RetryPolicy) (queue.QueueID, error) {
	if _, err := u.Store.Publish(ctx, acc, env, n, sum, p); err != nil {
		return "", err
	}

	return "", queue.ErrUnknownOutcome
}

// An unknown outcome gets no reply: the connection closes, and cleanup
// resolves it as a lost reply through Clarify.
func TestUnknownOutcomeClosesWithoutReply(t *testing.T) {
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store { return unknownPublish{s} })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	content := "Subject: t\r\n\r\nbody\r\n"
	acc := queuewire.NewID()

	var p queuewire.Prepared
	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, &p); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	in.stream(acc, content, int64(len(content)), sum(content))

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("content: %s %s", op, code)
	}

	in.send(queuewire.OpPublish, queuewire.Publish{Acceptance: acc, Envelope: wireEnv("b@y.test"), RecipientCount: 1, Length: int64(len(content)), SHA256: sum(content)})

	_ = in.c.SetDeadline(time.Now().Add(5 * time.Second))

	if m, err := in.c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("reply to an unknown outcome: %+v %v", m, err)
	}

	again := f.dial(f.ingestP, queuewire.RoleCleanup)

	var st queuewire.State
	if op, _ := again.call(queuewire.OpClarify, queuewire.Clarify{Acceptance: acc, SHA256: sum(content)}, &st); op != queuewire.OpState || st.State != queuewire.StateReleased || st.QueueID != p.QueueID {
		t.Fatalf("clarify: %s %+v", op, st)
	}
}

// failedActive is a store that has failed.
type failedActive struct{ queue.Store }

func (failedActive) Active(context.Context) ([]queue.ActiveLease, error) { return nil, queue.ErrFailed }

// After a store failure the drain does not wait for leases that can no
// longer report.
func TestDrainEndsOnStoreFailure(t *testing.T) {
	s := New(Config{Store: failedActive{}, Drain: 10 * time.Second})
	begin := time.Now()

	s.drain()

	if took := time.Since(begin); took > time.Second {
		t.Fatalf("drain after a store failure took %v", took)
	}
}

// The wire reason of a hold-stopped attempt is the store's.
func TestReasonHeldMatches(t *testing.T) {
	if queuewire.ReasonHeld != queue.ReasonHeld {
		t.Fatalf("wire %q, store %q", queuewire.ReasonHeld, queue.ReasonHeld)
	}
}

// A lease whose recipients carry long DSN parameters is cut to one
// control frame; the rest follow in a later lease.
func TestLeaseFitsFrame(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	acc := queuewire.NewID()
	if op, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: acc, Deadline: start.Add(time.Hour)}, nil); op != queuewire.OpPrepared {
		t.Fatalf("prepare: %s", code)
	}

	in.stream(acc, "x\r\n", 3, sum("x\r\n"))

	if op, code := in.read(nil); op != queuewire.OpStored {
		t.Fatalf("content: %s", code)
	}

	long := "rfc822;" + strings.Repeat("\\", 490)

	var all []queuewire.Recipient

	for i := range queue.MaxBundle {
		a := fmt.Sprintf("%s%02d@x.test", strings.Repeat("\\", 200), i)
		all = append(all, queuewire.Recipient{Original: a, Effective: a, Route: "relay",
			Via: []queuewire.Via{{Origin: i, Address: a, Notify: "SUCCESS,FAILURE,DELAY", ORCPT: long}}})
	}

	for b := range slices.Chunk(all, 10) {
		in.send(queuewire.OpRecipients, queuewire.Recipients{Acceptance: acc, Recipients: b})
	}

	pub := queuewire.Publish{Acceptance: acc, Envelope: wireEnv(), RecipientCount: queue.MaxBundle, Length: 3, SHA256: sum("x\r\n")}
	pub.Envelope.Recipients = nil

	if op, code := in.call(queuewire.OpPublish, pub, nil); op != queuewire.OpReleased {
		t.Fatalf("publish: %s", code)
	}

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var l queuewire.Lease
	if op, code := de.call(queuewire.OpReserve, queuewire.Reserve{}, &l); op != queuewire.OpLease || len(l.Recipients) == 0 || len(l.Recipients) >= queue.MaxBundle {
		t.Fatalf("lease: %s %s %d", op, code, len(l.Recipients))
	}
}
