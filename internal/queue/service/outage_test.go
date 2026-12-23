//go:build unix

package service

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

func res(outcome queue.Outcome, reasons ...string) []queue.Result {
	out := make([]queue.Result, len(reasons))
	for i, r := range reasons {
		out[i] = queue.Result{Recipient: i, Outcome: outcome, Reason: r}
	}

	return out
}

var (
	failed  = res(queue.OutcomeDeferred, queuewire.ReasonConnect)
	success = res(queue.OutcomeRelayed, "smtp.final")
)

// The endpoint verdict needs positive evidence either way (P3).
func TestClassify(t *testing.T) {
	for _, c := range []struct {
		name string
		res  []queue.Result
		want verdict
	}{
		{"dial", failed, endpointFailure},
		{"greeting refused permanently", res(queue.OutcomeFailed, queuewire.ReasonGreeting), endpointFailure},
		{"hello", res(queue.OutcomeDeferred, queuewire.ReasonHello, queuewire.ReasonHello), endpointFailure},
		{"relayed", success, endpointSuccess},
		{"mailbox rejection", res(queue.OutcomeFailed, "smtp.rcpt"), endpointSuccess},
		{"uncertain final reply", res(queue.OutcomeUncertain, "smtp.final"), endpointSuccess},
		{"one past the handshake", []queue.Result{{Outcome: queue.OutcomeDeferred, Reason: queuewire.ReasonConnect}, {Outcome: queue.OutcomeDeferred, Reason: "smtp.mail"}}, endpointSuccess},
		{"resolution", res(queue.OutcomeDeferred, queuewire.ReasonResolve), neutral},
		{"cancelled dial", res(queue.OutcomeDeferred, queuewire.ReasonCancelled), neutral},
		{"queue unavailable", res(queue.OutcomeDeferred, "queue.unavailable"), neutral},
		{"held stop", res(queue.OutcomeDeferred, queue.ReasonHeld), neutral},
		{"local address", res(queue.OutcomeFailed, "client.address"), neutral},
		{"unknown route", res(queue.OutcomeDeferred, "route.unknown"), neutral},
		{"unknown reason", res(queue.OutcomeDeferred, "something.new"), neutral},
		{"local check and dial", []queue.Result{{Outcome: queue.OutcomeFailed, Reason: "client.address"}, {Outcome: queue.OutcomeDeferred, Reason: queuewire.ReasonConnect}}, endpointFailure},
		{"only local", res(queue.OutcomeFailed, "client.local"), neutral},
	} {
		if got := classify(c.res); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

type outageLog struct {
	mu     sync.Mutex
	pauses int
	probes []string
}

func newTable(threshold, probes int) (*outages, *outageLog) {
	log := &outageLog{}

	return newOutages(Outage{
		Threshold: threshold, Pause: time.Minute, MaxProbes: probes,
		OnPause: func(string, time.Time) { log.mu.Lock(); log.pauses++; log.mu.Unlock() },
		OnProbe: func(_, r string) { log.mu.Lock(); log.probes = append(log.probes, r); log.mu.Unlock() },
	}), log
}

// The table's state machine (ARCHITECTURE "Target outage control").
func TestOutageTable(t *testing.T) {
	o, log := newTable(3, 1)
	now := start

	// A success in between resets the count; neutral results never count.
	o.report("dead", "t1", failed, now)
	o.report("dead", "t2", failed, now)
	o.report("dead", "t3", success, now)
	o.report("dead", "t4", failed, now)
	o.report("dead", "t5", failed, now)
	o.report("dead", "t6", res(queue.OutcomeDeferred, queuewire.ReasonResolve), now)

	if !o.allow("dead", now) || log.pauses != 0 {
		t.Fatal("paused before the threshold")
	}

	o.report("dead", "t7", failed, now)

	if o.allow("dead", now) || log.pauses != 1 || !o.allow("live", now) {
		t.Fatalf("after the threshold: pauses %d", log.pauses)
	}

	// Late failures of attempts started before the pause neither renew it
	// nor count a second pause.
	o.report("dead", "t8", failed, now.Add(50*time.Second))

	if o.allow("dead", now.Add(59*time.Second)) || !o.allow("dead", now.Add(time.Minute)) || log.pauses != 1 {
		t.Fatal("a late failure moved the pause")
	}

	probeCycle(t, o, now.Add(time.Minute))

	if strings.Join(log.probes, ",") != "failure,lost,lost,success" {
		t.Fatalf("probe results %v", log.probes)
	}
}

// probeCycle runs probes on a paused route whose pause ends at at.
func probeCycle(t *testing.T, o *outages, at time.Time) {
	t.Helper()

	// After the pause: one probe at a time.
	o.granted("dead", "p1", at)

	if o.allow("dead", at) {
		t.Fatal("second probe admitted")
	}

	// A probe failure renews the pause.
	o.report("dead", "p1", failed, at)

	if o.allow("dead", at.Add(59*time.Second)) || !o.allow("dead", at.Add(time.Minute)) {
		t.Fatal("probe failure did not renew")
	}

	// A neutral probe and a lost probe free the slot without a verdict.
	at = at.Add(time.Minute)
	o.granted("dead", "p2", at)
	o.report("dead", "p2", res(queue.OutcomeDeferred, queue.ReasonHeld), at)

	if !o.allow("dead", at) {
		t.Fatal("neutral probe kept its slot")
	}

	o.granted("dead", "p3", at)
	o.lost("dead", "p3")

	if !o.allow("dead", at) {
		t.Fatal("lost probe kept its slot")
	}

	// A report of an unknown token changes nothing.
	o.report("dead", "zz", res(queue.OutcomeDeferred, queuewire.ReasonResolve), at)

	if !o.allow("dead", at) || len(o.targets) != 1 {
		t.Fatal("an unknown neutral report changed the table")
	}

	// A probe success clears the endpoint.
	o.granted("dead", "p4", at)
	o.report("dead", "p4", success, at)

	if !o.allow("dead", at) || len(o.targets) != 0 {
		t.Fatal("success did not clear")
	}
}

// A late success from an attempt that began before the pause clears it.
func TestOutageLateSuccess(t *testing.T) {
	o, _ := newTable(1, 1)
	o.report("dead", "t1", failed, start)

	if o.allow("dead", start) {
		t.Fatal("not paused")
	}

	o.report("dead", "t2", success, start.Add(time.Second))

	if !o.allow("dead", start.Add(time.Second)) {
		t.Fatal("late success did not clear")
	}
}

// Concurrent failures crossing the threshold pause once.
func TestOutageConcurrentThreshold(t *testing.T) {
	o, log := newTable(3, 1)

	var wg sync.WaitGroup

	for i := range 20 {
		wg.Go(func() { o.report("dead", queue.Token(string(rune('a'+i))), failed, start) })
	}

	wg.Wait()

	if log.pauses != 1 {
		t.Fatalf("pauses %d", log.pauses)
	}
}

// publish puts one message for rcpt on route straight into the store.
func (f *fixture) publishOn(route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	return f.publishEnvOn(queue.Envelope{From: "a@x.test"}, route, rcpts...)
}

// publishEnvOn is publishOn with the envelope e.
func (f *fixture) publishEnvOn(e queue.Envelope, route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	for _, rcpt := range rcpts {
		e.Recipients = append(e.Recipients, queue.Recipient{Original: rcpt, Effective: rcpt, Route: route})
	}

	acc := queue.NewAcceptanceID()

	if _, err := f.store.Prepare(acc, f.clk.Now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	if _, _, err := f.store.WriteContent(acc, strings.NewReader("x\r\n")); err != nil {
		f.t.Fatal(err)
	}

	qid, err := f.store.Publish(acc, e, 3, sum("x\r\n"), policy)
	if err != nil {
		f.t.Fatal(err)
	}

	return qid
}

func (c *client) reserve() (queuewire.Lease, bool) {
	c.t.Helper()
	c.send(queuewire.OpReserve, queuewire.Reserve{})

	_ = c.c.SetDeadline(time.Now().Add(5 * time.Second))

	m, err := c.c.ReadMessage()
	if err != nil {
		c.t.Fatal(err)
	}

	var l queuewire.Lease
	if m.Op != queuewire.OpLease {
		return l, false
	}

	if err := ipc.DecodeBody(m, &l); err != nil {
		c.t.Fatal(err)
	}

	return l, true
}

func (c *client) reportAll(l queuewire.Lease, outcome, reason string) {
	c.t.Helper()

	var rs []queuewire.Result
	for _, r := range l.Recipients {
		rs = append(rs, queuewire.Result{Recipient: r.Index, Outcome: outcome, Reason: reason})
	}

	if op, code := c.call(queuewire.OpReport, queuewire.Report{Token: l.Token, Results: rs}, nil); op != queuewire.OpReported {
		c.t.Fatalf("report: %s %s", op, code)
	}
}

func outageFixture(t *testing.T, lim Limits) *fixture {
	t.Helper()

	f := newFixture(t, lim)
	f.stop()
	f.outage = Outage{Threshold: 3, Pause: time.Minute, MaxProbes: 1}
	f.start()

	return f
}

// A paused route is skipped before Lease: no attempt, no cursor step, due
// times kept; an unrelated route keeps delivering. After the pause one
// probe runs; a lost probe frees its slot at lease expiry; a probe success
// reopens the route (ARCHITECTURE "Target outage control", M2.4).
func TestPausedRoute(t *testing.T) {
	f := outageFixture(t, Limits{})
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	var dead []queue.QueueID
	for range 3 {
		dead = append(dead, f.publishOn("dead", "d@dead.test"))
	}

	for range 3 {
		l, ok := de.reserve()
		if !ok {
			t.Fatal("setup lease")
		}

		de.reportAll(l, queuewire.OutcomeDeferred, queuewire.ReasonConnect)
	}

	f.clk.Advance(5 * time.Minute) // retries due, pause (1m) over
	// One more failing probe pauses again now.
	l, ok := de.reserve()
	if !ok {
		t.Fatal("probe")
	}

	if _, ok := de.reserve(); ok {
		t.Fatal("second probe")
	}

	de.reportAll(l, queuewire.OutcomeDeferred, queuewire.ReasonConnect)

	// Paused: only the unrelated route is leased; the cursor and the dead
	// recipients stay as they were.
	before, attempts := f.store.Cursor(), f.attempts(dead)

	f.publishOn("live", "l@live.test")

	l, ok = de.reserve()
	if !ok || l.Route != "live" {
		t.Fatalf("unrelated route: %v %+v", ok, l)
	}

	de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")

	if _, ok := de.reserve(); ok {
		t.Fatal("paused route leased")
	}

	if f.store.Cursor() != before+1 || f.attempts(dead) != attempts {
		t.Fatalf("skipping spent: cursor %d -> %d, attempts %v -> %v", before, f.store.Cursor(), attempts, f.attempts(dead))
	}

	f.crashedProbe(de)
}

// crashedProbe: after the pause a probe whose worker dies frees its slot
// when the lease expires; the next probe succeeds and reopens the route.
func (f *fixture) crashedProbe(de *client) {
	t := f.t

	f.clk.Advance(time.Minute)

	if _, ok := de.reserve(); !ok {
		t.Fatal("probe after the pause")
	}

	if _, ok := de.reserve(); ok {
		t.Fatal("probe bound")
	}

	f.clk.Advance(queue.LeaseDuration + time.Second)

	if err := f.store.Expire(); err != nil {
		t.Fatal(err)
	}

	l, ok := de.reserve()
	if !ok {
		t.Fatal("probe slot not reclaimed")
	}

	de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")

	// Reopened: the remaining dead recipients, once due, flow freely.
	f.clk.Advance(policy.MaxInterval)

	n := 0

	for {
		l, ok := de.reserve()
		if !ok {
			break
		}

		n++

		de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")
	}

	if n != 2 {
		t.Fatalf("route not reopened: %d leases", n)
	}
}

// With only paused retries due at a retry turn, new work takes the slot
// and owes nothing afterwards (ARCHITECTURE "Delivery slots").
func TestPausedRetryTurn(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 1})
	f.stop()
	f.outage = Outage{Threshold: 3, Pause: 10 * time.Minute, MaxProbes: 1}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	for range 3 {
		f.publishOn("dead", "d@dead.test")
	}

	for range 3 {
		l, _ := de.reserve()
		de.reportAll(l, queuewire.OutcomeDeferred, queuewire.ReasonConnect)
	}

	for range 8 {
		f.publishOn("live", "l@live.test")
	}

	f.clk.Advance(5 * time.Minute) // the retries are due, the pause runs to 10m

	if c := f.store.Cursor(); c != 3 {
		t.Fatalf("cursor %d, want a retry turn", c)
	}

	var pattern strings.Builder

	for range 4 {
		l, ok := de.reserve()
		if !ok {
			t.Fatal("live work idle")
		}

		pattern.WriteString(l.Route[:1])
		de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")
	}

	// Reopened at the next retry turn: the retry goes first, no catch-up.
	f.clk.Advance(5 * time.Minute)

	for range 4 {
		l, ok := de.reserve()
		if !ok {
			t.Fatal("idle")
		}

		pattern.WriteString(l.Route[:1])
		de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")
	}

	if pattern.String() != "lllldlll" {
		t.Fatalf("pattern %s", pattern.String())
	}
}

func (f *fixture) attempts(qids []queue.QueueID) int64 {
	var n int64

	for _, qid := range qids {
		j, _ := f.store.Job(qid)
		for _, r := range j.Rcpts {
			n += r.Attempts
		}
	}

	return n
}

// loseOnce makes the n-th Lease lose its race.
type loseOnce struct {
	queue.Store
	mu   sync.Mutex
	n    int
	lost int
}

func (s *loseOnce) Lease(ctx context.Context, c queue.Candidate) (queue.Lease, error) {
	s.mu.Lock()
	s.n++
	lose := s.n == 6
	s.mu.Unlock()

	if lose {
		s.mu.Lock()
		s.lost++
		s.mu.Unlock()

		return queue.Lease{}, queue.ErrNotDue
	}

	return s.Store.Lease(ctx, c)
}

// With one slot and both classes runnable, five completed cycles give
// N,N,N,R each; a lease lost to a race spends no step (milestone M2.4).
func TestNewRetryRatioCycles(t *testing.T) {
	var lw *loseOnce

	f := newWrappedFixture(t, Limits{MaxActive: 1}, func(s queue.Store) queue.Store {
		lw = &loseOnce{Store: s}

		return lw
	})

	f.bulk(6, "r@retry.test", true)
	f.clk.Advance(5 * time.Minute)
	f.bulk(20, "n@new.test", false)

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	start := f.store.Cursor()

	if start%4 != 2 {
		t.Fatalf("cursor %d", start)
	}

	var pattern strings.Builder

	for range 22 {
		l, ok := de.reserve()
		if !ok {
			t.Fatal("idle with both classes runnable")
		}

		pattern.WriteByte(strings.ToUpper(l.Recipients[0].Address[:1])[0])
		de.reportAll(l, queuewire.OutcomeRelayed, "smtp.final")
	}

	// Positions 6..27: N R, then five cycles N N N R.
	if got := pattern.String(); got != "NR"+strings.Repeat("NNNR", 5) {
		t.Fatalf("pattern %s", got)
	}

	if f.store.Cursor() != start+22 || lw.lost != 1 {
		t.Fatalf("cursor %d -> %d, lost %d", start, f.store.Cursor(), lw.lost)
	}
}

// A 500-recipient message on one route takes at most four slots at once
// and bundles of at most 50; another message still gets a slot, and the
// remaining recipients keep their due time (ARCHITECTURE "Resource
// protection for large messages", milestone M2.4).
func TestLargeFanout(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 8})
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	e := queue.Envelope{From: "a@x.test"}

	for i := range 500 {
		a := fmt.Sprintf("u%d@d%d.test", i, i)
		e.Recipients = append(e.Recipients, queue.Recipient{Original: a, Effective: a, Route: "relay"})
	}

	acc := queue.NewAcceptanceID()
	if _, err := f.store.Prepare(acc, f.clk.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := f.store.WriteContent(acc, strings.NewReader("x\r\n")); err != nil {
		t.Fatal(err)
	}

	big, err := f.store.Publish(acc, e, 3, sum("x\r\n"), policy)
	if err != nil {
		t.Fatal(err)
	}

	other := f.publishOn("relay", "o@other.test")

	var leases []queuewire.Lease

	for {
		l, ok := de.reserve()
		if !ok {
			break
		}

		leases = append(leases, l)
	}

	of := map[string]int{}

	for _, l := range leases {
		of[l.QueueID]++

		if len(l.Recipients) > queue.MaxBundle {
			t.Fatalf("bundle of %d", len(l.Recipients))
		}
	}

	if of[string(big)] != queue.MaxSlotsPerMessage || of[string(other)] != 1 {
		t.Fatalf("slots per message %v", of)
	}

	j, _ := f.store.Job(big)

	waiting := 0

	for _, r := range j.Rcpts {
		if r.State == queue.StateReady && !r.Due.After(f.clk.Now()) {
			waiting++
		}
	}

	if waiting != 500-queue.MaxSlotsPerMessage*queue.MaxBundle {
		t.Fatalf("waiting recipients %d", waiting)
	}
}

// TestDetachedReport (M14.3): how a next hop fares that a scanner chose says
// nothing about the route's own, neither its failure nor its success.
func TestDetachedReport(t *testing.T) {
	o, _ := newTable(1, 1)
	s := &Service{cfg: Config{Clock: &stepClock{now: start}}, out: o}

	s.judge("r", queuewire.Report{Token: "t1", Detached: true}, failed)

	if !o.allow("r", start) {
		t.Error("another hop's failure paused the route")
	}

	s.judge("r", queuewire.Report{Token: "t2"}, failed)
	s.judge("r", queuewire.Report{Token: "t3", Detached: true}, success)

	if o.allow("r", start) {
		t.Error("another hop's success ended the pause")
	}
}
