package deliver

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

type budgetClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *budgetClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *budgetClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var (
	egressIP  = netip.MustParseAddr("192.0.2.11")
	perMinute = func(n int64) []Limit { return []Limit{{Window: time.Minute, Max: n}} }
)

func claims(domain string, n int, l []Limit) []Claim {
	out := make([]Claim, n)
	for i := range out {
		out[i] = Claim{Domain: domain, Limits: l}
	}

	return out
}

func granted(g []bool) (n int) {
	for _, ok := range g {
		if ok {
			n++
		}
	}

	return n
}

// TestBudgetPairs (ARCHITECTURE "Local delivery rates", first acceptance
// test): with room at the source, 25 recipients at a domain limited to 10
// a minute and 40 at one limited to 100 give exactly 10 and 40; the rest
// wait for the window; with 49 source slots no more than 49 go out; two
// domains with the same profile count separately.
func TestBudgetPairs(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}

	b, err := OpenBudgets(budgetDir(t), map[netip.Addr][]Limit{egressIP: perMinute(50)}, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	g, waits, r, err := b.Reserve(egressIP, append(claims("partner.example", 25, perMinute(10)), claims("shop.example", 40, perMinute(100))...))
	if err != nil {
		t.Fatal(err)
	}

	// The session ends at once: everything granted was sent.
	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	// 10 partner + 40 shop would be 50, but shop's 40 arrive after the
	// source total holds 10: 40 fit exactly.
	if p, s := granted(g[:25]), granted(g[25:]); p != 10 || s != 40 {
		t.Fatalf("granted partner %d, shop %d", p, s)
	}

	if !waits[10].Equal(clk.now().Add(time.Minute)) {
		t.Fatalf("wait %v", waits[10])
	}

	clk.add(time.Minute + time.Second)

	g, _, _, _ = b.Reserve(egressIP, append(claims("a.example", 30, perMinute(100)), claims("b.example", 30, perMinute(100))...))
	if n := granted(g); n != 50 {
		t.Fatalf("source total: %d granted, want 50", n)
	}

	if total, pair := b.Usage(egressIP, "a.example", time.Minute); total != 50 || pair != 30 {
		t.Fatalf("usage %d, %d", total, pair)
	}
}

// TestBudgetRelease (second acceptance test): four reserved, the fourth
// never written is released, three stay counted also after a restart;
// a connection lost before the first RCPT releases all.
func TestBudgetRelease(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	dir := budgetDir(t)

	b, err := OpenBudgets(dir, map[netip.Addr][]Limit{egressIP: perMinute(10)}, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	_, _, r, _ := b.Reserve(egressIP, claims("partner.example", 4, perMinute(10)))
	if err := b.Settle(r, []int{3}); err != nil {
		t.Fatal(err)
	}

	_, _, r2, _ := b.Reserve(egressIP, claims("partner.example", 4, perMinute(10)))
	_ = b.Settle(r2, []int{0, 1, 2, 3})

	if _, err := OpenBudgets(dir, nil, time.Minute, clk.now); err == nil {
		t.Fatal("second owner admitted")
	}

	_ = b.Close()

	b, err = OpenBudgets(dir, map[netip.Addr][]Limit{egressIP: perMinute(10)}, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	if total, pair := b.Usage(egressIP, "partner.example", time.Minute); total != 3 || pair != 3 {
		t.Fatalf("after a restart: %d, %d", total, pair)
	}

	// The window still holds them: 7 more fit, not 10.
	if g, _, _, _ := b.Reserve(egressIP, claims("other.example", 10, nil)); granted(g) != 7 {
		t.Fatalf("granted %d after a restart, want 7", granted(g))
	}
}

// TestBudgetWaitTime: a refused claim is due when enough of the oldest
// events leave the window.
func TestBudgetWaitTime(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}

	b, err := OpenBudgets(budgetDir(t), nil, time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	first := clk.now()
	_, _, r1, _ := b.Reserve(egressIP, claims("d.example", 2, perMinute(3)))
	_ = b.Settle(r1, nil)

	clk.add(20 * time.Second)

	_, _, r2, _ := b.Reserve(egressIP, claims("d.example", 1, perMinute(3)))
	_ = b.Settle(r2, nil)

	g, waits, _, _ := b.Reserve(egressIP, claims("d.example", 2, perMinute(3)))
	if granted(g) != 0 || !waits[0].Equal(first.Add(time.Minute)) || !waits[1].Equal(first.Add(time.Minute)) {
		t.Fatalf("granted %v, waits %v", g, waits)
	}

	clk.add(41 * time.Second)

	if g, _, _, _ := b.Reserve(egressIP, claims("d.example", 3, perMinute(3))); granted(g) != 2 {
		t.Fatalf("after the oldest left: %v", g)
	}
}

// TestBudgetDelivery: on a route whose domain profile allows two RCPT a
// minute, two of three recipients are relayed and the third waits
// without an attempt, due when the window has room; the peer sees two
// RCPT commands.
func TestBudgetDelivery(t *testing.T) {
	f := newFixture(t)

	var (
		mu    sync.Mutex
		rcpts int
	)

	p := &peer{rcpt: func(string) string {
		mu.Lock()
		rcpts++
		mu.Unlock()

		return "250 2.1.5 ok"
	}, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = b.Close() })

	qid := f.publish("a@example.test", message, "relay", "x@remote.test", "y@remote.test", "z@remote.test")
	f.delivererCfg(map[string]Route{"relay": {NextHop: addr, DefaultLimits: perMinute(2)}}, func(c *Config) { c.Budgets = b })

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[2].Reason == reasonBudgetWait
	})

	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("relayed: %+v", j.Rcpts)
	}

	w := j.Rcpts[2]
	if w.State.Final() || w.Attempts != 0 || w.Failures != 0 || w.Reason != reasonBudgetWait || w.Due.Before(time.Now().Add(50*time.Second)) {
		t.Fatalf("waiting recipient: %+v", w)
	}

	if total, pair := b.Usage(netip.MustParseAddr("127.0.0.1"), "remote.test", time.Minute); total != 0 || pair != 2 {
		t.Fatalf("usage %d, %d", total, pair)
	}

	mu.Lock()
	defer mu.Unlock()

	if rcpts != 2 {
		t.Fatalf("RCPT commands %d, want 2", rcpts)
	}
}

// TestBudgetUnconfigured: limits without counters defer without an
// attempt and send nothing.
func TestBudgetUnconfigured(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr, DefaultLimits: perMinute(2)}})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 }); j.Rcpts[0].Attempts != 0 || j.Rcpts[0].Reason != reasonBudgetUnavailable {
		t.Fatalf("recipient: %+v", j.Rcpts[0])
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.mails) != 0 {
		t.Fatal("MAIL sent without counters")
	}
}

// TestBudgetTornLine: a journal line without its newline was never
// synced and is ignored; a complete bad line refuses the open.
func TestBudgetTornLine(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, budgetJournal), []byte(`{"t":"2026-12-19T12:00:00Z","k":{"ip 192.0.2.11":1}}`+"\n"+`{"t":"2026`), 0o600); err != nil {
		t.Fatal(err)
	}

	now := func() time.Time { return time.Date(2026, 12, 19, 12, 0, 10, 0, time.UTC) }

	b, err := OpenBudgets(dir, nil, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}

	if total, _ := b.Usage(egressIP, "x", time.Minute); total != 1 {
		t.Fatalf("total %d", total)
	}

	_ = b.Close()

	if err := os.WriteFile(filepath.Join(dir, budgetJournal), []byte("{bad}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenBudgets(dir, nil, time.Minute, now); err == nil {
		t.Fatal("corrupt line accepted")
	}
}

// TestBudgetNoDial: with no room on the source the domain's
// last reservation used, a recipient waits without a connection.
func TestBudgetNoDial(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = b.Close() })

	if g, _, _, _ := b.Reserve(netip.MustParseAddr("127.0.0.1"), claims("remote.test", 2, perMinute(2))); granted(g) != 2 {
		t.Fatal("setup")
	}

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.delivererCfg(map[string]Route{"relay": {NextHop: addr, DefaultLimits: perMinute(2)}}, func(c *Config) { c.Budgets = b })

	if r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 || j.Rcpts[0].Reason != "" }).Rcpts[0]; r.Reason != reasonBudgetWait || r.Attempts != 0 {
		t.Fatalf("recipient: %+v", r)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conns != 0 {
		t.Fatalf("%d connections while the budget was full", p.conns)
	}
}

// TestBudgetKeptAcrossLimits: a restart with shorter or no
// limits keeps the events, so the next start with the hour limit sees
// them; the spellings of one domain share a counter.
func TestBudgetKeptAcrossLimits(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	dir := budgetDir(t)
	hour := []Limit{{Window: time.Hour, Max: 6}}

	b, err := OpenBudgets(dir, nil, time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	for _, d := range []string{"bücher.example", "xn--bcher-kva.example", "BÜCHER.example."} {
		if g, _, _, _ := b.Reserve(egressIP, claims(d, 3, hour)); granted(g) != map[string]int{"bücher.example": 3, "xn--bcher-kva.example": 3}[d] {
			t.Fatalf("%s: granted %v", d, g)
		}
	}

	_ = b.Close()

	for _, horizon := range []time.Duration{0, time.Minute} {
		clk.add(time.Minute)

		if b, err = OpenBudgets(dir, nil, horizon, clk.now); err != nil {
			t.Fatalf("reopen: %v", err)
		}

		_ = b.Close()
	}

	if b, err = OpenBudgets(dir, nil, time.Hour, clk.now); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	if g, _, _, _ := b.Reserve(egressIP, claims("bücher.example", 1, hour)); granted(g) != 0 {
		t.Fatal("a restart opened a fresh budget")
	}
}

// budgetDir is an initialized counter directory: an empty journal.
func budgetDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, budgetJournal), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// TestBudgetMissingJournal: a directory without its
// journal, as after a lost volume, does not open a fresh budget.
func TestBudgetMissingJournal(t *testing.T) {
	if _, err := OpenBudgets(t.TempDir(), nil, time.Minute, nil); !errors.Is(err, ErrNoCounters) {
		t.Fatalf("open without a journal: %v", err)
	}
}

// TestBudgetSlowSession: a reservation whose session
// outlasts the window keeps counting until it is settled, and its sent
// commands count from the settlement.
func TestBudgetSlowSession(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}

	b, err := OpenBudgets(budgetDir(t), nil, time.Second, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	l := []Limit{{Window: time.Second, Max: 2}}

	_, _, r, _ := b.Reserve(egressIP, claims("d.example", 2, l))

	clk.add(5 * time.Second) // a slow greeting and TLS handshake

	if g, _, _, _ := b.Reserve(egressIP, claims("d.example", 1, l)); granted(g) != 0 {
		t.Fatal("granted while an unsettled session still holds the window")
	}

	if err := b.Settle(r, []int{1}); err != nil {
		t.Fatal(err)
	}

	if _, pair := b.Usage(egressIP, "d.example", time.Second); pair != 1 {
		t.Fatalf("after settling: %d", pair)
	}

	if g, _, _, _ := b.Reserve(egressIP, claims("d.example", 2, l)); granted(g) != 1 {
		t.Fatalf("granted %v, want one", g)
	}
}

// TestBudgetCrashOpen: a reservation the last
// process never settled counts as sent when the counters open again, so
// a restart after its window does not reopen the capacity, and then
// ages out; a settlement replays as one line, including after a
// compaction.
func TestBudgetCrashOpen(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	dir := budgetDir(t)
	l := perMinute(1)

	b, err := OpenBudgets(dir, nil, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	_, _, r, _ := b.Reserve(egressIP, claims("settled.example", 1, l))
	_ = b.Settle(r, nil)
	_, _, _, _ = b.Reserve(egressIP, claims("crash.example", 1, l))

	clk.add(59 * time.Second)

	// A compaction while the reservation is open keeps it open.
	b.mu.Lock()
	err = b.compact(false)
	b.mu.Unlock()

	if err != nil {
		t.Fatal(err)
	}

	_ = b.Close() // the process ends without settling

	clk.add(2 * time.Second)

	if b, err = OpenBudgets(dir, nil, time.Minute, clk.now); err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	if g, _, _, _ := b.Reserve(egressIP, claims("crash.example", 1, l)); granted(g) != 0 {
		t.Fatal("an unsettled reservation was forgotten at the restart")
	}

	if g, _, _, _ := b.Reserve(egressIP, claims("settled.example", 1, l)); granted(g) != 1 {
		t.Fatal("a settled reservation counted twice")
	}

	// Counted from the restart, it ages out like a sent command and does
	// not hold the window for ever.
	clk.add(61 * time.Second)

	if g, _, _, _ := b.Reserve(egressIP, claims("crash.example", 1, l)); granted(g) != 1 {
		t.Fatal("a dead reservation still holds the window")
	}
}

// TestBudgetSameInstant: an open reservation's share is
// taken once from the events at its instant when the journal is
// compacted.
func TestBudgetSameInstant(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	l := perMinute(10)

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	_, _, _, _ = b.Reserve(egressIP, claims("same.example", 2, l)) // stays open
	_, _, r, _ := b.Reserve(egressIP, claims("same.example", 3, l))
	_ = b.Settle(r, nil)

	b.mu.Lock()
	err = b.compact(false)
	b.mu.Unlock()

	if err != nil {
		t.Fatal(err)
	}

	if g, _, _, _ := b.Reserve(egressIP, claims("same.example", 10, l)); granted(g) != 5 {
		t.Fatalf("granted %d after the compaction, want 5", granted(g))
	}

	// Read back: the open share was written once, with its record.
	dir := b.dir
	_ = b.Close()

	if b, err = OpenBudgets(dir, nil, time.Minute, clk.now); err != nil {
		t.Fatal(err)
	}

	if g, _, _, _ := b.Reserve(egressIP, claims("same.example", 20, l)); granted(g) != 0 {
		t.Fatalf("granted %d after the restart, want 0", granted(g))
	}
}

// TestBudgetKeepsDSNParameters (M3.5 WP-3): when the budget holds back a
// recipient in the middle, each sent recipient keeps its own NOTIFY and
// ORCPT, and the relayed result reports the DSN-capable hop.
func TestBudgetKeepsDSNParameters(t *testing.T) {
	f := newFixture(t)
	p := &peer{dsn: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = b.Close() })

	var rcpts []queue.Recipient

	for _, a := range []string{"x@one.test", "y@one.test", "z@two.test"} {
		rcpts = append(rcpts, queue.Recipient{Original: a, Effective: a, Route: "relay", Via: []queue.Via{{Origin: len(rcpts), Address: a, Notify: "SUCCESS", ORCPT: "rfc822;" + a}}})
	}

	qid := f.publishEnv(queue.Envelope{From: "a@example.test", Recipients: rcpts}, message, "")
	f.delivererCfg(map[string]Route{"relay": {NextHop: addr, DefaultLimits: perMinute(1)}}, func(c *Config) { c.Budgets = b })

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[2].State.Final() && j.Rcpts[1].Reason == reasonBudgetWait
	})

	if j.Rcpts[0].ReportPending || j.Rcpts[2].ReportPending {
		t.Errorf("a DSN-capable hop's relay owes a report: %+v", j.Rcpts)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	got := strings.Join(p.rcpts, "\n")
	if !strings.Contains(got, "RCPT TO:<z@two.test> NOTIFY=SUCCESS ORCPT=rfc822;z@two.test") || strings.Contains(got, "y@one.test") {
		t.Fatalf("RCPT commands %q", p.rcpts)
	}
}

// room is what a fresh window grants src for domain at ten a minute;
// nothing stays counted.
func room(t *testing.T, b *Budgets, src netip.Addr, domain string) int {
	t.Helper()

	g, _, r, err := b.Reserve(src, claims(domain, 20, perMinute(10)))
	if err != nil {
		t.Fatal(err)
	}

	all := make([]int, len(g))
	for i := range all {
		all[i] = i
	}

	if err := b.Settle(r, all); err != nil {
		t.Fatal(err)
	}

	return granted(g)
}

// TestBudgetBrake (M7.1): a rate reduction lowers the pair's limit for
// its time only, the lowest of overlapping ones applies, a restart keeps
// the absolute end and another domain or source is untouched.
func TestBudgetBrake(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	dir, limits := budgetDir(t), perMinute(10)

	open := func() *Budgets {
		b, err := OpenBudgets(dir, map[netip.Addr][]Limit{}, time.Minute, clk.now)
		if err != nil {
			t.Fatal(err)
		}

		return b
	}

	brake := func(b *Budgets, percent int64, d time.Duration) int64 {
		t.Helper()

		_, after, err := b.Brake(egressIP, "Slow.example.", limits, percent, d, "pace", "busy")
		if err != nil {
			t.Fatal(err)
		}

		return after[0].Max
	}

	b := open()

	if n := brake(b, 50, 10*time.Minute); n != 5 {
		t.Fatalf("limit %d after 50%%", n)
	}

	// Shorter but lower, then weaker and shorter: 20 % until it ends.
	if n := brake(b, 20, 2*time.Minute); n != 2 {
		t.Fatalf("limit %d after 20%%", n)
	}

	if n := brake(b, 90, time.Minute); n != 2 {
		t.Fatalf("limit %d after a weaker one", n)
	}

	if a, o, s := room(t, b, egressIP, "slow.example"), room(t, b, egressIP, "other.example"), room(t, b, netip.MustParseAddr("192.0.2.12"), "slow.example"); a != 2 || o != 10 || s != 10 {
		t.Fatalf("room %d, other domain %d, other source %d", a, o, s)
	}

	clk.add(3 * time.Minute)

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	b = open()

	if n := room(t, b, egressIP, "slow.example"); n != 5 {
		t.Fatalf("room %d after the lower one ended and a restart, want 5", n)
	}

	// The compacted journal keeps the end of the first acceptance.
	clk.add(7*time.Minute - time.Second)

	if n := room(t, b, egressIP, "slow.example"); n != 5 {
		t.Fatalf("room %d just before the end", n)
	}

	clk.add(time.Second)

	if n := room(t, b, egressIP, "slow.example"); n != 10 {
		t.Fatalf("room %d after the end: a restart renewed the reduction", n)
	}

	if n := brake(b, 1, time.Minute); n != 1 {
		t.Fatalf("limit %d at 1%%, want at least one command", n)
	}

	if _, _, err := b.Brake(egressIP, "free.example", nil, 50, time.Minute, "pace", "busy"); !errors.Is(err, ErrNoRate) {
		t.Fatalf("a domain without a limit: %v", err)
	}

	_ = b.Close()
}

// TestBudgetBrakeWait (M7.1): a recipient held back by a rate reduction
// waits for the window or the reduction's end, whichever brings room
// first, also behind a second one, never for the reduced window beyond it.
func TestBudgetBrakeWait(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	hourly := []Limit{{Window: time.Hour, Max: 10}}

	b, err := OpenBudgets(budgetDir(t), map[netip.Addr][]Limit{}, time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	_, _, r, err := b.Reserve(egressIP, claims("slow.example", 5, hourly))
	if err != nil || b.Settle(r, nil) != nil {
		t.Fatal(err)
	}

	lower := func(percent int64, d time.Duration) {
		t.Helper()

		if _, _, err := b.Brake(egressIP, "slow.example", hourly, percent, d, "pace", "busy"); err != nil {
			t.Fatal(err)
		}
	}

	wait := func(want time.Duration) {
		t.Helper()

		at := clk.now().Add(want)

		g, waits, _, err := b.Reserve(egressIP, claims("slow.example", 1, hourly))
		if err != nil || g[0] || !waits[0].Equal(at) {
			t.Fatalf("granted %v until %v (%v), want %v", g, waits, err, at)
		}

		if waits, blocked := b.Peek(egressIP, claims("slow.example", 1, hourly)); !blocked || !waits[0].Equal(at) {
			t.Fatalf("peek %v until %v, want %v", blocked, waits, at)
		}
	}

	lower(50, 5*time.Minute)
	wait(5 * time.Minute)

	// The lower one ends first, but the other still holds.
	lower(10, time.Minute)
	wait(5 * time.Minute)

	// Past the window the age of the events decides.
	lower(20, 2*time.Hour)
	wait(time.Hour)
}

// TestBudgetLimitMap (M10.5): a map asked per attempt names each domain's
// profile once per attempt, a miss takes the default, and a failed answer or
// an unknown profile holds the recipient back before any connection.
func TestBudgetLimitMap(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = b.Close() })

	m := &countingMap{m: lookup.Static{"one.test": {"one"}, "bad.test": {"nowhere"}, "two.test": {"one", "two"}}, fail: "down.test"}
	route := Route{NextHop: addr, DefaultLimits: perMinute(2), LimitMap: "limits", LimitProfiles: map[string][]Limit{"one": perMinute(1)}}

	one := f.publish("a@example.test", message, "relay", "x@one.test", "y@one.test")
	def := f.publish("a@example.test", message, "relay", "x@other.test", "y@other.test")
	held := map[string]queue.QueueID{}

	for _, d := range []string{"down.test", "bad.test", "two.test"} {
		held[d] = f.publish("a@example.test", message, "relay", "x@"+d)
	}

	f.delivererCfg(map[string]Route{"relay": route}, func(c *Config) { c.Budgets, c.LimitMaps = b, map[string]lookup.Map{"limits": m} })

	if j := f.waitFinal(one, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].Reason != "" }); j.Rcpts[1].Reason != reasonBudgetWait {
		t.Errorf("profile of the map: %+v", j.Rcpts)
	}

	f.waitFinal(def, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })

	for d, qid := range held {
		if r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" }).Rcpts[0]; r.Reason != reasonBudgetUnavailable || r.Attempts != 0 {
			t.Errorf("%s: %+v", d, r)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conns != 2 {
		t.Errorf("%d connections, want 2", p.conns)
	}

	if n := m.asked("other.test"); n != 1 {
		t.Errorf("a domain of one attempt was asked %d times", n)
	}
}

type countingMap struct {
	m    lookup.Map
	fail string

	mu  sync.Mutex
	got map[string]int
}

func (c *countingMap) Lookup(ctx context.Context, key string) lookup.Result {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.got == nil {
		c.got = map[string]int{}
	}

	c.got[key]++

	if key == c.fail {
		return lookup.Result{Kind: lookup.Unavailable}
	}

	return c.m.Lookup(ctx, key)
}

func (c *countingMap) asked(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.got[key]
}

// TestLimitMapKinds: list, regexp and static members answer in order with
// the domain in the counters' spelling, and every profile counts for the
// longest window.
func TestLimitMapKinds(t *testing.T) {
	ic := config.Instance{Maps: map[string]config.LookupMap{
		"all":    {Type: "list", MapsRef: []string{"static", "re"}},
		"static": {Type: "static", Entries: map[string][]string{"bücher.test": {"slow"}}},
		"re":     {Type: "regexp", Patterns: []config.MapPattern{{Expr: `\.example$`, Values: []string{"std"}}}},
	}}
	routes := map[string]config.Route{"r": {DestinationLimitMap: "all", DefaultDestinationLimit: "std"}}

	var p plans
	if err := p.openMaps(&lookup.Files{}, "i", ic, routes); err != nil {
		t.Fatal(err)
	}

	for domain, want := range map[string]string{"BÜCHER.test.": "slow", "xn--bcher-kva.test": "slow", "a.example": "std", "other.test": ""} {
		if got := strings.Join(p.limits["all"].Lookup(t.Context(), budgetDomain(domain)).List, ","); got != want {
			t.Errorf("%s: %q, want %q", domain, got, want)
		}
	}

	window := func(d time.Duration) config.RateProfile {
		return config.RateProfile{Windows: []config.RateWindow{{Window: config.Duration(d), MaxRecipientAttempts: 1}}}
	}
	built := map[string]Route{"r": {}}

	horizon, err := routeLimits(config.Config{Routes: routes, RateLimits: map[string]config.RateProfile{"std": window(time.Minute), "slow": window(time.Hour)}}, ic, built)
	if err != nil || horizon != time.Hour || built["r"].LimitMap != "all" || len(built["r"].LimitProfiles) != 2 {
		t.Errorf("horizon %s, %+v, %v", horizon, built["r"], err)
	}
}

// TestBudgetPartlyUsedSource (ARCHITECTURE "Local delivery rates", first acceptance
// test): with exactly 49 source slots left, 50 recipients within their domains' limits
// get no more than 49.
func TestBudgetPartlyUsedSource(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}

	b, err := OpenBudgets(budgetDir(t), map[netip.Addr][]Limit{egressIP: perMinute(50)}, time.Minute, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	_, _, r, err := b.Reserve(egressIP, claims("other.example", 1, perMinute(10)))
	if err != nil {
		t.Fatal(err)
	}

	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	g, _, _, err := b.Reserve(egressIP, append(claims("partner.example", 10, perMinute(10)), claims("shop.example", 40, perMinute(100))...))
	if err != nil {
		t.Fatal(err)
	}

	if n := granted(g); n != 49 {
		t.Fatalf("%d granted with 49 slots left", n)
	}
}
