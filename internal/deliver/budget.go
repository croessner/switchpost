package deliver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// Egress budgets (M3.4 WP-8, ARCHITECTURE "Local delivery rates per
// source IP and recipient domain"): every RCPT command sent from a source
// address counts in each window of the address's total limit and of the
// limit of its pair with the recipient domain. The counters are local to
// this egress and durable: a restart or reload opens no fresh budget.
// They are not shared with other egress instances, unlike the inbound
// quotas, which an instance shares across its listeners and pods.

// Limit allows Max commands in any sliding Window.
type Limit struct {
	Window time.Duration
	Max    int64
}

// Reasons of a budget deferral; neither counts as an attempt.
const (
	reasonBudgetWait        = "budget.wait"        // a window is full; due when it has room
	reasonBudgetUnavailable = "budget.unavailable" // the counters cannot be written or are not configured
)

type budgetEvent struct {
	T time.Time
	N int64
}

// budgetRecord is one journal line. A reservation counts Keys at T
// under its ID until a settlement with the same ID, which takes Keys
// (negative) back at T and counts Sent at Done, in one line so that a
// crash never applies half of it. A compacted line
// has no ID.
type budgetRecord struct {
	T    time.Time        `json:"t"`
	Keys map[string]int64 `json:"k"`
	ID   uint64           `json:"id,omitempty"`
	Done *time.Time       `json:"d,omitempty"`
	Sent map[string]int64 `json:"n,omitempty"`
	// Brake is accepted queue.pace advice (M7.1); such a record counts
	// nothing.
	Brake *brake `json:"b,omitempty"`
}

// brake lowers the limits of a source and domain pair to Percent until
// Until, an absolute time no restart renews. Limits are those it was
// accepted against and Rule and Reason name the advice, for the operator
// who reads the journal.
type brake struct {
	Key     string    `json:"k"`
	Percent int64     `json:"p"`
	Until   time.Time `json:"u"`
	Limits  []Limit   `json:"l"`
	Rule    string    `json:"r"`
	Reason  string    `json:"why"`
}

// Budgets are the durable counters of one egress, owned exclusively
// through a lock file in their directory.
type Budgets struct {
	dir     string
	ip      map[netip.Addr][]Limit
	horizon time.Duration
	now     func() time.Time

	mu      sync.Mutex
	lock, f *os.File
	events  map[string][]budgetEvent
	// lastSrc is the source a domain's last reservation used, for the
	// check before dialing when the route leaves the source to the
	// system; cleared at compaction.
	lastSrc map[string]netip.Addr
	// open are the reservations not yet settled: they count until their
	// session ends, even past the window, since their RCPT commands may
	// still be written. Those a previous process left
	// open count as sent at the next open.
	open      map[uint64]budgetRecord
	nextID    uint64
	broken    error
	compacted time.Time

	// OnBroken is told once when the counters stop after a failed write,
	// so the role can end and be restarted.
	OnBroken func(error)
	// pairLimits are the destination limits last claimed per source and
	// domain key, for the window gauges.
	pairLimits map[string][]Limit
	// brakes are the accepted reductions per pair key that have not
	// ended; the lowest one applies.
	brakes map[string][]brake
}

// ErrNoRate reports a brake for a pair without a local limit.
var ErrNoRate = errors.New("deliver: no local rate to reduce")

// Brake lowers the limits of a source and recipient domain to percent for
// d, durably, and returns them before and after. It never lifts one: of
// overlapping brakes the most restrictive applies, and one that another
// covers in rate and time is not recorded again (M7.1, ARCHITECTURE
// "Reports and additional advisory functions").
func (b *Budgets) Brake(src netip.Addr, domain string, limits []Limit, percent int64, d time.Duration, rule, reason string) (before, after []Limit, err error) {
	if len(limits) == 0 || percent < 1 || percent > 100 || d <= 0 {
		return nil, nil, ErrNoRate
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	key := pairKey(src.Unmap(), budgetDomain(domain))
	now := b.now()
	n := brake{Key: key, Percent: percent, Until: now.Add(d), Limits: limits, Rule: rule, Reason: reason}
	before = b.braked(key, limits, now)

	if slices.ContainsFunc(b.brakes[key], func(o brake) bool { return o.Percent <= n.Percent && !o.Until.Before(n.Until) }) {
		return before, before, nil
	}

	if err := b.write(budgetRecord{T: now, Brake: &n}); err != nil {
		return nil, nil, err
	}

	return before, b.braked(key, limits, now), nil
}

// braked returns limits under the lowest brake of key active at now; at
// least one command stays allowed per window. b.mu is held.
func (b *Budgets) braked(key string, limits []Limit, now time.Time) []Limit {
	percent := int64(100)

	for _, k := range b.brakes[key] {
		if now.Before(k.Until) {
			percent = min(percent, k.Percent)
		}
	}

	if percent == 100 {
		return limits
	}

	out := slices.Clone(limits)

	for i := range out {
		// Divided first, so a large limit never overflows.
		out[i].Max = max(out[i].Max/100*percent+out[i].Max%100*percent/100, 1)
	}

	return out
}

// pairKey is the counter key of a source and domain.
func pairKey(src netip.Addr, domain string) string { return "pair " + src.String() + " " + domain }

// WindowPeak is the window of one limit scope closest to its limit:
// the commands it counts and its limit.
type WindowPeak struct {
	Used, Max int64
}

// Peaks returns, per scope (ip, domain), the window with the highest
// share of its limit, for the egress gauges; a scope without limits is
// left out. Open sessions count as in a reservation.
func (b *Budgets) Peaks() map[string]WindowPeak {
	b.mu.Lock()
	defer b.mu.Unlock()

	now, out := b.now(), map[string]WindowPeak{}

	// Open sessions per key, summed once per sample;
	// as in full, a session still running counts beyond the window.
	type openAt struct {
		t time.Time
		n int64
	}

	open := map[string][]openAt{}

	for _, o := range b.open {
		for k, n := range o.Keys {
			open[k] = append(open[k], openAt{o.T, n})
		}
	}

	consider := func(scope, key string, limits []Limit) {
		for _, l := range limits {
			if l.Max <= 0 {
				continue
			}

			used := int64(0)

			if len(b.events[key]) > 0 || len(open[key]) > 0 {
				start := now.Add(-l.Window)

				for _, e := range b.events[key] {
					if e.T.After(start) {
						used += e.N
					}
				}

				for _, o := range open[key] {
					if !o.t.After(start) {
						used += o.n
					}
				}
			}

			if best, ok := out[scope]; !ok || closer(WindowPeak{used, l.Max}, best) {
				out[scope] = WindowPeak{Used: used, Max: l.Max}
			}
		}
	}

	for src, limits := range b.ip {
		consider("ip", "ip "+src.String(), limits)
	}

	for key, limits := range b.pairLimits {
		consider("domain", key, b.braked(key, limits, now))
	}

	return out
}

// inWindow reports whether key has an event inside one of its windows.
func (b *Budgets) inWindow(key string, limits []Limit, now time.Time) bool {
	var longest time.Duration

	for _, l := range limits {
		longest = max(longest, l.Window)
	}

	for _, e := range b.events[key] {
		if e.T.After(now.Add(-longest)) {
			return true
		}
	}

	return false
}

// closer reports whether a is nearer its limit than b: a higher share,
// then more commands, then the lower limit, so equal shares pick the
// same window in every sample.
func closer(a, b WindowPeak) bool {
	if x, y := a.Used*b.Max, b.Used*a.Max; x != y {
		return x > y
	}

	if a.Used != b.Used {
		return a.Used > b.Used
	}

	return a.Max < b.Max
}

// limitScope is the metric scope of a counter key.
func limitScope(key string) string {
	if strings.HasPrefix(key, "ip ") {
		return "ip"
	}

	return "domain"
}

// fail stops the counters; b.mu is held.
func (b *Budgets) fail(err error) {
	if b.broken != nil {
		return
	}

	b.broken = err

	if b.OnBroken != nil {
		b.OnBroken(err)
	}
}

const budgetJournal = "counters.jsonl"

// ErrNoCounters reports a missing counter journal. An empty file
// initializes a new egress.
var ErrNoCounters = errors.New("deliver: egress counters missing; create an empty counters.jsonl to initialize a new egress")

// ErrCountersOwned reports counters another process holds.
var ErrCountersOwned = errors.New("owned by another process")

// BudgetRetention is the longest window of an egress budget
// (smtp.window), for which counted events are always kept.
const BudgetRetention = 24 * time.Hour

// OpenBudgets opens the counters in dir. ip holds the source totals;
// horizon is the longest window of any limit, beyond which events are
// dropped.
func OpenBudgets(dir string, ip map[netip.Addr][]Limit, horizon time.Duration, now func() time.Time) (*Budgets, error) {
	if now == nil {
		now = time.Now
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}

	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // configured state directory
	if err != nil {
		return nil, err
	}

	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()

		// Another owner may still send from these addresses: wait
		// rather than open a fresh budget (ARCHITECTURE "Exclusive
		// handover").
		return nil, fmt.Errorf("deliver: egress counters %s are %w: %w", dir, ErrCountersOwned, err)
	}

	b := &Budgets{dir: dir, ip: ip, horizon: horizon, now: now, lock: lock, events: map[string][]budgetEvent{}, lastSrc: map[string]netip.Addr{}, pairLimits: map[string][]Limit{}, brakes: map[string][]brake{}}

	if err := b.compact(true); err != nil {
		_ = lock.Close()

		return nil, err
	}

	return b, nil
}

// Close releases the counters.
func (b *Budgets) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	err := b.f.Close()
	_ = b.lock.Close()

	return err
}

// compact replays the journal and rewrites it without events beyond the
// horizon, keeping open reservations as they are. At the first open the
// reservations a previous process left open count as sent now: their
// commands may have been written until it ended.
func (b *Budgets) compact(first bool) error {
	if b.f != nil {
		if err := b.f.Close(); err != nil {
			return err
		}
	}

	b.events, b.open, b.brakes = map[string][]budgetEvent{}, map[uint64]budgetRecord{}, map[string][]brake{}

	if err := b.replay(); err != nil {
		return err
	}

	if first {
		b.settleDead()
	}

	b.lastSrc = map[string]netip.Addr{}

	// The limits of a pair with events still in the journal stay, so its
	// window keeps showing until they expire.
	for key, limits := range b.pairLimits {
		if !b.inWindow(key, limits, b.now()) {
			delete(b.pairLimits, key)
		}
	}

	tmp := filepath.Join(b.dir, budgetJournal+".tmp")

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // configured state directory
	if err != nil {
		return err
	}

	w := bufio.NewWriter(f)

	if err := b.writeCompacted(json.NewEncoder(w)); err != nil {
		_ = f.Close()

		return err
	}

	if err := errors.Join(w.Flush(), f.Sync(), f.Close()); err != nil {
		return err
	}

	if err := os.Rename(tmp, filepath.Join(b.dir, budgetJournal)); err != nil {
		return err
	}

	if err := syncDirectory(b.dir); err != nil {
		return err
	}

	b.compacted = b.now()
	b.f, err = os.OpenFile(filepath.Join(b.dir, budgetJournal), os.O_APPEND|os.O_WRONLY, 0o600)

	return err
}

// settleDead counts the open reservations of a previous process as
// written now.
func (b *Budgets) settleDead() {
	now := b.now()

	for id, r := range b.open {
		back := map[string]int64{}
		for k, n := range r.Keys {
			back[k] = -n
		}

		b.apply(budgetRecord{T: r.T, Keys: back, ID: id, Done: &now, Sent: r.Keys})
	}
}

// writeCompacted writes the events within the retention, less the open
// reservations' share, then the open reservations themselves.
func (b *Budgets) writeCompacted(enc *json.Encoder) error {
	held := map[string]map[time.Time]int64{}

	for _, r := range b.open {
		for k, n := range r.Keys {
			if held[k] == nil {
				held[k] = map[time.Time]int64{}
			}

			held[k][r.T] += n
		}
	}

	// Events are kept for the longest window allowed, whatever the
	// limits now configured: a restart with shorter or no limits must
	// not open a fresh budget for the next one.
	cut := b.now().Add(-max(b.horizon, BudgetRetention))

	for _, k := range sortedKeys(b.events) {
		var kept []budgetEvent

		for _, e := range b.events[k] {
			h := held[k][e.T]
			if !e.T.After(cut) && h == 0 {
				continue
			}

			kept = append(kept, e)

			// The open share is taken once, from the events at its
			// instant in turn.
			n := e.N - h
			if h > 0 {
				held[k][e.T] = max(h-e.N, 0)
			}

			if n > 0 {
				if err := enc.Encode(budgetRecord{T: e.T, Keys: map[string]int64{k: n}}); err != nil {
					return err
				}
			}
		}

		b.events[k] = kept
		if len(kept) == 0 {
			delete(b.events, k)
		}
	}

	if err := b.writeBrakes(enc); err != nil {
		return err
	}

	for _, id := range slices.Sorted(maps.Keys(b.open)) {
		if err := enc.Encode(b.open[id]); err != nil {
			return err
		}
	}

	return nil
}

func (b *Budgets) writeBrakes(enc *json.Encoder) error {
	for _, k := range sortedKeys(b.brakes) {
		for _, br := range b.brakes[k] {
			if err := enc.Encode(budgetRecord{T: b.now(), Brake: &br}); err != nil {
				return err
			}
		}
	}

	return nil
}

func (b *Budgets) replay() error {
	f, err := os.Open(filepath.Join(b.dir, budgetJournal))
	if errors.Is(err, os.ErrNotExist) {
		// Lost counters must not open a fresh budget: a new egress is
		// initialized explicitly (ARCHITECTURE "Exclusive handover").
		return fmt.Errorf("%w: %s", ErrNoCounters, filepath.Join(b.dir, budgetJournal))
	}

	if err != nil {
		return err
	}

	defer func() { _ = f.Close() }()

	rd := bufio.NewReader(f)

	for n := 1; ; n++ {
		line, err := rd.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			// A last line without its newline was never synced: the
			// commands it would have reserved were not sent.
			return nil
		}

		if err != nil {
			return err
		}

		var r budgetRecord
		if err := json.Unmarshal(line, &r); err != nil {
			return fmt.Errorf("deliver: egress counters line %d: %w", n, err)
		}

		b.apply(r)
	}
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // configured state directory
	if err != nil {
		return err
	}

	defer func() { _ = d.Close() }()

	return d.Sync()
}

// apply adds a record: a positive count is a new event, a negative one
// releases from the event of the same time.
func (b *Budgets) apply(r budgetRecord) {
	if r.Brake != nil {
		now, k := b.now(), r.Brake.Key

		// The new one replaces those it covers and those that ended.
		kept := slices.DeleteFunc(slices.Clone(b.brakes[k]), func(o brake) bool {
			return !now.Before(o.Until) || r.Brake.Percent <= o.Percent && !r.Brake.Until.Before(o.Until)
		})

		if now.Before(r.Brake.Until) {
			kept = append(kept, *r.Brake)
		}

		if b.brakes[k] = kept; len(kept) == 0 {
			delete(b.brakes, k)
		}

		return
	}

	if r.ID > b.nextID {
		b.nextID = r.ID
	}

	if r.Done != nil {
		b.add(r.T, r.Keys)
		b.add(*r.Done, r.Sent)
		delete(b.open, r.ID)

		return
	}

	b.add(r.T, r.Keys)

	if r.ID != 0 {
		b.open[r.ID] = r
	}
}

// add counts keys at t; a negative count takes back from an event at t.
func (b *Budgets) add(t time.Time, keys map[string]int64) {
	for k, n := range keys {
		ev := b.events[k]

		// Taken back from the events at t in turn, so two reservations
		// of one instant stay apart.
		for i := range ev {
			if n >= 0 {
				break
			}

			if ev[i].T.Equal(t) && ev[i].N > 0 {
				d := min(ev[i].N, -n)
				ev[i].N -= d
				n += d
			}
		}

		if n > 0 {
			i, _ := slices.BinarySearchFunc(ev, t, func(e budgetEvent, t time.Time) int { return e.T.Compare(t) })
			b.events[k] = slices.Insert(ev, i, budgetEvent{T: t, N: n})
		}
	}
}

// write appends and syncs a record, then applies it. After a failed
// write or sync the counters take nothing more until a restart.
func (b *Budgets) write(recs ...budgetRecord) error {
	if b.broken != nil {
		return b.broken
	}

	var raw []byte

	for _, r := range recs {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}

		raw = append(append(raw, line...), '\n')
	}

	if _, err := b.f.Write(raw); err != nil {
		b.fail(fmt.Errorf("deliver: egress counters write failed, restart required: %w", err))

		return b.broken
	}

	if err := b.f.Sync(); err != nil {
		b.fail(fmt.Errorf("deliver: egress counters sync failed, restart required: %w", err))

		return b.broken
	}

	for _, r := range recs {
		b.apply(r)
	}

	return nil
}

// Claim is one recipient's demand: its domain and the limits of its
// pair with the source address (none without a destination profile).
type Claim struct {
	Domain string
	Limits []Limit
	// Scope is set by Reserve and Peek for a claim a full window held
	// back: the scope of the deciding limit (ip or domain), for the
	// egress metrics (M4.5 WP-4b).
	Scope string
}

// Reservation records what Reserve counted, for Release.
type Reservation struct {
	id   uint64
	at   time.Time
	keys [][]string // per claim, the keys it was counted under; nil when not granted
}

// Reserve grants the claims in order while every window of the source
// total and of the claim's pair has room, counts the granted ones
// durably and returns, for each refused claim, when it may have room.
func (b *Budgets) Reserve(src netip.Addr, claims []Claim) ([]bool, []time.Time, *Reservation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()

	if now.Sub(b.compacted) > time.Hour && b.broken == nil {
		if err := b.compact(false); err != nil {
			b.fail(fmt.Errorf("deliver: egress counters compaction failed, restart required: %w", err))
		}
	}

	if b.broken != nil {
		return nil, nil, nil, b.broken
	}

	src = src.Unmap()
	granted, waits := make([]bool, len(claims)), make([]time.Time, len(claims))
	rsv := &Reservation{at: now, keys: make([][]string, len(claims))}
	pending := map[string]int64{}
	ipKey := "ip " + src.String()

	for i, c := range claims {
		type check struct {
			key    string
			limits []Limit
		}

		domain := budgetDomain(c.Domain)
		b.lastSrc[domain] = src
		pair := pairKey(src, domain)
		checks := []check{{ipKey, b.ip[src]}, {pair, c.Limits}}

		if len(c.Limits) > 0 {
			b.pairLimits[pair] = c.Limits
		}

		var (
			wait  time.Time
			scope string
		)

		for _, ch := range checks {
			if t, full := b.room(ch.key, ch.limits, pending[ch.key], now); full && t.After(wait) {
				wait, scope = t, limitScope(ch.key)
			}
		}

		if !wait.IsZero() {
			waits[i], claims[i].Scope = wait, scope

			continue
		}

		granted[i] = true

		for _, ch := range checks {
			if len(ch.limits) > 0 {
				pending[ch.key]++
				rsv.keys[i] = append(rsv.keys[i], ch.key)
			}
		}
	}

	id, err := b.hold(now, pending)
	if err != nil {
		return nil, nil, nil, err
	}

	rsv.id = id

	return granted, waits, rsv, nil
}

// hold counts a reservation durably under a new ID and keeps it open
// until it is settled; b.mu is held.
func (b *Budgets) hold(now time.Time, pending map[string]int64) (uint64, error) {
	if len(pending) == 0 {
		return 0, nil
	}

	id := b.nextID + 1

	return id, b.write(budgetRecord{T: now, Keys: pending, ID: id})
}

// room reports whether one more command exceeds a limit under key, and if
// so the earliest time it fits: when enough events have aged out, or once
// a brake that ends sooner lifts the limit it lowered.
func (b *Budgets) room(key string, limits []Limit, pending int64, now time.Time) (time.Time, bool) {
	for at := now; ; {
		var wait time.Time

		for _, l := range b.braked(key, limits, at) {
			if t, full := b.full(key, l, pending, at); full && t.After(wait) {
				wait = t
			}
		}

		if wait.IsZero() {
			return at, at.After(now)
		}

		// The first brake to end before that time may bring room.
		end := wait

		for _, k := range b.brakes[key] {
			if k.Until.After(at) && k.Until.Before(end) {
				end = k.Until
			}
		}

		if end.Equal(wait) {
			return wait, true
		}

		at = end
	}
}

// full reports whether one more command exceeds l under key, and if so
// when enough of the window's events have aged out.
func (b *Budgets) full(key string, l Limit, pending int64, now time.Time) (time.Time, bool) {
	start := now.Add(-l.Window)
	ev := b.events[key]

	var used int64

	for _, e := range ev {
		if e.T.After(start) {
			used += e.N
		}
	}

	// A session still running counts beyond the window.
	for _, o := range b.open {
		if !o.T.After(start) {
			used += o.Keys[key]
		}
	}

	excess := used + pending + 1 - l.Max
	if excess <= 0 {
		return time.Time{}, false
	}

	var freed int64

	for _, e := range ev {
		if !e.T.After(start) {
			continue
		}

		if freed += e.N; freed >= excess {
			return e.T.Add(l.Window), true
		}
	}

	// Only this call's own grants fill the window: room after it.
	return now.Add(l.Window), true
}

// Settle ends a reservation when its session is over. The commands of
// the given claims, known not to have been written, are returned; the
// others are counted from now, since they may have been written as late
// as the end of the session. One journal line does
// both.
func (b *Budgets) Settle(r *Reservation, unsent []int) error {
	if r.id == 0 {
		return nil
	}

	total, gone := map[string]int64{}, map[string]int64{}

	for i, keys := range r.keys {
		for _, k := range keys {
			total[k]++
		}

		if slices.Contains(unsent, i) {
			for _, k := range keys {
				gone[k]++
			}
		}
	}

	back, sent := map[string]int64{}, map[string]int64{}

	for k, n := range total {
		back[k] = -n

		if m := n - gone[k]; m > 0 {
			sent[k] = m
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()

	return b.write(budgetRecord{T: r.at, Keys: back, ID: r.id, Done: &now, Sent: sent})
}

// Usage returns the commands counted under the source total and a
// source/domain pair within window, for tests and diagnostics.
func (b *Budgets) Usage(src netip.Addr, domain string, window time.Duration) (total, pair int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	start := b.now().Add(-window)
	sum := func(k string) (n int64) {
		for _, e := range b.events[k] {
			if e.T.After(start) {
				n += e.N
			}
		}

		return n
	}

	src = src.Unmap()

	return sum("ip " + src.String()), sum(pairKey(src, budgetDomain(domain)))
}

// Peek reports, without counting, whether no claim has room: then each
// claim's time of room. An invalid src is the source the domain's last
// reservation used; without one nothing is known and Peek reports room.
func (b *Budgets) Peek(src netip.Addr, claims []Claim) ([]time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.broken != nil || len(claims) == 0 {
		return nil, false
	}

	now, waits, scopes := b.now(), make([]time.Time, len(claims)), make([]string, len(claims))

	for i, c := range claims {
		domain, s := budgetDomain(c.Domain), src
		if !s.IsValid() {
			if s = b.lastSrc[domain]; !s.IsValid() {
				return nil, false
			}
		}

		s = s.Unmap()

		for key, limits := range map[string][]Limit{"ip " + s.String(): b.ip[s], pairKey(s, domain): c.Limits} {
			if t, full := b.room(key, limits, 0, now); full && t.After(waits[i]) {
				waits[i], scopes[i] = t, limitScope(key)
			}
		}

		if waits[i].IsZero() {
			return nil, false
		}
	}

	// Only a check that holds every claim back blocks the session.
	for i := range claims {
		claims[i].Scope = scopes[i]
	}

	return waits, true
}

// budgetDomain is the counter spelling of a domain: A-labels, lower
// case, without a trailing dot.
func budgetDomain(d string) string {
	d = strings.TrimSuffix(d, ".")
	if a, err := toASCII(d); err == nil {
		d = a
	}

	// The dot is trimmed after mapping too, which turns an IDNA full stop
	// into one, as config.DomainKey does.
	return strings.ToLower(strings.TrimSuffix(d, "."))
}

// budgetBlocked checks before dialing whether the budget has room for
// any recipient; if not, the recipients wait as in a refused
// reservation and no connection is made.
func (a *run) budgetBlocked(route Route, network string, src netip.Addr, env smtp.Envelope, sendIdx []int) (smtp.Result, bool) {
	b := a.s.cfg.Budgets
	if network != "tcp" || b == nil {
		return smtp.Result{}, false
	}

	claims := make([]Claim, len(env.To))

	for i, p := range env.To {
		limits, err := a.limitsFor(route, p.Domain)
		if err != nil {
			// No connection: without its limit a recipient is not sent.
			a.s.cfg.Log.Error("egress budget unavailable", "route", a.l.Route, "error", err)
			a.waits, a.waitScope, a.budgetDown = nil, nil, true

			return refusedAll(len(env.To), errBudgetUnavailable), true
		}

		claims[i] = Claim{Domain: p.Domain, Limits: limits}
	}

	waits, blocked := b.Peek(src, claims)
	if !blocked {
		return smtp.Result{}, false
	}

	a.waits, a.waitScope, a.budgetDown = map[int]time.Time{}, map[int]string{}, false

	for i, t := range waits {
		a.waits[sendIdx[i]], a.waitScope[sendIdx[i]] = t, claims[i].Scope
	}

	return refusedAll(len(env.To), errBudgetWait), true
}

// sent leaves out of res the recipients the budget held back: they were
// not part of the session.
func (a *run) sent(res smtp.Result, sendIdx []int) smtp.Result {
	if len(a.waits) == 0 {
		return res
	}

	out := res
	out.Recipients = nil

	for i, r := range res.Recipients {
		if _, waiting := a.waits[sendIdx[i]]; !waiting {
			out.Recipients = append(out.Recipients, r)
		}
	}

	return out
}

var errBudgetWait = errors.New("deliver: egress budget exhausted")

// budget reserves the recipients of a transaction on conn: it returns
// which may be sent, when the others may have room, and the reservation
// to release unsent commands from. A Unix socket and a source without
// limits need no reservation.
func (a *run) budget(route Route, conn net.Conn, to []smtp.Path) ([]bool, []time.Time, *Reservation, error) {
	granted := make([]bool, len(to))
	for i := range granted {
		granted[i] = true
	}

	tcp, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return granted, nil, nil, nil
	}

	src := tcp.AddrPort().Addr().Unmap()
	a.source = src
	claims := make([]Claim, len(to))
	limited := len(a.s.cfg.SourceLimits[src]) > 0

	for i, p := range to {
		limits, err := a.limitsFor(route, p.Domain)
		if err != nil {
			return nil, nil, nil, err
		}

		claims[i] = Claim{Domain: p.Domain, Limits: limits}
		limited = limited || len(claims[i].Limits) > 0
	}

	if !limited {
		return granted, nil, nil, nil
	}

	if a.s.cfg.Budgets == nil {
		return nil, nil, nil, errors.New("deliver: egress limits apply but smtp.rate_state_directory is not set")
	}

	granted, waits, rsv, err := a.s.cfg.Budgets.Reserve(src, claims)

	a.scopes = a.scopes[:0]
	for _, c := range claims {
		a.scopes = append(a.scopes, c.Scope)
	}

	return granted, waits, rsv, err
}

// errLimitLookup: a destination map did not answer or named no profile.
var errLimitLookup = errors.New("deliver: destination limit lookup failed")

// limitsFor is the profile of the recipient domain. A map asked per attempt
// answers once per attempt and domain; a failure is an error, never the
// route's default, which may allow more.
func (a *run) limitsFor(route Route, domain string) ([]Limit, error) {
	if route.LimitMap == "" {
		return route.destinationLimits(domain), nil
	}

	name, err := a.limitName(route.LimitMap, budgetDomain(domain))

	switch {
	case err != nil:
		return nil, err
	case name == "":
		return route.DefaultLimits, nil
	}

	l, ok := route.LimitProfiles[name]
	if !ok {
		return nil, fmt.Errorf("%w: map %s, an unknown profile", errLimitLookup, route.LimitMap)
	}

	return l, nil
}

// limitName is the profile a map names for a domain, "" for a miss. Routes
// share the answer, not what they make of it.
func (a *run) limitName(name, domain string) (string, error) {
	id := name + " " + domain
	if v, ok := a.limits[id]; ok {
		return v, nil
	}

	m := a.g.limits[name]
	if m == nil {
		return "", errLimitLookup
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	res, profile := m.Lookup(ctx, domain), ""

	if res.Kind != lookup.Miss {
		if res.Failed() {
			return "", fmt.Errorf("%w: map %s, %s", errLimitLookup, name, res.Kind)
		}

		v := res.Items()
		if len(v) != 1 || v[0] == "" {
			return "", fmt.Errorf("%w: map %s, not one profile name", errLimitLookup, name)
		}

		profile = v[0]
	}

	if a.limits == nil {
		a.limits = map[string]string{}
	}

	a.limits[id] = profile

	return profile, nil
}

// destinationLimits is the profile of the recipient domain: its entry in
// the destination map, else the route's default.
func (r Route) destinationLimits(domain string) []Limit {
	if l, ok := r.DestinationLimits[budgetDomain(domain)]; ok {
		return l
	}

	return r.DefaultLimits
}

// sortedKeys returns the keys of m in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

// pace applies the rate reductions the queue manager accepted for this
// attempt to its source address's own limits (M7.1). Advice that arrives
// for a domain without a local limit has no effect, and one lost with the
// reply is asked for again at the next failure.
func (a *run) pace(brakes []queuewire.Brake) {
	log := a.s.cfg.Log

	for _, b := range brakes {
		var (
			before, after []Limit
			err           = ErrNoRate
		)

		limits, lookupErr := a.limitsFor(a.g.routes[a.l.Route], b.Domain)

		switch {
		case lookupErr != nil:
			err = lookupErr
		case a.source.IsValid() && a.s.cfg.Budgets != nil:
			before, after, err = a.s.cfg.Budgets.Brake(a.source, b.Domain, limits, b.Percent, time.Duration(b.DurationMS)*time.Millisecond, b.Rule, b.Reason)
		}

		if err != nil {
			log.Info("rate reduction without effect", "stage", "queue.pace", "rule", b.Rule, "queue_id", a.l.QueueID, "route", a.l.Route, "domain", b.Domain, "error", err)

			continue
		}

		log.Info("rate reduced", "stage", "queue.pace", "rule", b.Rule, "queue_id", a.l.QueueID, "reason", b.Reason, "route", a.l.Route, "domain", b.Domain, "source_ip", a.source.String(),
			"previous", limitText(before), "limit", limitText(after), "duration", time.Duration(b.DurationMS)*time.Millisecond)
	}
}

// limitText writes limits as max/window, in order.
func limitText(limits []Limit) string {
	out := make([]string, len(limits))
	for i, l := range limits {
		out[i] = fmt.Sprintf("%d/%s", l.Max, l.Window)
	}

	return strings.Join(out, ",")
}
