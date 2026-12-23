package service

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/tlsrpt"
)

// contract runs what both stores of an organization do.
type contract struct {
	t   *testing.T
	s   Store
	clk *clock
}

func (c contract) ok(err error) {
	c.t.Helper()

	if err != nil {
		c.t.Fatal(err)
	}
}

func (c contract) accept(b tlsrpt.Batch, want string, wantLate int64) {
	c.t.Helper()

	if res, late, err := c.s.Accept(c.t.Context(), b); err != nil || res != want || late != wantLate {
		c.t.Fatalf("%s: %s, late %d, %v; want %s, %d", b.ID, res, late, err, want, wantLate)
	}
}

// due claims every report due now, wants these domains, sorted, and returns
// the claims.
func (c contract) due(want ...string) []Day {
	c.t.Helper()

	var (
		ds  []Day
		got []string
	)

	for {
		d, ok, err := c.s.Next(c.t.Context(), c.clk.now())
		c.ok(err)

		if !ok {
			break
		}

		ds, got = append(ds, d), append(got, d.Domain)
	}

	if !slices.Equal(got, want) {
		c.t.Fatalf("due %v, want %v", got, want)
	}

	return ds
}

func (c contract) record(d Day, status string, next time.Time, delivered ...string) {
	c.t.Helper()
	c.ok(c.s.Record(c.t.Context(), d, status, next, delivered))
}

func (c contract) fix() {
	c.t.Helper()
	c.ok(c.s.Fix(c.t.Context(), time.Hour, func(day, domain string) string { return day + "/" + domain }))
}

// storeContract runs it on an empty store; the clock starts at day0 plus one
// hour.
func storeContract(t *testing.T, s Store, clk *clock) {
	t.Helper()

	c := contract{t, s, clk}
	c.accepting()
	ds := c.fixing()
	c.sending(ds)
	c.fencing()

	// Beyond the retention everything reported is gone, the batch IDs too.
	c.open()
	c.accept(batch("mx1", 1, 3), Conflict, 0)
}

func (c contract) accepting() {
	one := batch("mx1", 1, 3, tlsrpt.FailureDetail{Result: tlsrpt.ValidationFailure, ReceivingMX: "mx.example.net", Count: 2})
	c.accept(one, Accepted, 0)
	c.accept(one, Duplicate, 0)

	one.Lost = 9
	c.accept(one, Conflict, 0)

	two := batch("mx2", 1, 4, tlsrpt.FailureDetail{Result: tlsrpt.ValidationFailure, ReceivingMX: "MX.example.net", Count: 1})
	second := two.Policies[0]
	second.Policy.Domain, second.Success, second.Failure, second.Details = "Other.test", 7, 0, nil
	two.Policies = append(two.Policies, second)
	c.accept(two, Accepted, 0)

	old := batch("mx1", 99, 1)
	old.Day = "2026-12-01"
	c.accept(old, Conflict, 0)
}

func (c contract) fixing() []Day {
	// Nothing is final before the follow-up has passed.
	c.clk.set(day0.Add(24*time.Hour + 59*time.Minute))
	c.fix()
	c.due()

	c.clk.set(day0.Add(25*time.Hour + time.Minute))
	c.fix()
	c.fix()

	ds := c.due("example.net", "other.test")
	d := ds[0]

	if d.ReportID != "2026-12-18/example.net" || !d.First.IsZero() || d.Attempts != 0 || len(d.Policies) != 1 {
		c.t.Fatalf("%+v", d)
	}

	for _, p := range d.Policies {
		if p.Success != 7 || p.Failure != 3 || len(p.Details) != 1 || p.Details[0].Count != 3 {
			c.t.Fatalf("merged %+v", p)
		}
	}

	c.accept(batch("mx1", 2, 5), Accepted, 5)

	return ds
}

// sending: a target that has the report is remembered over the retries, what
// becomes due during a pass waits, and a finished report never comes back.
func (c contract) sending(ds []Day) {
	first := c.clk.now()
	next := first.Add(10 * time.Minute)

	c.due() // both are claimed
	c.record(ds[0], StatusPending, next, "https://a")
	c.record(ds[1], StatusDelivered, time.Time{}, "https://b")
	c.due()
	c.clk.set(next)

	if d, ok, err := c.s.Next(c.t.Context(), first); err != nil || ok {
		c.t.Fatalf("due after the pass began: %+v %v", d, err)
	}

	d := c.due("example.net")[0]
	if d.Attempts != 1 || !d.First.Equal(first) || !d.Delivered["https://a"] || len(d.Delivered) != 1 {
		c.t.Fatalf("after a retry: %+v", d)
	}

	c.record(d, StatusDelivered, time.Time{}, "https://c")
	c.clk.set(day0.Add(48 * time.Hour))
	c.due()
}

// fencing: once a claim has ended another worker may have the report, and the
// first one's outcome changes nothing, whichever comes first.
func (c contract) fencing() {
	b := batch("mx1", 3, 1)
	b.Day = "2026-12-19"
	c.accept(b, Accepted, 0)
	c.clk.set(day0.Add(50 * time.Hour))
	c.fix()

	lost := func(d Day) {
		c.t.Helper()

		if err := c.s.Record(c.t.Context(), d, StatusFailed, time.Time{}, []string{"https://late"}); !errors.Is(err, ErrClaimLost) {
			c.t.Fatalf("an outcome without the claim: %v", err)
		}
	}

	slow := c.due("example.net")[0]

	c.clk.set(c.clk.now().Add(claimTime - time.Second))
	c.due()
	c.clk.set(c.clk.now().Add(time.Second))

	quick := c.due("example.net")[0]

	lost(slow) // while the other one works
	c.due()    // and its claim still holds
	c.record(quick, StatusPending, c.clk.now(), "https://a")
	lost(slow)
	lost(quick) // an outcome counts once

	if d := c.due("example.net")[0]; d.Attempts != 1 || len(d.Delivered) != 1 || !d.Delivered["https://a"] {
		c.t.Fatalf("after late outcomes: %+v", d)
	}

	lost(Day{Day: "2026-12-19", Domain: "example.net"})
}

// open: a report still to be made or sent outlives the retention, and goes
// with it once it is done.
func (c contract) open() {
	c.clk.set(day0.Add(9 * 24 * time.Hour))
	c.ok(c.s.Compact(c.t.Context()))

	d := c.due("example.net")[0]
	if d.Day != "2026-12-19" || len(d.Policies) != 1 {
		c.t.Fatalf("beyond the retention: %+v", d)
	}

	c.record(d, StatusDelivered, time.Time{})
	c.clk.set(day0.Add(10 * 24 * time.Hour))
	c.ok(c.s.Compact(c.t.Context()))
	c.due()
}

func TestJournalContract(t *testing.T) {
	clk := &clock{t: day0.Add(time.Hour)}

	j, err := OpenJournal(t.TempDir(), 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = j.Close() }()

	storeContract(t, j, clk)
}
