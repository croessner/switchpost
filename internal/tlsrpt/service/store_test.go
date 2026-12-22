package service

import (
	"slices"
	"strings"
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

	if res, late, err := c.s.Accept(b); err != nil || res != want || late != wantLate {
		c.t.Fatalf("%s: %s, late %d, %v; want %s, %d", b.ID, res, late, err, want, wantLate)
	}
}

// due wants reports for these domains, sorted, and returns the first.
func (c contract) due(want ...string) Day {
	c.t.Helper()

	ds, err := c.s.Due()
	c.ok(err)
	slices.SortFunc(ds, func(a, b Day) int { return strings.Compare(a.Domain, b.Domain) })

	var got []string
	for _, d := range ds {
		got = append(got, d.Domain)
	}

	if !slices.Equal(got, want) {
		c.t.Fatalf("due %v, want %v", got, want)
	}

	if len(ds) == 0 {
		return Day{}
	}

	return ds[0]
}

func (c contract) fix() {
	c.t.Helper()
	c.ok(c.s.Fix(time.Hour, func(day, domain string) string { return day + "/" + domain }))
}

// storeContract runs it on an empty store; the clock starts at day0 plus one
// hour.
func storeContract(t *testing.T, s Store, clk *clock) {
	t.Helper()

	c := contract{t, s, clk}
	c.accepting()
	c.fixing()
	c.sending()

	// Beyond the retention everything is gone, the batch IDs too.
	clk.set(day0.Add(9 * 24 * time.Hour))
	c.ok(s.Compact())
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

func (c contract) fixing() {
	// Nothing is final before the follow-up has passed.
	c.clk.set(day0.Add(24*time.Hour + 59*time.Minute))
	c.fix()
	c.due()

	c.clk.set(day0.Add(25*time.Hour + time.Minute))
	c.fix()
	c.fix()

	d := c.due("example.net", "other.test")
	if d.ReportID != "2026-12-18/example.net" || !d.First.IsZero() || d.Attempts != 0 || len(d.Policies) != 1 {
		c.t.Fatalf("%+v", d)
	}

	for _, p := range d.Policies {
		if p.Success != 7 || p.Failure != 3 || len(p.Details) != 1 || p.Details[0].Count != 3 {
			c.t.Fatalf("merged %+v", p)
		}
	}

	c.accept(batch("mx1", 2, 5), Accepted, 5)
}

// sending: a target that has the report is remembered over the retries, and a
// finished report never comes back.
func (c contract) sending() {
	const day = "2026-12-18"

	first := c.clk.now()
	next := first.Add(10 * time.Minute)
	c.ok(c.s.Record(day, "example.net", StatusPending, next, []string{"https://a"}))
	c.ok(c.s.Record(day, "other.test", StatusDelivered, time.Time{}, []string{"https://b"}))
	c.due()

	c.clk.set(next)

	if d := c.due("example.net"); d.Attempts != 1 || !d.First.Equal(first) || !d.Delivered["https://a"] || len(d.Delivered) != 1 {
		c.t.Fatalf("after a retry: %+v", d)
	}

	c.ok(c.s.Record(day, "example.net", StatusDelivered, time.Time{}, []string{"https://c"}))
	c.clk.set(day0.Add(48 * time.Hour))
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
