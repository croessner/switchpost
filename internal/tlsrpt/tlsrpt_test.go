package tlsrpt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 12, 18, 23, 58, 0, 0, time.UTC)
	sts = Policy{Type: PolicySTS, Domain: "example.net", Strings: []string{"version: STSv1", "mode: testing", "mx: *.example.net", "max_age: 86400"}, MXHost: []string{"*.example.net"}}
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type collector struct {
	mu sync.Mutex
	bs []Batch
}

func (c *collector) add(b Batch) {
	c.mu.Lock()
	c.bs = append(c.bs, b)
	c.mu.Unlock()
}

// TestAggregate: sessions of one policy count together, failures by
// their detail, policies with other text stay apart, and the batch keeps
// its day, organization, source and sequence.
func TestAggregate(t *testing.T) {
	clk := &clock{t: t0}
	out := &collector{}
	a := NewAggregator("example", "mx1", Limits{}, clk.now, out.add)

	enforce := sts
	enforce.Strings = []string{"version: STSv1", "mode: enforce", "mx: *.example.net", "max_age: 86400"}

	a.Record(Finding{Policy: sts})
	a.Record(Finding{Policy: sts})
	a.Record(Finding{Policy: sts, Result: CertificateExpired, SendingIP: "192.0.2.10", ReceivingMX: "mx1.example.net", ReceivingIP: "198.51.100.25"})
	a.Record(Finding{Policy: sts, Result: CertificateExpired, SendingIP: "192.0.2.10", ReceivingMX: "MX1.example.net", ReceivingIP: "198.51.100.25"})
	a.Record(Finding{Policy: enforce, Result: ValidationFailure, ReceivingMX: "other.example.org"})
	a.Flush()

	if len(out.bs) != 1 {
		t.Fatalf("batches: %d", len(out.bs))
	}

	b := out.bs[0]
	if b.ID != "mx1/"+a.Run()+"/1" || b.Day != "2026-12-18" || b.Organization != "example" || len(b.Policies) != 2 || b.Findings() != 5 {
		t.Fatalf("batch: %+v", b)
	}

	if p := b.Policies[0]; p.Success != 2 || p.Failure != 2 || len(p.Details) != 1 || p.Details[0].Count != 2 {
		t.Fatalf("testing policy: %+v", p)
	}

	if p := b.Policies[1]; p.Failure != 1 || p.Details[0].Result != ValidationFailure {
		t.Fatalf("enforce policy: %+v", p)
	}

	checkEncoding(t, b)
}

func checkEncoding(t *testing.T, b Batch) {
	t.Helper()

	raw, err := b.Encode()
	if err != nil || !strings.Contains(string(raw), `"policy-type":"sts"`) || !strings.Contains(string(raw), `"failed-session-count":2`) {
		t.Fatalf("encoding: %s %v", raw, err)
	}
}

// TestBatchLimits: midnight UTC, the interval, the entry limit and the
// size limit each close a batch; sequence numbers rise within a run.
func TestBatchLimits(t *testing.T) {
	clk := &clock{t: t0}
	out := &collector{}
	a := NewAggregator("example", "mx1", Limits{Interval: time.Minute, MaxEntries: 3, MaxBytes: 1 << 20}, clk.now, out.add)

	a.Record(Finding{Policy: sts})
	clk.advance(3 * time.Minute) // 00:01 on the next day
	a.Record(Finding{Policy: sts})

	if len(out.bs) != 1 || out.bs[0].Day != "2026-12-18" || out.bs[0].Seq != 1 {
		t.Fatalf("midnight: %+v", out.bs)
	}

	clk.advance(time.Minute)
	a.Tick()

	if len(out.bs) != 2 || out.bs[1].Day != "2026-12-19" || out.bs[1].Seq != 2 {
		t.Fatalf("interval: %+v", out.bs)
	}

	for i := range 3 {
		p := sts
		p.Domain = string(rune('a'+i)) + ".example"
		a.Record(Finding{Policy: p})
	}

	if len(out.bs) != 3 || len(out.bs[2].Policies) != 3 {
		t.Fatalf("entry limit: %d batches", len(out.bs))
	}

	small := NewAggregator("example", "mx1", Limits{MaxBytes: 400}, clk.now, out.add)
	small.Record(Finding{Policy: sts})
	small.Record(Finding{Policy: sts, Result: ValidationFailure, ReceivingMX: strings.Repeat("m", 120)})

	if len(out.bs) != 4 {
		t.Fatalf("size limit: %d batches", len(out.bs))
	}

	a.Tick() // nothing open: no empty batch

	if len(out.bs) != 4 {
		t.Fatalf("empty batch emitted: %+v", out.bs[len(out.bs)-1])
	}
}

type flakySink struct {
	mu    sync.Mutex
	fail  int
	err   error
	ids   []string
	calls int
}

func (s *flakySink) Handoff(_ context.Context, b Batch, _ []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls++
	if s.fail > 0 {
		s.fail--

		return s.err
	}

	s.ids = append(s.ids, b.ID)

	return nil
}

func (s *flakySink) snapshot() (int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.calls, append([]string(nil), s.ids...)
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}

		time.Sleep(5 * time.Millisecond)
	}
}

// TestQueueRetry: a failed handoff is retried with the same batch ID and
// order is kept.
func TestQueueRetry(t *testing.T) {
	sink := &flakySink{fail: 2, err: errors.New("unreachable")}
	q := NewQueue(QueueConfig{Sink: sink, MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	q.Add(Batch{ID: "mx1/r/1", Policies: []PolicyCount{{Policy: sts, Success: 1}}})
	q.Add(Batch{ID: "mx1/r/2", Policies: []PolicyCount{{Policy: sts, Success: 1}}})

	waitFor(t, func() bool { _, ids := sink.snapshot(); return len(ids) == 2 })

	calls, ids := sink.snapshot()
	if calls != 4 || ids[0] != "mx1/r/1" || ids[1] != "mx1/r/2" || q.Pending() != 0 {
		t.Fatalf("calls %d, ids %v, pending %d", calls, ids, q.Pending())
	}
}

// TestQueueLoss: an overflowing, conflicting or expired batch is dropped,
// counted once as lost, and its sessions plus the losses it carried go
// into the next batch.
func TestQueueLoss(t *testing.T) {
	var (
		mu      sync.Mutex
		lost    = map[string]int64{}
		carried int64
	)

	clk := &clock{t: t0}
	cfg := func(sink Sink) QueueConfig {
		return QueueConfig{
			Sink: sink, MaxPendingBytes: 1200, MaxAge: time.Hour, Now: clk.now, MinBackoff: time.Millisecond,
			OnLost: func(n int64, why string) { mu.Lock(); lost[why] += n; mu.Unlock() },
			Lose:   func(n int64) { mu.Lock(); carried += n; mu.Unlock() },
		}
	}

	sink := &flakySink{fail: 1, err: ErrConflict}
	q := NewQueue(cfg(sink))

	q.Add(Batch{ID: "mx1/r/9", Policies: []PolicyCount{{Policy: Policy{Type: PolicyNone, Domain: strings.Repeat("d", 1500)}, Success: 7}}})
	q.Add(Batch{ID: "mx1/r/1", Lost: 3, Policies: []PolicyCount{{Policy: sts, Success: 2}}})
	q.Add(Batch{ID: "mx1/r/2", Policies: []PolicyCount{{Policy: sts, Success: 1}}})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	waitFor(t, func() bool { return q.Pending() == 0 })

	// A batch that waits beyond MaxAge is dropped before its handoff.
	late := NewQueue(cfg(&flakySink{}))
	late.Add(Batch{ID: "mx1/r/3", Policies: []PolicyCount{{Policy: sts, Failure: 4}}})
	clk.advance(2 * time.Hour)

	go late.Run(ctx)

	waitFor(t, func() bool { return late.Pending() == 0 })

	mu.Lock()
	defer mu.Unlock()

	if _, ids := sink.snapshot(); len(ids) != 1 || ids[0] != "mx1/r/2" {
		t.Fatalf("handed off: %v", ids)
	}

	if lost["overflow"] != 7 || lost["conflict"] != 2 || lost["expired"] != 4 || carried != 7+(2+3)+4 {
		t.Fatalf("lost %v, carried %d", lost, carried)
	}
}

// TestHTTPSink: the batch is posted with its ID as idempotency key; 409
// is a conflict, 403 a refusal, 503 retryable.
func TestHTTPSink(t *testing.T) {
	var status int

	var got Batch

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") != "mx1/r/1" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		_ = json.NewDecoder(r.Body).Decode(&got)

		w.WriteHeader(status)
	}))
	defer srv.Close()

	s := HTTPSink{URL: srv.URL + "/v1/batches", Client: srv.Client()}
	b := Batch{ID: "mx1/r/1", Organization: "example", Policies: []PolicyCount{{Policy: sts, Success: 1}}}
	body, _ := b.Encode()

	for _, tc := range []struct {
		status int
		want   error
		retry  bool
	}{
		{http.StatusCreated, nil, false},
		{http.StatusOK, nil, false},
		{http.StatusConflict, ErrConflict, false},
		{http.StatusBadRequest, ErrRefused, false},
		{http.StatusForbidden, nil, true},
		{http.StatusServiceUnavailable, nil, true},
	} {
		status = tc.status
		err := s.Handoff(context.Background(), b, body)

		switch {
		case tc.retry && (err == nil || errors.Is(err, ErrConflict) || errors.Is(err, ErrRefused)):
			t.Errorf("%d: %v, want a retryable error", tc.status, err)
		case !tc.retry && !errors.Is(err, tc.want) && (tc.want != nil || err != nil):
			t.Errorf("%d: %v, want %v", tc.status, err, tc.want)
		}
	}

	if got.ID != "mx1/r/1" || got.Organization != "example" {
		t.Fatalf("received %+v", got)
	}
}

// TestPolicyKey: reordered TLSA records and case
// differences in the domain or MX host are one policy.
func TestPolicyKey(t *testing.T) {
	out := &collector{}
	a := NewAggregator("example", "mx1", Limits{}, (&clock{t: t0}).now, out.add)

	a.Record(Finding{Policy: Policy{Type: PolicyTLSA, Domain: "Example.net", Strings: []string{"3 1 1 aa", "2 0 1 bb"}, MXHost: []string{"MX.example.net"}}})
	a.Record(Finding{Policy: Policy{Type: PolicyTLSA, Domain: "example.net", Strings: []string{"2 0 1 bb", "3 1 1 aa"}, MXHost: []string{"mx.example.net"}}})
	a.Flush()

	if len(out.bs) != 1 || len(out.bs[0].Policies) != 1 || out.bs[0].Policies[0].Success != 2 || out.bs[0].Policies[0].Policy.Domain != "example.net" {
		t.Fatalf("batches: %+v", out.bs)
	}
}

// TestLossOnly: a loss without findings is reported
// once its interval has passed.
func TestLossOnly(t *testing.T) {
	clk := &clock{t: t0}
	out := &collector{}
	a := NewAggregator("example", "mx1", Limits{Interval: time.Minute}, clk.now, out.add)

	a.Lose(5)
	a.Tick()

	if len(out.bs) != 0 {
		t.Fatalf("closed before the interval: %+v", out.bs)
	}

	clk.advance(2 * time.Minute)
	a.Tick()

	if len(out.bs) != 1 || out.bs[0].Lost != 5 || len(out.bs[0].Policies) != 0 {
		t.Fatalf("loss-only batch: %+v", out.bs)
	}
}

// TestQueueKick: a failed handoff is reported for
// retry, and a kick ends the backoff, so a recovered service receives
// the batch at once.
func TestQueueKick(t *testing.T) {
	sink := &flakySink{fail: 1, err: errors.New("unreachable")}

	var retries int

	var mu sync.Mutex

	q := NewQueue(QueueConfig{Sink: sink, MinBackoff: time.Hour, MaxBackoff: time.Hour,
		OnRetry: func(error, int) { mu.Lock(); retries++; mu.Unlock() }})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	q.Add(Batch{ID: "mx1/r/1", Policies: []PolicyCount{{Policy: sts, Success: 3}}})
	waitFor(t, func() bool { calls, _ := sink.snapshot(); return calls == 1 })

	if q.PendingSessions() != 3 {
		t.Fatalf("pending sessions %d", q.PendingSessions())
	}

	q.Kick()
	waitFor(t, func() bool { _, ids := sink.snapshot(); return len(ids) == 1 })

	mu.Lock()
	defer mu.Unlock()

	if retries != 1 {
		t.Fatalf("retries reported %d", retries)
	}
}
