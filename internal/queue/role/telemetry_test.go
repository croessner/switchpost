package role

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/internal/testlog"
)

func gaugeText(t *testing.T, tel *telemetry) string {
	t.Helper()

	var b bytes.Buffer
	if err := tel.reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

// The deletion gauges come from the store: an empty backlog writes zero
// for both, the age runs from the persisted mark, and a failed read keeps
// the last values, never zero.
func TestDeletionGauges(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	tel := newTelemetry(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	tel.now = func() time.Time { return now }

	if out := gaugeText(t, tel); strings.Contains(out, "\nswitchpost_queue_deletion_pending_bytes ") {
		t.Fatalf("gauge before the first read:\n%s", out)
	}

	var (
		pending int64
		oldest  time.Time
		fail    error
	)

	tel.deletion = func(context.Context) (int64, time.Time, error) { return pending, oldest, fail }

	tel.sample()

	if out := gaugeText(t, tel); !strings.Contains(out, "switchpost_queue_deletion_pending_bytes 0\n") ||
		!strings.Contains(out, "switchpost_queue_deletion_oldest_seconds 0\n") {
		t.Fatalf("empty backlog:\n%s", out)
	}

	pending, oldest = 4096, now.Add(-90*time.Second)

	tel.sample()

	// A failed read keeps the time of the last good one.
	stamp := "switchpost_queue_inventory_sampled_timestamp_seconds " + strconv.FormatFloat(float64(now.Unix()), 'g', -1, 64) + "\n"
	now = now.Add(time.Minute)

	fail = errors.New("store unavailable")
	pending, oldest = 0, time.Time{}

	tel.sample()

	if out := gaugeText(t, tel); !strings.Contains(out, "switchpost_queue_deletion_pending_bytes 4096\n") ||
		!strings.Contains(out, "switchpost_queue_deletion_oldest_seconds 90\n") || !strings.Contains(out, stamp) {
		t.Fatalf("after a failed read:\n%s", out)
	}
}

// TestMetricsFileFailure (M3.6 WP-5): a metrics file that cannot be
// written is reported once, not at every interval, and its recovery once.
func TestMetricsFileFailure(t *testing.T) {
	var logs testlog.Buffer

	tel := newTelemetry(slog.New(slog.NewTextHandler(&logs, nil)), nil)
	dir := t.TempDir()
	path := dir + "/missing/metrics.prom"

	for range 3 {
		tel.write(path)
	}

	if n := strings.Count(logs.String(), "metrics file not written"); n != 1 {
		t.Fatalf("%d warnings:\n%s", n, logs.String())
	}

	tel.write(dir + "/metrics.prom")
	tel.write(dir + "/metrics.prom")

	if n := strings.Count(logs.String(), "metrics file written again"); n != 1 {
		t.Fatalf("%d recovery notes:\n%s", n, logs.String())
	}
}

// TestTelemetryBoundedLabels (M3.6 WP-5, docs/telemetry.md "Prometheus"):
// many distinct route names, as stored by earlier generations, keep the
// series within the process budget, and no address, queue ID or reason
// text becomes a label.
func TestTelemetryBoundedLabels(t *testing.T) {
	tel := newTelemetry(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	for i := range 20000 {
		tel.onReport(service.Reported{
			QID: queue.QueueID(fmt.Sprintf("Q%d", i)), Route: fmt.Sprintf("route-%d", i), Age: time.Minute,
			Results: []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Reason: "smtp.rcpt"}},
			After:   []queue.RecipientInfo{{State: queue.StateFailed}},
		})
	}

	out := gaugeText(t, tel)
	series := 0

	for l := range strings.Lines(out) {
		if !strings.HasPrefix(l, "#") {
			series++
		}
	}

	if series > metrics.DefaultBudget || !strings.Contains(out, `route="overflow"`) {
		t.Fatalf("%d series, overflow present %v", series, strings.Contains(out, "overflow"))
	}

	for _, leak := range []string{"Q1999", "smtp.rcpt", "@"} {
		if strings.Contains(out, leak) {
			t.Fatalf("label leaks %q", leak)
		}
	}
}

// TestInventoryGauges (M4.5 WP-4c): the inventory sets the recipient,
// message and hold gauges, is read at most every inventoryEvery, and a
// failed read keeps the last values and the last sample time, with one
// warning and one recovery note.
func TestInventoryGauges(t *testing.T) {
	var logs testlog.Buffer

	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	tel := newTelemetry(slog.New(slog.NewTextHandler(&logs, nil)), nil)
	tel.now = func() time.Time { return now }
	tel.deletion = func(context.Context) (int64, time.Time, error) { return 0, time.Time{}, nil }

	reads := 0
	inv := queue.Inventory{
		Recipients: map[queue.State]int64{queue.StateReady: 3, queue.StateDeferred: 2, queue.StateHeld: 1},
		Messages:   4, OldestDue: now.Add(-30 * time.Second), HeldMessages: 1, HeldBytes: 2048, OldestHeld: now.Add(-time.Hour),
	}

	var fail error

	tel.inventory = func(context.Context, time.Time) (queue.Inventory, error) {
		reads++

		return inv, fail
	}

	start := now

	tel.sample()

	now = now.Add(time.Second)

	tel.sample() // within inventoryEvery: no second read, no new sample time

	out := gaugeText(t, tel)
	for _, l := range []string{
		`switchpost_queue_recipients{state="ready"} 3`,
		`switchpost_queue_recipients{state="deferred"} 2`,
		`switchpost_queue_recipients{state="held"} 1`,
		`switchpost_queue_recipients{state="active"} 0`,
		"switchpost_queue_messages 4",
		"switchpost_queue_oldest_ready_seconds 31", // ages run on between reads
		"switchpost_queue_hold_messages 1",
		"switchpost_queue_hold_bytes 2048",
		"switchpost_queue_hold_oldest_seconds 3601",
	} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s", l)
		}
	}

	if reads != 1 {
		t.Fatalf("%d reads", reads)
	}

	stamp := "switchpost_queue_inventory_sampled_timestamp_seconds " + strconv.FormatFloat(float64(start.Unix()), 'g', -1, 64) + "\n"
	if out := gaugeText(t, tel); !strings.Contains(out, stamp) {
		t.Fatalf("sample time moved without a read:\n%s", out)
	}

	fail = errors.New("store unavailable")
	inv = queue.Inventory{}

	for range 3 {
		now = now.Add(inventoryEvery)

		tel.sample()

		now = now.Add(time.Second)

		tel.sample() // a failure waits inventoryEvery too
	}

	if reads != 4 {
		t.Fatalf("%d reads after three failed ones", reads)
	}

	// The counts and the sample time stay; the ages run on.
	if out := gaugeText(t, tel); !strings.Contains(out, "switchpost_queue_messages 4\n") || !strings.Contains(out, stamp) ||
		!strings.Contains(out, "switchpost_queue_hold_oldest_seconds 3634\n") || !strings.Contains(out, "switchpost_queue_oldest_ready_seconds 64\n") {
		t.Fatalf("after failed reads:\n%s", out)
	}

	fail = nil
	now = now.Add(inventoryEvery)

	tel.sample()

	if out := gaugeText(t, tel); !strings.Contains(out, "switchpost_queue_messages 0\n") {
		t.Fatalf("after recovery:\n%s", out)
	}

	if w, i := strings.Count(logs.String(), "queue inventory not read"), strings.Count(logs.String(), "queue inventory read again"); w != 1 || i != 1 {
		t.Fatalf("logged %d warnings, %d notes:\n%s", w, i, logs.String())
	}
}

// TestTelemetryPrime: the per-route counters the
// alert rules watch exist at zero.
func TestTelemetryPrime(t *testing.T) {
	tel := newTelemetry(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	tel.prime([]string{"relay"})

	out := gaugeText(t, tel)
	for _, l := range []string{`switchpost_queue_target_pauses_total{route="relay"} 0`, `switchpost_queue_automatic_copies_failed_total{route="relay"} 0`} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s in\n%s", l, out)
		}
	}
}

// TestInventoryWithoutDeletion: a failing deletion
// read never blanks the inventory.
func TestInventoryWithoutDeletion(t *testing.T) {
	tel := newTelemetry(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	tel.deletion = func(context.Context) (int64, time.Time, error) {
		return 0, time.Time{}, errors.New("sp_deletion unavailable")
	}
	tel.inventory = func(context.Context, time.Time) (queue.Inventory, error) { return queue.Inventory{Messages: 2}, nil }

	tel.sample()

	if out := gaugeText(t, tel); !strings.Contains(out, "switchpost_queue_messages 2\n") || !strings.Contains(out, "switchpost_queue_inventory_sampled_timestamp_seconds ") {
		t.Fatalf("inventory blanked by the deletion read:\n%s", out)
	}
}

// TestTelemetryCopyFailed (M4.5f): a durable copy failure record is
// logged at error level and counted by route, naming the job and the
// recipient index only; the delivery outcome line marks the copy.
func TestTelemetryCopyFailed(t *testing.T) {
	var logs testlog.Buffer

	tel := newTelemetry(slog.New(slog.NewTextHandler(&logs, nil)), nil)
	tel.copyFailed(queue.CopyFailure{Seq: 4, QID: "Q1", Recipient: 1, Route: "archive", Code: 550, Enhanced: "5.1.1", Reason: "rcpt.refused", At: time.Unix(1_000_000, 0)})
	tel.copyEnded(queue.EndedCopy{QID: "Q2", Recipient: 1, Route: "archive", Reason: "expired"})

	if out := gaugeText(t, tel); !strings.Contains(out, `switchpost_queue_automatic_copies_failed_total{route="archive"} 1`+"\n") {
		t.Fatalf("counter:\n%s", out)
	}

	l := logs.String()
	if strings.Count(l, "level=ERROR msg=\"automatic copy failed\"") != 1 || !strings.Contains(l, "queue_id=Q1 recipient=1 route=archive reason=rcpt.refused record=4") ||
		!strings.Contains(l, "queue_id=Q2") || !strings.Contains(l, "automatic_copy=true") {
		t.Fatalf("logs:\n%s", l)
	}
}
