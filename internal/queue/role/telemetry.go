package role

import (
	"context"
	"encoding/hex"
	"log/slog"
	"time"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/timing"

	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/queue/service"
)

// telemetry logs every publication and recipient outcome and counts them
// in bounded metrics (ARCHITECTURE measurability; docs/telemetry.md).
// Logs carry queue IDs and recipient indexes, never addresses, tokens or
// content; metric labels carry route names and fixed keys only.
type telemetry struct {
	log *slog.Logger
	reg *metrics.Registry

	published  *metrics.Counter
	replays    *metrics.Counter
	recipients *metrics.Counter
	outcomes   *metrics.Counter
	age        *metrics.Histogram
	pauses     *metrics.Counter
	probes     *metrics.Counter
	// copies counts failed automatic copies by route, so a lost log line
	// still leaves a countable trace.
	copies *metrics.Counter

	pendingBytes *metrics.Gauge
	oldest       *metrics.Gauge
	// sampled is the time of the last successful inventory read, so a
	// scraper tells kept values from current ones.
	sampled *metrics.Gauge
	// deletion reads the store's deletion backlog; nil leaves the gauges
	// unset.
	deletion func(context.Context) (int64, time.Time, error)
	// inventory reads the store's open work every inventoryEvery; nil
	// leaves its gauges unset (M4.5 WP-4c).
	inventory     func(context.Context, time.Time) (queue.Inventory, error)
	inventoryRead time.Time // the last attempt, failed or not
	invUnread     bool      // as unread, for the inventory
	// lastDue and lastHeld are the oldest due and held times of the last
	// read; inventoryKnown is set once a read succeeded.
	lastDue, lastHeld time.Time
	inventoryKnown    bool
	queued            *metrics.Gauge
	messages          *metrics.Gauge
	oldestDue         *metrics.Gauge
	heldMessages      *metrics.Gauge
	heldBytes         *metrics.Gauge
	heldOldest        *metrics.Gauge
	capBytes          *metrics.Gauge
	// holdBytes and holdMessages are the limits of the hold area (M13.1).
	holdBytes, holdMessages *metrics.Gauge
	capMessages             *metrics.Gauge
	admission               *metrics.Gauge
	reports                 *metrics.Counter
	now                     func() time.Time
	// unread is set while the backlog cannot be read: one warning at
	// the first failure, one note at recovery.
	unread bool
	// unwritten is set while the metrics file cannot be written: one
	// warning at the first failure, one note at recovery, no flood at the
	// write interval (M3.6 WP-5).
	unwritten bool
}

// queueBuckets is the queue profile of docs/telemetry.md, in seconds.
var queueBuckets = []float64{1, 10, 60, 300, 1800, 7200, 86400, 432000}

// newTelemetry counts into reg, or a registry of its own when reg is nil.
func newTelemetry(log *slog.Logger, reg *metrics.Registry) *telemetry {
	if reg == nil {
		reg = metrics.New(0)
	}

	return &telemetry{
		log:        log,
		reg:        reg,
		published:  reg.Counter("switchpost_queue_published_total", "Messages released durably to the queue."),
		replays:    reg.Counter("switchpost_queue_copy_replays_total", "Prepared copies submitted again and answered with their first queue ID."),
		recipients: reg.Counter("switchpost_queue_published_recipients_total", "Recipients of messages released durably."),
		outcomes:   reg.Counter("switchpost_queue_recipient_outcomes_total", "Reported recipient outcomes by route.", "route", "outcome"),
		age:        reg.Histogram("switchpost_queue_recipient_age_seconds", "Time from acceptance to a final recipient state.", metrics.Profile(queueBuckets, reg.Long), "route", "state"),
		// Route labels are the configured route names, a bounded set.
		pauses: reg.Counter("switchpost_queue_target_pauses_total", "Endpoints paused after consecutive connection or handshake failures.", "route"),
		probes: reg.Counter("switchpost_queue_target_probes_total", "Probe deliveries after a pause by result.", "route", "result"),
		copies: reg.Counter("switchpost_queue_automatic_copies_failed_total", "Automatic copies, archive copies included, that ended failed, by route.", "route"),

		pendingBytes: reg.Gauge("switchpost_queue_deletion_pending_bytes", "Content bytes marked for deletion and not yet deleted."),
		oldest:       reg.Gauge("switchpost_queue_deletion_oldest_seconds", "Age of the oldest outstanding deletion mark."),
		sampled:      reg.Gauge("switchpost_queue_inventory_sampled_timestamp_seconds", "Unix time of the last successful read of the store inventory."),
		queued:       reg.Gauge("switchpost_queue_recipients", "Open recipients by state; held counts a recipient with a lock whatever its underlying state.", "state"),
		messages:     reg.Gauge("switchpost_queue_messages", "Published messages with an open recipient."),
		oldestDue:    reg.Gauge("switchpost_queue_oldest_ready_seconds", "How long the oldest due recipient without a lock or lease has waited past its due time."),
		heldMessages: reg.Gauge("switchpost_queue_hold_messages", "Messages with a held recipient."),
		heldBytes:    reg.Gauge("switchpost_queue_hold_bytes", "Content bytes of messages with a held recipient."),
		heldOldest:   reg.Gauge("switchpost_queue_hold_oldest_seconds", "How long the oldest held recipient has been held."),
		capBytes:     reg.Gauge("switchpost_queue_capacity_bytes", "Configured queue.max_bytes, for capacity alerts."),
		capMessages:  reg.Gauge("switchpost_queue_capacity_messages", "Configured queue.max_messages, for capacity alerts."),
		admission:    reg.Gauge("switchpost_queue_admission_state", "What new messages meet: 0 open, 1 throttled, 2 refused (queue.overload)."),
		holdBytes:    reg.Gauge("switchpost_queue_hold_capacity_bytes", "Configured queue.hold queue.max_bytes, 0 without a limit."),
		holdMessages: reg.Gauge("switchpost_queue_hold_capacity_messages", "Configured queue.hold queue.max_messages, 0 without a limit."),
		reports:      reg.Counter("switchpost_queue_reports_total", "Delivery reports and alerts by result: published, failed once, or discarded for good.", "result"),
		now:          time.Now,
	}
}

// sampleTimeout bounds one read of the deletion backlog.
const sampleTimeout = 2 * time.Second

// inventoryTimeout bounds one inventory read, below inventoryEvery.
const inventoryTimeout = 8 * time.Second

// sample sets the deletion and inventory gauges from the store before a
// write. The two reads are independent: one failing never blanks the
// other.
func (t *telemetry) sample() {
	t.sampleDeletion()

	if t.inventory != nil {
		t.sampleInventory()
	}
}

// sampleDeletion sets the deletion gauges. The age comes from the
// persisted mark, so a restart never resets it. A failed read keeps the
// last values: an unknown backlog is never shown as zero.
func (t *telemetry) sampleDeletion() {
	if t.deletion == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), sampleTimeout)
	defer cancel()

	b, at, err := t.deletion(ctx)
	if err != nil {
		if !t.unread {
			t.log.Warn("deletion backlog not read; gauges keep their last values", "error", err)
		}

		t.unread = true

		return
	}

	if t.unread {
		t.unread = false
		t.log.Info("deletion backlog read again")
	}

	t.pendingBytes.Set(float64(b))
	t.oldest.Set(ageAt(t.now(), at))

	if t.inventory == nil {
		// Without an inventory the deletion backlog is the sample.
		t.sampled.Set(float64(t.now().UnixMilli()) / 1000)
	}
}

// inventoryEvery spaces the inventory reads, which count every open
// recipient, wider than the deletion backlog's.
const inventoryEvery = 10 * time.Second

// sampleInventory sets the inventory gauges and the sample time when a
// read is due. A failed read keeps the last counts and the last sample
// time, and the next attempt waits inventoryEvery as after a success,
// so an outage never turns into a scan every second.
// The ages run on from the last read's times at every sample, so an
// outage never freezes a hold below its threshold.
func (t *telemetry) sampleInventory() {
	now := t.now()
	if t.inventoryRead.IsZero() || now.Sub(t.inventoryRead) >= inventoryEvery {
		t.inventoryRead = now
		t.readInventory(now)
	}

	if t.inventoryKnown {
		t.oldestDue.Set(ageAt(now, t.lastDue))
		t.heldOldest.Set(ageAt(now, t.lastHeld))
	}
}

// readInventory reads the inventory and sets its counts.
func (t *telemetry) readInventory(now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), inventoryTimeout)
	defer cancel()

	inv, err := t.inventory(ctx, now)
	if err != nil {
		if !t.invUnread {
			t.log.Warn("queue inventory not read; gauges keep their last values", "error", err)
		}

		t.invUnread = true

		return
	}

	if t.invUnread {
		t.invUnread = false
		t.log.Info("queue inventory read again")
	}

	for _, st := range []queue.State{queue.StateReady, queue.StateActive, queue.StateDeferred, queue.StateUncertain, queue.StateHeld} {
		t.queued.Set(float64(inv.Recipients[st]), string(st))
	}

	t.messages.Set(float64(inv.Messages))
	t.heldMessages.Set(float64(inv.HeldMessages))
	t.heldBytes.Set(float64(inv.HeldBytes))
	t.lastDue, t.lastHeld, t.inventoryKnown = inv.OldestDue, inv.OldestHeld, true
	t.sampled.Set(float64(now.UnixMilli()) / 1000)
}

// ageAt is the seconds from at to now, 0 for a zero time.
func ageAt(now, at time.Time) float64 {
	if at.IsZero() {
		return 0
	}

	return max(now.Sub(at).Seconds(), 0)
}

func (t *telemetry) onPublish(p service.Published) {
	t.published.Inc()
	t.recipients.Add(float64(p.Recipients))
	attrs := []any{"queue_id", p.QID, "recipients", p.Recipients, "bytes", p.Length}

	if c := timing.ParseContext(p.Trace); c.Valid() {
		attrs = append(attrs, "trace_id", hex.EncodeToString(c.Trace[:]), "span_id", hex.EncodeToString(c.Span[:]))
	}

	t.log.Info("message queued", attrs...)
}

func (t *telemetry) onReplay(qid queue.QueueID) {
	t.replays.Inc()
	t.log.Info("prepared copy repeated", "queue_id", qid)
}

func (t *telemetry) onReport(r service.Reported) {
	for i, res := range r.Results {
		after := r.After[i]
		t.outcomes.Inc(r.Route, string(res.Outcome))

		attrs := []any{
			"queue_id", r.QID, "recipient", res.Recipient, "route", r.Route, "attempt", after.Attempts,
			"outcome", res.Outcome, "state", after.State, "reason", res.Reason,
		}

		if i < len(r.Softened) && r.Softened[i] {
			attrs = append(attrs, "soft_bounce", true)
		}

		if res.Code != 0 {
			attrs = append(attrs, "code", res.Code, "enhanced", res.Enhanced)
		}

		if after.State.Final() && r.Age < 0 {
			t.log.Warn("clock skew: a message ended before it was accepted", "queue_id", r.QID, "by", (-r.Age).String())
		} else if after.State.Final() {
			t.age.Observe(r.Age.Seconds(), r.Route, string(after.State))
		} else if !after.Due.IsZero() {
			attrs = append(attrs, "next_attempt", after.Due.UTC().Format(time.RFC3339))
		}

		if i < len(r.Copies) && r.Copies[i] {
			attrs = append(attrs, "automatic_copy", true)
		}

		t.log.Info("recipient outcome", attrs...)
	}
}

// copyEnded notes an automatic copy the store ended, by lifetime or
// after an expired lease; the operator learns of it from its durable
// record (copyFailed).
func (t *telemetry) copyEnded(c queue.EndedCopy) {
	t.log.Info("recipient outcome", "queue_id", c.QID, "recipient", c.Recipient, "route", c.Route, "state", queue.StateFailed, "reason", c.Reason, "automatic_copy", true)
}

// copyFailed escalates the durable record of a failed automatic copy to
// the operator, never to the sender (ARCHITECTURE "Archive copies and
// role-specific controls"). It runs at least once per record, so after
// a crash a record may be escalated again.
func (t *telemetry) copyFailed(c queue.CopyFailure) {
	t.copies.Inc(c.Route)

	attrs := []any{"queue_id", c.QID, "recipient", c.Recipient, "route", c.Route, "reason", c.Reason, "record", c.Seq, "failed_at", c.At.UTC().Format(time.RFC3339)}
	if c.Code != 0 {
		attrs = append(attrs, "code", c.Code, "enhanced", c.Enhanced)
	}

	t.log.Error("automatic copy failed", attrs...)
}

// writeLoop samples the store's inventory and writes the metrics file,
// if any, every interval and once at the end. Scrapes read the sampled
// values only, so a scrape never reads the store (telemetry contract,
// failure scenarios).
// Without either export it does nothing: no consumer, no store reads.
func (t *telemetry) writeLoop(done <-chan struct{}, path string, scraped bool, interval time.Duration) {
	if path == "" && !scraped {
		return
	}

	tick := time.NewTicker(interval)
	defer tick.Stop()

	for {
		t.sample()

		if path != "" {
			t.write(path)
		}

		select {
		case <-done:
			if path != "" {
				t.write(path)
			}

			return
		case <-tick.C:
		}
	}
}

// write writes the metrics file. A failure never reaches the mail path:
// it is logged once until a write succeeds again.
func (t *telemetry) write(path string) {
	err := t.reg.WriteFile(path)

	switch {
	case err != nil && !t.unwritten:
		t.unwritten = true
		t.log.Warn("metrics file not written; retrying at every interval", "error", err)
	case err == nil && t.unwritten:
		t.unwritten = false
		t.log.Info("metrics file written again")
	}
}

func (t *telemetry) onPause(route string, until time.Time) {
	t.pauses.Inc(route)
	t.log.Warn("endpoint paused", "route", route, "next_attempt", until.UTC().Format(time.RFC3339))
}

func (t *telemetry) onAdmission(state service.Admission, percent int64) {
	t.admission.Set(float64(state))

	if state == service.AdmissionOpen {
		t.log.Info("queue takes new messages again", "occupancy_percent", percent)

		return
	}

	t.log.Warn("queue near its limits", "admission", state.String(), "occupancy_percent", percent)
}

func (t *telemetry) onBindingWait(qid, route, bound, current string) {
	t.log.Warn("recipients wait for the egress identity they are bound to", "queue_id", qid, "route", route, "bound", bound, "current", current)
}

func (t *telemetry) onProbe(route, result string) {
	t.probes.Inc(route, result)
	t.log.Info("endpoint probe", "route", route, "result", result)
}

// holdCapacity exports the limits of the hold area.
func (t *telemetry) holdCapacity(l queue.HoldLimits) {
	t.holdBytes.Set(float64(l.MaxBytes))
	t.holdMessages.Set(float64(l.MaxMessages))
}

// capacity exports the configured queue limits.
func (t *telemetry) capacity(maxBytes, maxMessages int64) {
	t.capBytes.Set(float64(maxBytes))
	t.capMessages.Set(float64(maxMessages))
}

// prime creates the per-route counters the shipped alert rules watch at
// zero: endpoint pauses and failed automatic copies.
func (t *telemetry) prime(routes []string) {
	for _, r := range routes {
		t.pauses.Add(0, r)
		t.copies.Add(0, r)
	}
}
