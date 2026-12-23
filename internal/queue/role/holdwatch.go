package role

import (
	"context"
	"log/slog"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

// holdWatch warns of a hold area that fills up or holds mail for long
// (M13.1, ARCHITECTURE "Optional local hold"): in the log, repeated at most
// once per interval while a condition lasts, and with
// queue.hold_notify_by_mail_enabled as a digest to the postmaster. It never
// releases, returns or deletes anything.
type holdWatch struct {
	cfg       config.HoldArea
	instance  string
	inventory func(context.Context, time.Time) (queue.Inventory, error)
	log       *slog.Logger
	now       func() time.Time
	// mail submits a digest; nil without them.
	mail func(ctx context.Context, n dsn.HoldNotice) string

	started time.Time
	level   holdLevel
	warned  time.Time
	mailed  time.Time
	// leading reports whether this manager watches the area of a shared queue;
	// nil always does.
	leading func() bool
}

type holdLevel int

const (
	holdFine holdLevel = iota
	holdWarning
	holdCritical
)

// holdWatchEvery spaces the looks at the area.
const holdWatchEvery = time.Minute

func (h *holdWatch) run(ctx context.Context) {
	h.started = h.now()

	t := time.NewTicker(holdWatchEvery)
	defer t.Stop()

	for {
		if h.leading == nil || h.leading() {
			h.look(ctx)
		}

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// look reads the area once. An inventory that cannot be read says nothing;
// the queue's gauges report that.
func (h *holdWatch) look(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, inventoryTimeout)
	defer cancel()

	now := h.now()

	inv, err := h.inventory(rctx, now)
	if err != nil {
		return
	}

	age := time.Duration(0)
	if !inv.OldestHeld.IsZero() {
		age = now.Sub(inv.OldestHeld)
	}

	level := h.judge(inv, age)
	if level == holdFine {
		if h.level != holdFine {
			h.log.Info("hold area below its thresholds again", "messages", inv.HeldMessages, "bytes", inv.HeldBytes)
		}

		h.level = level

		return
	}

	// A step up is told at once, the same or a lower level at most once per
	// interval.
	if level > h.level || now.Sub(h.warned) >= h.cfg.RepeatInterval.Std() {
		h.log.Log(ctx, h.severity(level), "hold area needs attention", "critical", level == holdCritical, "messages", inv.HeldMessages, "max_messages", h.cfg.MaxMessages,
			"bytes", inv.HeldBytes, "max_bytes", h.cfg.MaxBytes, "oldest_seconds", int64(age.Seconds()))

		h.warned = now
	}

	h.level = level
	h.digest(ctx, inv, age, now)
}

func (h *holdWatch) severity(l holdLevel) slog.Level {
	if l == holdCritical {
		return slog.LevelError
	}

	return slog.LevelWarn
}

// judge compares the area with its thresholds.
func (h *holdWatch) judge(inv queue.Inventory, age time.Duration) holdLevel {
	reached := func(percent int64) bool {
		return share(inv.HeldMessages, h.cfg.MaxMessages) >= float64(percent) || share(inv.HeldBytes, h.cfg.MaxBytes) >= float64(percent)
	}

	switch {
	case inv.HeldMessages == 0:
		return holdFine
	case reached(h.cfg.CriticalPercent):
		return holdCritical
	case reached(h.cfg.WarningPercent), age >= h.cfg.WarningAge.Std():
		return holdWarning
	}

	return holdFine
}

// share is used in percent of limit, 0 without one.
func share(used, limit int64) float64 {
	if limit <= 0 {
		return 0
	}

	return 100 * float64(used) / float64(limit)
}

// digest sends at most one mail per interval, counted from the start of the
// process too, so a restart never adds one. A failure waits for the next
// interval like a success: it can never cause a flood.
func (h *holdWatch) digest(ctx context.Context, inv queue.Inventory, age time.Duration, now time.Time) {
	last := h.mailed
	if last.IsZero() {
		last = h.started
	}

	if h.mail == nil || now.Sub(last) < h.cfg.NotifyInterval.Std() {
		return
	}

	h.mailed = now

	if reason := h.mail(ctx, dsn.HoldNotice{
		Instance: h.instance, Messages: inv.HeldMessages, Bytes: inv.HeldBytes, MaxMessages: h.cfg.MaxMessages, MaxBytes: h.cfg.MaxBytes,
		Oldest: age, Critical: h.level == holdCritical, Now: now,
	}); reason != "" {
		h.log.Error("hold digest not sent", "reason", reason)
	}
}
