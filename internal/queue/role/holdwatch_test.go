package role

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
	"github.com/croessner/switchpost/internal/testlog"
)

// TestHoldWatch (M13.1): the area's thresholds by number, size and age; a
// condition that lasts is told again once per interval, a worse one at once;
// the digest comes once per interval, never right after a start and not again
// at once when it fails; an unreadable inventory says nothing.
func TestHoldWatch(t *testing.T) {
	var (
		log     testlog.Buffer
		inv     queue.Inventory
		fail    error
		notices []dsn.HoldNotice
	)

	start := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	now := start
	h := &holdWatch{
		cfg: config.HoldArea{MaxMessages: 100, MaxBytes: 1000, WarningPercent: 80, CriticalPercent: 95, WarningAge: config.Duration(24 * time.Hour), RepeatInterval: config.Duration(time.Hour), NotifyInterval: config.Duration(2 * time.Hour)},
		log: slog.New(slog.NewTextHandler(&log, nil)), now: func() time.Time { return now }, started: start, instance: "mx",
		inventory: func(context.Context, time.Time) (queue.Inventory, error) { return inv, fail },
		mail: func(_ context.Context, n dsn.HoldNotice) string {
			notices = append(notices, n)

			return "digest.no_route"
		},
	}

	for i, tc := range []struct {
		after           time.Duration
		messages, bytes int64
		held            time.Duration // age of the oldest hold
		fail            error
		line            string
		mails           int
	}{
		{0, 0, 0, 0, nil, "", 0},
		{time.Minute, 79, 799, time.Hour, nil, "", 0},
		{time.Minute, 80, 0, time.Hour, nil, "level=WARN", 0},
		{time.Minute, 81, 0, time.Hour, nil, "", 0},
		{time.Minute, 81, 950, time.Hour, nil, "level=ERROR", 0},
		{time.Minute, 81, 0, time.Hour, nil, "", 0},
		{time.Hour, 81, 0, time.Hour, nil, "level=WARN", 0},
		{time.Hour, 95, 0, time.Hour, nil, "level=ERROR", 1},
		{time.Minute, 95, 0, time.Hour, nil, "", 1},
		{time.Minute, 95, 0, time.Hour, errors.New("down"), "", 1},
		{time.Minute, 1, 1, 23 * time.Hour, nil, "level=INFO", 1},
		{2 * time.Hour, 1, 1, 25 * time.Hour, nil, "level=WARN", 2},
	} {
		now = now.Add(tc.after)
		inv, fail = queue.Inventory{HeldMessages: tc.messages, HeldBytes: tc.bytes, OldestHeld: now.Add(-tc.held)}, tc.fail

		log.Reset()
		h.look(t.Context())

		// The failed digest logs a line of its own.
		first, _, _ := strings.Cut(log.String(), "\n")
		if tc.line == "" && first != "" || !strings.Contains(first, tc.line) || len(notices) != tc.mails {
			t.Errorf("step %d: %d digests, log %q", i, len(notices), log.String())
		}
	}

	if n := notices[0]; !n.Critical || n.Messages != 95 || n.MaxMessages != 100 || n.Instance != "mx" || n.Oldest != time.Hour {
		t.Errorf("digest %+v", n)
	}
}

// TestHoldNoticeText: the digest carries counts only, and refuses a
// destination that could break its header.
func TestHoldNoticeText(t *testing.T) {
	n := dsn.HoldNotice{Hostname: "mx.example.test", Instance: "mx", To: "post@example.test", Messages: 3, MaxMessages: 10, Bytes: 5000, Oldest: 90 * time.Minute, Now: time.Unix(0, 0)}

	b, err := dsn.BuildHoldNotice(n)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"To: <post@example.test>\r\n", "Auto-Submitted: auto-generated\r\n", "Messages on hold: 3 of 10\r\n", "Octets on hold: 5000\r\n", "Longest hold: 1h30m0s\r\n"} {
		if !strings.Contains(string(b.Content), want) {
			t.Errorf("lacks %q:\n%s", want, b.Content)
		}
	}

	n.To = "a@b.test>\r\nBcc: <c@d.test"
	if _, err := dsn.BuildHoldNotice(n); err == nil {
		t.Error("a broken destination accepted")
	}
}
