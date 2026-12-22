//go:build unix

package role

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/service"
)

// queueScript answers every queue row from the fields it may read.
const queueScript = `
local p = { queue = {}, dsn = {} }

function p.queue.classify(ctx, params)
  if ctx.origin == "external" and ctx.auth.authenticated and ctx.auth.account_id == "svc" and ctx.recipient_count == 1 then
    return { action = "suggest", reason = "trusted", class_ref = "transactional" }
  end
  if ctx.message_kind == "report" then
    return { action = "suggest", reason = "trusted", class_ref = "unknown" }
  end
  return { action = "continue", reason = "no_match" }
end

function p.queue.retry(ctx, params)
  local r = ctx.last_result.reply
  if r and r.code == 451 and ctx.attempts == 2 and ctx.consecutive_failures == 2 and ctx.remaining_ms > 0 and ctx.limits.initial_interval_ms == 300000 then
    return { action = "suggest", reason = "busy", category = "overload", retry_profile_ref = "slow" }
  end
  return { action = "continue", reason = "no_match" }
end

function p.queue.pace(ctx, params)
  if ctx.recent_failures < 3 then return { action = "continue", reason = "no_match" } end
  if ctx.recipient_domain == "zero.test" then
    return { action = "suggest", reason = "busy", rate_percent = 0, duration_ms = 1000 }
  end
  return { action = "suggest", reason = "busy", rate_percent = 50, duration_ms = ctx.limits.max_duration_ms * 100 }
end

function p.dsn.prepare(ctx, params)
  if ctx.report_kind == "delay" and ctx.results[1].class == "deferred" and ctx.return_mode == "headers" then
    return { action = "defer", reason = "busy" }
  end
  if ctx.report_kind == "expanded" then error("synthetic") end
  return { action = "continue", reason = "no_match" }
end

function p.dsn.result(ctx, params)
  if ctx.original_queue_id ~= "Q1" then error("queue id") end
  return { action = "continue", reason = "no_match" }
end

return p
`

// syncBuffer is a log sink the background worker shares with the test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.Write(p)
}

func (s *syncBuffer) wait(t *testing.T, want string) {
	t.Helper()

	for range 500 {
		s.mu.Lock()
		ok := strings.Contains(s.b.String(), want)
		s.mu.Unlock()

		if ok {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("no log line with %q", want)
}

func openQueueRows(t *testing.T, mode string) (*luaHolder, *syncBuffer) {
	t.Helper()

	ic := adviceInstance(t)
	if err := os.WriteFile(filepath.Join(ic.LuaRoot, "queue.lua"), []byte(queueScript), 0o600); err != nil {
		t.Fatal(err)
	}

	ic.Retry = config.Retry{InitialInterval: config.Duration(5 * time.Minute), MaxInterval: config.Duration(4 * time.Hour), MaxAttempts: 64, MaxAge: config.Duration(120 * time.Hour)}
	ic.RetryProfiles = map[string]config.RetryProfile{"slow": {InitialInterval: config.Duration(15 * time.Minute), MaxInterval: config.Duration(4 * time.Hour)}}
	ic.Classes = map[string]config.QueueClass{"transactional": {MaxActive: 20}}
	ic.MaxPace = config.Duration(10 * time.Minute)
	ic.LuaBindings, ic.LuaCalls = map[string]config.LuaBinding{}, nil

	for stage, read := range map[string][]string{
		"queue.classify": {"origin", "auth", "message_kind", "message_bytes", "recipient_count"},
		"queue.retry":    {"binding", "last_result", "attempts", "consecutive_failures", "remaining_ms", "limits"},
		"queue.pace":     {"binding", "recipient_domain", "reply", "recent_failures", "limits"},
		"dsn.prepare":    {"report_kind", "results", "original_queue_id", "return_mode", "message_bytes"},
		"dsn.result":     {"report_kind", "results", "original_queue_id"},
	} {
		b := config.LuaBinding{APIVersion: 1, Language: "lua51", File: "queue.lua", Stage: stage, Mode: mode, OnError: "continue", Read: read, Actions: []string{"suggest"},
			ReasonKeys: []string{"trusted", "busy", "no_match"}, Budget: config.LuaBindingBudget{MaxLookups: -1}}

		switch stage {
		case "queue.classify":
			b.Classes = []string{"transactional"}
		case "queue.retry":
			b.RetryProfile, b.Categories = []string{"slow"}, []string{"overload"}
		case "dsn.prepare":
			b.Actions = []string{"defer"}
			if mode == "enforce" {
				b.OnError = "defer"
			}
		case "dsn.result":
			b.Actions = nil
		}

		ic.LuaBindings[stage] = b
		ic.LuaCalls = append(ic.LuaCalls, config.LuaCall{Stage: stage, BindingRef: stage})
	}

	g, err := openLuaGen("mx1", ic)
	if err != nil || g == nil {
		t.Fatalf("open: %v %v", g, err)
	}

	log := &syncBuffer{}
	h := &luaHolder{log: slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	h.swap(g)
	t.Cleanup(func() { h.swap(nil) })

	return h, log
}

var (
	submitted = queue.Envelope{Account: "svc", Recipients: []queue.Recipient{{Effective: "a@x.test"}}}
	repeated  = service.Failure{QID: "Q1", Route: "relay", Domain: "x.test", Result: queue.Result{Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1"}, Attempts: 2, Consecutive: 2, Remaining: time.Hour, Recent: 3}
	delayed   = service.ReportFacts{Kind: "delay", Original: "Q1", Return: "headers", Results: []service.ReportResult{{Class: "deferred", Code: 451}}}
)

// TestQueueRows (M7.1): every row's accepted answer takes effect within
// its bound and is logged with the value it replaces; a suggestion
// outside the grants or bounds changes nothing.
func TestQueueRows(t *testing.T) {
	h, log := openQueueRows(t, "enforce")
	ctx := context.Background()

	if c := h.Classify(ctx, submitted, 100); c != "transactional" {
		t.Fatalf("class %q", c)
	}

	for name, env := range map[string]queue.Envelope{"other mail": {Recipients: submitted.Recipients}, "class not granted": {Report: &queue.ReportOf{QueueID: "Q0"}}} {
		if c := h.Classify(ctx, env, 100); c != "" {
			t.Errorf("%s: class %q", name, c)
		}
	}

	if p := h.Retry(ctx, repeated); p == nil || p.InitialInterval != 15*time.Minute {
		t.Fatalf("profile %+v", p)
	}

	log.wait(t, `previous_interval=10m0s interval=30m0s`)

	first := repeated
	first.Attempts, first.Consecutive = 1, 1

	if p := h.Retry(ctx, first); p != nil {
		t.Fatalf("profile %+v at the first failure", p)
	}

	if !h.Has("queue.pace") {
		t.Fatal("the pace binding is not seen")
	}

	if b := h.Pace(ctx, repeated); b == nil || *b != (queuewire.Brake{Domain: "x.test", Percent: 50, DurationMS: 600000, Rule: "queue.pace", Reason: "busy"}) {
		t.Fatalf("brake %+v", b)
	}

	zero := repeated
	zero.Domain = "zero.test"

	if b := h.Pace(ctx, zero); b != nil {
		t.Fatalf("a brake to nothing: %+v", b)
	}

	if !h.DeferReport(ctx, delayed) {
		t.Fatal("report not deferred")
	}

	final, broken := delayed, delayed
	final.Kind, broken.Kind = "final", "expanded"

	if h.DeferReport(ctx, final) || !h.DeferReport(ctx, broken) {
		t.Fatal("a continue defers, or a failed call does not")
	}

	h.ReportResult(delayed)
	log.wait(t, `msg="stage entry noticed" stage=dsn.result`)

	other := delayed
	other.Original = "Q2"
	h.ReportResult(other)
	log.wait(t, `msg="stage entry failed" stage=dsn.result`)
}

// TestQueueRowsObserved: an observed row changes nothing and only logs
// what it would have done.
func TestQueueRowsObserved(t *testing.T) {
	h, log := openQueueRows(t, "observe")
	ctx := context.Background()

	if h.Classify(ctx, submitted, 100) != "" || h.Retry(ctx, repeated) != nil || h.Pace(ctx, repeated) != nil || h.DeferReport(ctx, delayed) {
		t.Fatal("observation has an effect")
	}

	for _, stage := range []string{"queue.classify", "queue.retry", "queue.pace", "dsn.prepare"} {
		log.wait(t, `msg="stage entry observed" stage=`+stage)
	}

	var none luaHolder
	if none.Classify(ctx, submitted, 1) != "" || none.Retry(ctx, repeated) != nil || none.Pace(ctx, repeated) != nil || none.DeferReport(ctx, delayed) || none.Has("queue.pace") {
		t.Fatal("advice without a runtime")
	}

	none.ReportResult(delayed)
}
