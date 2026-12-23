//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const queueAdviceLua = `
local p = { queue = {} }

function p.queue.classify(ctx, params)
  return { action = "suggest", reason = "known", class_ref = "bulk" }
end

function p.queue.retry(ctx, params)
  if ctx.last_result.reply.code == 451 then
    return { action = "suggest", reason = "busy", category = "overload", retry_profile_ref = "slow" }
  end
  return { action = "continue", reason = "known" }
end

function p.queue.pace(ctx, params)
  return { action = "suggest", reason = "busy", rate_percent = 50, duration_ms = 99999999 }
end

return p
`

// queueAdviceConfig binds queueAdviceLua to the three advice rows, limits
// the relay route to four commands per hour and domain and returns the
// counter journal's path with the configuration.
func queueAdviceConfig(t *testing.T, cfg, dir string) (string, string) {
	t.Helper()

	root, rates := filepath.Join(dir, "lua"), filepath.Join(dir, "rates")
	journal := filepath.Join(rates, "counters.jsonl")

	for _, d := range []string{root, rates} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	for f, text := range map[string]string{filepath.Join(root, "queue.lua"): queueAdviceLua, journal: ""} {
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	bind := func(name, extra string) string {
		return fmt.Sprintf(`      %[1]s:
        lua.api_version: 1
        lua.language: lua51
        lua.file: queue.lua
        lua.stage: queue.%[1]s
        lua.mode: enforce
        lua.on_error: continue
        lua.actions: [suggest]
        lua.reason_keys: [known, busy]
%[2]s`, name, extra)
	}

	cfg = mustReplace(cfg, "    smtp.ehlo_name: \"mx.example.test\"\n", fmt.Sprintf(`    smtp.ehlo_name: "mx.example.test"
    smtp.rate_state_directory: %q
    queue.classes:
      bulk:
        queue.max_active_deliveries: 1
    queue.retry_profiles:
      slow:
        queue.initial_interval: "2h"
        queue.max_interval: "6h"
    queue.max_pace_duration: "30m"
    lua.root: %q
    lua.worker:
      lua.processes: 1
    lua.bindings:
%s    lua.calls:
      - lua.stage: queue.classify
        lua.binding_ref: classify
      - lua.stage: queue.retry
        lua.binding_ref: retry
      - lua.stage: queue.pace
        lua.binding_ref: pace
`, rates, root,
		bind("classify", "        lua.class_allowlist_ref: [bulk]\n")+
			bind("retry", "        lua.read: [last_result]\n        lua.required: [last_result]\n        lua.retry_profile_allowlist_ref: [slow]\n        lua.categories: [overload]\n")+
			bind("pace", "")))

	cfg = mustReplace(cfg, "  relay:\n    routing.transport: smtp\n", "  relay:\n    routing.transport: smtp\n    smtp.default_destination_limit_ref: small\n")

	return cfg + fmt.Sprintf("smtp.rate_limits:\n  small:\n    smtp.windows:\n      - smtp.window: \"1h\"\n        smtp.max_recipient_attempts: 4\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.users: [\"%d\"]\n", os.Getuid()), journal
}

// checkAdviceLogged checks each accepted suggestion's log, and that the
// first failure is due after the profile's interval.
func checkAdviceLogged(t *testing.T, e *env) {
	t.Helper()

	if l := e.logLines("deliver", "rate reduced")[0]; l["previous"] != "4/1h0m0s" || l["limit"] != "2/1h0m0s" || l["domain"] != "example.org" {
		t.Fatalf("reduction %v", l)
	}

	for _, msg := range []string{"delivery class accepted", "retry profile accepted"} {
		if len(e.logLines("queue", msg)) != 1 {
			t.Fatalf("no log line %q", msg)
		}
	}

	if l := e.logLines("queue", "rate reduction accepted"); len(l) != 1 || l[0]["duration_us"] != float64((30*time.Minute).Microseconds()) {
		t.Fatalf("the suggested duration is not capped: %v", l)
	}

	out := e.logLines("queue", "recipient outcome")
	if len(out) != 1 {
		t.Fatalf("outcomes %v", out)
	}

	due, err := time.Parse(time.RFC3339Nano, fmt.Sprint(out[0]["next_attempt"]))
	if err != nil || time.Until(due) < 115*time.Minute {
		t.Fatalf("next attempt %v (%v), want two hours", out[0], err)
	}
}

// TestQueueAdvice (M7.1): the queue manager's advice across the real role
// processes: a class is stored with the job, a 451 is retried after the
// profile's interval instead of the instance's, and the worker lowers its
// own rate for the failing domain, still after its restart, so the second
// of two recipients there waits for room.
func TestQueueAdvice(t *testing.T) {
	var journal string

	e := startConfig(t, "1m", func(cfg, dir string) string {
		cfg, journal = queueAdviceConfig(t, cfg, dir)

		return cfg
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "451 4.7.1 try again later" }
	e.relay.mu.Unlock()

	queued := func(rcpts ...string) string {
		t.Helper()

		reply := send(t, e.dial(), "sender@example.test", rcpts, message)
		expect(t, reply, "250 2.0.0 Queued as ")

		return strings.TrimPrefix(reply, "250 2.0.0 Queued as ")
	}

	queued("first@example.org")
	eventually(t, "the rate reduced", func() bool { return len(e.logLines("deliver", "rate reduced")) == 1 })

	checkAdviceLogged(t, e)

	// The reduction outlives the worker: one of the two is left.
	if _, err := e.stop("deliver"); err != nil {
		t.Fatal(err)
	}

	e.restart("deliver")

	qid := queued("second@example.org", "third@example.org")

	eventually(t, "one recipient waiting for room", func() bool {
		out, _, err := e.admin("inspect", qid)

		return err == nil && strings.Count(out, `"budget.wait"`) >= 1 && strings.Count(out, "451") >= 1
	})

	if b, err := os.ReadFile(journal); err != nil || !strings.Contains(string(b), `"why":"busy"`) {
		t.Fatalf("journal without the reduction: %v", err)
	}
}
