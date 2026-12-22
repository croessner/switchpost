//go:build unix

package role

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/admin"
	"github.com/croessner/switchpost/internal/queue/service"
)

// buildLuaWorker builds cmd/switchpost-lua once and points luahost at it.
var buildLuaWorker = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "queue-lua")
	if err != nil {
		return err
	}

	bin := filepath.Join(dir, "switchpost-lua")

	if out, err := exec.Command("go", "build", "-o", bin, "../../../cmd/switchpost-lua").CombinedOutput(); err != nil {
		return &os.PathError{Op: "build", Path: string(out), Err: err}
	}

	luahost.Program = func() (string, error) { return bin, nil }

	return nil
})

// adviceScript suggests a soft bounce finding, a finding at a path the
// candidate lacks for "bogus", and explains failed recipients by their
// first failed event; "liar" names evidence it was not offered.
const adviceScript = `
local p = { config = {}, ops = {} }

function p.config.check(ctx, params)
  if params.slow then
    while true do end
  end
  for _, path in ipairs(ctx.changed_paths) do
    if string.sub(path, -16) == "core.soft_bounce" and ctx.candidate[path] == "true" then
      return { action = "suggest", reason = "review", finding = "soft_bounce", path = path }
    end
    if path == "bogus" then
      return { action = "suggest", reason = "review", finding = "soft_bounce", path = "no/such/path" }
    end
  end
  if ctx.previous_generation == nil then error("no generation") end
  return { action = "continue", reason = "no_match" }
end

function p.ops.explain(ctx, params)
  if params.liar then
    return { action = "suggest", reason = "recorded", explanation = "recorded_failure", evidence_ids = { "A9R9" } }
  end
  for _, e in ipairs(ctx.events) do
    if e.kind == "attempt_failed" then
      if e.time_utc == nil or e.code ~= nil then error("event record") end
      return { action = "suggest", reason = "recorded", explanation = "recorded_failure", evidence_ids = { e.id } }
    end
  end
  return { action = "continue", reason = "no_match" }
end

return p
`

func adviceInstance(t *testing.T, calls ...config.LuaCall) config.Instance {
	t.Helper()

	if err := buildLuaWorker(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "advice.lua"), []byte(adviceScript), 0o600); err != nil {
		t.Fatal(err)
	}

	bind := func(stage, mode, onError string, read []string, extra func(*config.LuaBinding)) config.LuaBinding {
		b := config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: "advice.lua", Stage: stage, Mode: mode, OnError: onError,
			Read: read, Actions: []string{"suggest"}, ReasonKeys: []string{"review", "recorded", "no_match"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
		extra(&b)

		return b
	}

	checkRead := []string{"candidate", "previous_generation", "changed_paths"}
	explainRead := []string{"events", "question", "evidence_ids"}
	finding := func(b *config.LuaBinding) { b.Findings = []string{"soft_bounce"} }
	explanation := func(b *config.LuaBinding) { b.Explanations = []string{"recorded_failure"} }

	return config.Instance{
		LuaRoot: root,
		LuaPlatform: config.LuaPlatform{
			WorkerGrace: config.Duration(50 * time.Millisecond), StackFrames: 128, Registers: 4096, MaxIPCBytes: 131072, MaxCodeBytes: 1 << 20,
			MaxMessageCalls: 64, CPUTimeout: config.Duration(time.Second), MaxMessageCPU: config.Duration(5 * time.Second),
		},
		LuaWorker: config.LuaWorker{Processes: 1, MaxWaiting: 16, MemoryBytes: 128 << 20, MaxSourceBytes: 256 << 10, CompileTimeout: config.Duration(time.Second), MaxRestarts: 3, RestartWindow: config.Duration(time.Minute)},
		LuaBudget: config.LuaBudget{Timeout: config.Duration(500 * time.Millisecond), MaxInputBytes: 65536, MaxOutputBytes: 8192, MaxDepth: 8, MaxLookups: 4},
		LuaBindings: map[string]config.LuaBinding{
			"review": bind("config.check", "enforce", "block_activation", checkRead, finding),
			"watch":  bind("config.check", "observe", "continue", checkRead, finding),
			"stuck": bind("config.check", "enforce", "block_activation", checkRead, func(b *config.LuaBinding) {
				finding(b)
				b.ParamSchema = map[string]config.LuaParam{"slow": {Type: "boolean"}}
				b.Params = map[string][]string{"slow": {"true"}}
			}),
			"slow": bind("config.check", "observe", "continue", checkRead, func(b *config.LuaBinding) {
				finding(b)
				b.ParamSchema = map[string]config.LuaParam{"slow": {Type: "boolean"}}
				b.Params = map[string][]string{"slow": {"true"}}
			}),
			"explain":  bind("ops.explain", "enforce", "unavailable", explainRead, explanation),
			"observed": bind("ops.explain", "observe", "continue", explainRead, explanation),
			"liar": bind("ops.explain", "enforce", "unavailable", explainRead, func(b *config.LuaBinding) {
				explanation(b)
				b.ParamSchema = map[string]config.LuaParam{"liar": {Type: "boolean"}}
				b.Params = map[string][]string{"liar": {"true"}}
			}),
		},
		LuaCalls: calls,
	}
}

func openAdvice(t *testing.T, calls ...config.LuaCall) *luaHolder {
	t.Helper()

	g, err := openLuaGen("mx1", adviceInstance(t, calls...))
	if err != nil || g == nil {
		t.Fatalf("open: %v %v", g, err)
	}

	h := &luaHolder{log: slog.New(slog.DiscardHandler)}
	h.swap(g)
	t.Cleanup(func() { h.swap(nil) })

	return h
}

// TestLuaConfigCheck (M4.5 WP-3): an enforced config.check suggestion at
// a candidate path is a finding; an observed one is not; a path the
// candidate lacks breaks the contract and blocks the activation.
func TestLuaConfigCheck(t *testing.T) {
	h := openAdvice(t, config.LuaCall{Stage: "config.check", BindingRef: "watch"}, config.LuaCall{Stage: "config.check", BindingRef: "review"})
	known := func(p string) bool { return p == "core.instances/mx1/core.soft_bounce" }
	path := "core.instances/mx1/core.soft_bounce"

	f, err := h.checkConfig(context.Background(), map[string]any{"candidate": map[string]any{path: "true"}, "changed_paths": []any{path}, "previous_generation": "1"}, known)
	if err != nil || len(f) != 1 || f[0] != (admin.ConfigFinding{Binding: "review", Finding: "soft_bounce", Path: path, Reason: "review"}) {
		t.Fatalf("findings: %+v %v", f, err)
	}

	if f, err := h.checkConfig(context.Background(), map[string]any{"candidate": map[string]any{}, "changed_paths": []any{}, "previous_generation": "1"}, known); err != nil || len(f) != 0 {
		t.Fatalf("no change: %+v %v", f, err)
	}

	_, err = h.checkConfig(context.Background(), map[string]any{"candidate": map[string]any{}, "changed_paths": []any{"bogus"}, "previous_generation": "1"}, known)
	if !errors.Is(err, luahost.ErrCheckBlocked) || strings.Contains(err.Error(), "no/such/path") {
		t.Fatalf("unverifiable path: %v", err)
	}

	if _, err := h.checkConfig(context.Background(), map[string]any{"candidate": map[string]any{}, "changed_paths": []any{}}, known); !errors.Is(err, luahost.ErrCheckBlocked) {
		t.Fatalf("script error: %v", err)
	}

	if f, err := (*luaHolder)(nil).checkConfig(context.Background(), nil, known); err != nil || f != nil {
		t.Fatalf("without a runtime: %+v %v", f, err)
	}
}

// TestLuaExplain (M4.5 WP-3): an explanation rests on offered events; a
// binding naming other evidence is unavailable; observed bindings are not
// answered; without a binding the explainer is absent.
func TestLuaExplain(t *testing.T) {
	h := openAdvice(t, config.LuaCall{Stage: "ops.explain", BindingRef: "explain"}, config.LuaCall{Stage: "ops.explain", BindingRef: "observed"}, config.LuaCall{Stage: "ops.explain", BindingRef: "liar"})

	events := []admin.Event{
		{ID: "A1R0", Recipient: 0, Attempt: 1, State: queue.StateDeferred, Code: 451},
		{ID: "A2R0", Recipient: 0, Attempt: 2, State: queue.StateFailed, Code: 550, Enhanced: "5.1.1", At: time.Now()},
	}

	ex, err := h.Explain(context.Background(), "Q1", events, "why")
	if err != nil || len(ex) != 2 {
		t.Fatalf("explain: %+v %v", ex, err)
	}

	if ex[0].Binding != "explain" || ex[0].Status != admin.ExplainSuggested || !slices.Equal(ex[0].EvidenceIDs, []string{"A2R0"}) || ex[0].Explanation != "recorded_failure" {
		t.Fatalf("suggestion: %+v", ex[0])
	}

	if ex[1].Binding != "liar" || ex[1].Status != admin.ExplainUnavailable || ex[1].EvidenceIDs != nil {
		t.Fatalf("foreign evidence: %+v", ex[1])
	}

	if ex, err := h.Explain(context.Background(), "Q1", events[:1], ""); err != nil || ex[0].Status != admin.ExplainNone {
		t.Fatalf("no suggestion: %+v %v", ex, err)
	}

	empty := openAdvice(t, config.LuaCall{Stage: "config.check", BindingRef: "review"})
	if _, err := empty.Explain(context.Background(), "Q1", events, ""); !errors.Is(err, admin.ErrNoExplainer) {
		t.Fatalf("without ops.explain: %v", err)
	}
}

// TestLuaHolderRetires: a replaced runtime closes after its last call.
func TestLuaHolderRetires(t *testing.T) {
	h := openAdvice(t, config.LuaCall{Stage: "ops.explain", BindingRef: "explain"})

	g := h.acquire()
	h.swap(nil)

	if g.rt.Processes("enforce") == 0 {
		t.Fatal("a runtime in use was closed")
	}

	h.release(g)

	deadline := time.Now().Add(5 * time.Second)
	for g.rt.Processes("enforce") != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if g.rt.Processes("enforce") != 0 {
		t.Fatal("a retired runtime stayed open after its last call")
	}
}

// TestLuaObserveApart: an observed config.check
// binding that runs to its deadline neither delays nor vetoes the
// review.
func TestLuaObserveApart(t *testing.T) {
	h := openAdvice(t, config.LuaCall{Stage: "config.check", BindingRef: "slow"}, config.LuaCall{Stage: "config.check", BindingRef: "review"})
	path := "core.instances/mx1/core.soft_bounce"

	start := time.Now()

	f, err := h.checkConfig(context.Background(), map[string]any{"candidate": map[string]any{path: "true"}, "changed_paths": []any{path}, "previous_generation": "1"}, func(p string) bool { return p == path })
	if err != nil || len(f) != 1 {
		t.Fatalf("review beside a slow observer: %+v %v", f, err)
	}

	if d := time.Since(start); d > 400*time.Millisecond {
		t.Fatalf("the observer delayed the review by %v", d)
	}
}

// TestCandidateFields (S8, S11): changed paths carry
// the candidate's values, a changed script under the same binding is
// listed with its digest, and known accepts whole segments only.
func TestCandidateFields(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	for _, f := range []string{"chain.pem", "key.pem", "key2.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tls := "tls.profiles:\n  edge:\n    tls.certificates:\n      - tls.chain: \"${file:" + dir + "/chain.pem}\"\n        tls.private_key: \"${file:" + dir + "/KEY}\"\n"

	compile := func(src string) *config.Generation {
		p := filepath.Join(t.TempDir(), "switchpost.yaml")
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}

		g, diags := config.Compile(config.Options{Path: p, Offline: true, Getenv: func(string) string { return "" }})
		if g == nil {
			t.Fatalf("compile: %v", diags)
		}

		return g
	}

	const inst = "mx.Kunde.example"

	cur := compile(string(raw) + strings.Replace(tls, "KEY", "key.pem", 1))
	next := compile(strings.Replace(string(raw), `core.hostname: "mx.example.test"`, `core.hostname: "mx2.example.test"`, 1) + strings.Replace(tls, "KEY", "key2.pem", 1))
	key := "tls.profiles/edge/tls.certificates/0/tls.private_key"

	host := "core.instances/" + inst + "/core.hostname"
	src := "core.instances/" + inst + "/lua.bindings/review/lua.source_sha256"

	fields, known := luahost.CandidateFields(cur, next, inst, "4", map[string]string{"review": "aa", "same": "bb"}, map[string]string{"review": "cc", "same": "bb"})

	// The changed key file is listed, its value never offered.
	if got := fields["changed_paths"]; !slices.Equal(got.([]any), []any{host, src, key}) {
		t.Fatalf("changed paths: %v", got)
	}

	if c := fields["candidate"].(map[string]any); c[host] != `"mx2.example.test"` || c[src] != "cc" || len(c) != 2 {
		t.Fatalf("candidate: %v", c)
	}

	if fields["previous_generation"] != "4" {
		t.Fatalf("generation: %v", fields["previous_generation"])
	}

	for p, want := range map[string]bool{
		host: true, "core.instances/" + inst: true, "core.instances": true, src: true,
		"core.instances/" + inst + "/lua.bindings/same/lua.source_sha256": true,
		"core.inst": false, "core.instances/mx": false, host + "x": false, "": false,
	} {
		if known(p) != want {
			t.Errorf("known(%q) = %v", p, !want)
		}
	}

	if f, _ := luahost.CandidateFields(cur, cur, inst, "4", nil, nil); len(f["changed_paths"].([]any)) != 0 {
		t.Fatalf("no change: %v", f["changed_paths"])
	}
}

// TestExplainFields: events are the closed v1 record,
// an attempt's result and a lifetime end told apart by kind.
func TestExplainFields(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

	fields, offered := explainFields([]admin.Event{
		{ID: "A2R0", Recipient: 0, Attempt: 2, At: at, State: queue.StateDeferred, Code: 451, Reason: "peer text"},
		{ID: "L0", Recipient: 0, State: queue.StateFailed},
	}, "why")

	want := []any{
		map[string]any{"id": "A2R0", "kind": "attempt_deferred", "time_utc": "2026-12-21T09:00:00Z"},
		map[string]any{"id": "L0", "kind": "lifetime_failed"},
	}

	got := fields["events"].([]any)
	if len(got) != len(want) {
		t.Fatalf("events: %v", got)
	}

	for i := range want {
		if !maps.Equal(got[i].(map[string]any), want[i].(map[string]any)) {
			t.Errorf("event %d: %v", i, got[i])
		}
	}

	if !offered["A2R0"] || !offered["L0"] || len(offered) != 2 || fields["question"] != "why" {
		t.Fatalf("offered %v, fields %v", offered, fields)
	}
}

// laterCancel reports cancellation from its second check on, as if the
// request expired while the candidate's workers started.
type laterCancel struct {
	context.Context

	checks int
}

func (c *laterCancel) Err() error {
	c.checks++
	if c.checks > 1 {
		return context.Canceled
	}

	return nil
}

// TestActivateCancelledDuringLuaStart: a request that
// ends while the candidate's Lua runtime starts activates nothing.
func TestActivateCancelledDuringLuaStart(t *testing.T) {
	cur := &config.Generation{}
	r := newReloader(Options{Log: slog.New(slog.DiscardHandler), Gen: cur}, nil, service.Reports{})

	ctx := &laterCancel{Context: t.Context()}

	if _, err := r.activate(ctx, Candidate{Gen: &config.Generation{}}, config.Instance{}, nil, service.Reports{}, admin.ConfigPlan{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("activation after the request ended: %v", err)
	}

	if r.cur != cur || ctx.checks != 2 {
		t.Fatalf("generation changed: %v, checks %d", r.cur != cur, ctx.checks)
	}
}

// TestLuaReviewOutOfTime: an enforced review that runs
// out of request time judged nothing and answers busy, not a refusal.
func TestLuaReviewOutOfTime(t *testing.T) {
	h := openAdvice(t, config.LuaCall{Stage: "config.check", BindingRef: "stuck"})

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err := h.checkConfig(ctx, map[string]any{"candidate": map[string]any{}, "changed_paths": []any{}, "previous_generation": "1"}, func(string) bool { return false })
	if !errors.Is(err, admin.ErrReloaderBusy) || errors.Is(err, luahost.ErrCheckBlocked) {
		t.Fatalf("review out of time: %v", err)
	}
}
