// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package role

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/queue/admin"
)

// luaGen is the queue manager's Lua runtime of one generation: the
// config.check and ops.explain bindings its management API runs (M4.5
// WP-3) and the queue role's own rows (M7.1, ARCHITECTURE "Reports and
// additional advisory functions").
type luaGen struct {
	rt             *luahost.Runtime
	check, explain []luaapi.Binding
	// rows are the queue role's own bindings per stage, and advice what
	// they may name (M7.1).
	rows    map[string][]luaapi.Binding
	advice  advice
	refs    int
	retired bool
}

// openLuaGen starts the runtime of the lua.calls entries at the
// configuration, operations and queue rows; nil without such a binding. A missing or unsafe script
// fails the generation, as in every other role.
func openLuaGen(instance string, ic config.Instance) (*luaGen, error) {
	rt, err := luahost.Open(instance, ic, nil, luareg.RoleConfig, luareg.RoleOps, luareg.RoleQueue)
	if err != nil || rt == nil {
		return nil, err
	}

	g := &luaGen{rt: rt, rows: map[string][]luaapi.Binding{}, advice: newAdvice(ic)}

	for _, c := range ic.LuaCalls {
		b, ok := rt.Bindings[c.BindingRef]
		if !ok || b.Stage != c.Stage {
			continue
		}

		switch c.Stage {
		case "config.check":
			g.check = append(g.check, b)
		case "ops.explain":
			g.explain = append(g.explain, b)
		default:
			g.rows[c.Stage] = append(g.rows[c.Stage], b)
		}
	}

	return g, nil
}

// luaHolder hands out the active generation's runtime; a replaced one
// closes once its last call returned.
type luaHolder struct {
	mu  sync.Mutex
	cur *luaGen
	log *slog.Logger
	// jobs are observed calls and notices of the queue rows, run by one
	// worker started with the first of them.
	start   sync.Once
	jobs    chan func()
	dropped atomic.Int64
}

func (h *luaHolder) acquire() *luaGen {
	if h == nil {
		return nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.cur != nil {
		h.cur.refs++
	}

	return h.cur
}

func (h *luaHolder) release(g *luaGen) {
	if g == nil {
		return
	}

	h.mu.Lock()
	g.refs--
	done := g.retired && g.refs == 0
	h.mu.Unlock()

	if done {
		g.rt.Close()
	}
}

// swap activates next (nil for none) and retires the previous runtime.
func (h *luaHolder) swap(next *luaGen) {
	h.mu.Lock()
	old := h.cur
	h.cur = next

	done := false

	if old != nil {
		old.retired = true
		done = old.refs == 0
	}
	h.mu.Unlock()

	if done {
		old.rt.Close()
	}
}

// call runs one binding over the fields it may read; qid names the job it
// concerns, empty for none.
func (g *luaGen) call(ctx context.Context, b luaapi.Binding, fields map[string]any, qid string) (luaapi.Result, error) {
	return g.rt.Run(ctx, b, fields, qid)
}

// checkConfig runs the active generation's config.check bindings over a
// candidate (luahost.Runtime.CheckConfig). Observed bindings run apart, on
// their own deadline, so they can never delay or veto a candidate.
func (h *luaHolder) checkConfig(ctx context.Context, fields map[string]any, known func(string) bool) ([]admin.ConfigFinding, error) {
	g := h.acquire()
	defer h.release(g)

	if g == nil || len(g.check) == 0 {
		return nil, nil
	}

	h.observe(g, g.check, func(ctx context.Context, b luaapi.Binding) { g.rt.ObserveConfig(ctx, b, fields, known, h.log) })

	found, err := g.rt.CheckConfig(ctx, g.check, fields, known, h.log)

	var out []admin.ConfigFinding
	for _, f := range found {
		out = append(out, admin.ConfigFinding{Binding: f.Binding, Finding: f.Finding, Path: f.Path, Reason: f.Reason})
	}

	if errors.Is(err, luahost.ErrCheckTimeout) {
		err = fmt.Errorf("%w: %w", admin.ErrReloaderBusy, context.DeadlineExceeded)
	}

	return out, err
}

// observe runs the observed bindings of list in the background, each on
// its own deadline, holding the generation until they return.
func (h *luaHolder) observe(g *luaGen, list []luaapi.Binding, run func(context.Context, luaapi.Binding)) {
	var observed []luaapi.Binding

	for _, b := range list {
		if b.Mode == "observe" {
			observed = append(observed, b)
		}
	}

	if len(observed) == 0 {
		return
	}

	h.mu.Lock()
	g.refs++
	h.mu.Unlock()

	go func() {
		defer h.release(g)

		for _, b := range observed {
			run(context.Background(), b)
		}
	}()
}

// Explain runs the active generation's enforced ops.explain bindings over
// a page of one job's recorded events (admin.Explainer). A suggestion
// must rest on events it was offered; a failed or invalid call answers
// unavailable for that binding (lua.on_error: unavailable). Observed
// bindings are logged only. Nothing is recorded or changed.
func (h *luaHolder) Explain(ctx context.Context, qid string, events []admin.Event, question string) ([]admin.Explanation, error) {
	g := h.acquire()
	defer h.release(g)

	if g == nil || len(g.explain) == 0 {
		return nil, admin.ErrNoExplainer
	}

	fields, offered := explainFields(events, question)

	explain := func(ctx context.Context, b luaapi.Binding) (luaapi.Result, error) {
		res, err := g.call(ctx, b, fields, "")
		if err == nil && res.Action == "suggest" && slices.ContainsFunc(res.EvidenceIDs, func(id string) bool { return !offered[id] }) {
			err = fmt.Errorf("%w: evidence not among the offered events", luaapi.ErrInvalid)
		}

		return res, err
	}

	h.observe(g, g.explain, func(ctx context.Context, b luaapi.Binding) {
		res, err := explain(ctx, b)

		switch {
		case err != nil:
			h.log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "qid", qid, "error", err)
		case res.Action == "suggest":
			h.log.Info("explanation observed", "rule", b.ID, "qid", qid, "explanation", res.Explanation, "evidence", strings.Join(res.EvidenceIDs, ","), "reason", res.Reason)
		}
	})

	out := []admin.Explanation{}

	for _, b := range g.explain {
		if b.Mode == "observe" {
			continue
		}

		res, err := explain(ctx, b)

		switch {
		case err != nil:
			h.log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "qid", qid, "error", err)
			out = append(out, admin.Explanation{Binding: b.ID, Status: admin.ExplainUnavailable})
		case res.Action == "suggest":
			out = append(out, admin.Explanation{Binding: b.ID, Status: admin.ExplainSuggested, Explanation: res.Explanation, EvidenceIDs: res.EvidenceIDs, Reason: res.Reason})
		default:
			out = append(out, admin.Explanation{Binding: b.ID, Status: admin.ExplainNone, Reason: res.Reason})
		}
	}

	return out, nil
}

// explainFields builds ops.explain's input from a page of events and
// returns the offered evidence IDs.
func explainFields(events []admin.Event, question string) (map[string]any, map[string]bool) {
	list := make([]any, 0, len(events))
	ids := make([]any, 0, len(events))
	offered := map[string]bool{}

	// The v1 event record is closed: id, kind and time_utc (ARCHITECTURE
	// "Field dictionary and limits"). The kind is the recorded outcome:
	// attempt_<state> for an attempt's result, lifetime_<state> for the
	// end of a recipient's lifetime.
	for _, e := range events {
		kind := "attempt_" + string(e.State)
		if e.Attempt == 0 {
			kind = "lifetime_" + string(e.State)
		}

		ev := map[string]any{"id": e.ID, "kind": kind}
		if !e.At.IsZero() {
			ev["time_utc"] = e.At.UTC().Format(time.RFC3339Nano)
		}

		list = append(list, ev)
		ids = append(ids, e.ID)
		offered[e.ID] = true
	}

	return map[string]any{"events": list, "evidence_ids": ids, "question": question}, offered
}
