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
	rt, err := luahost.Open(instance, ic, luareg.RoleConfig, luareg.RoleOps, luareg.RoleQueue)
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
	in := map[string]any{}

	for _, k := range b.Read {
		if v, ok := fields[k]; ok && v != nil {
			in[k] = v
		}
	}

	for _, k := range b.Required {
		if _, ok := in[k]; !ok {
			return luaapi.Result{}, errors.New("lua: required field unavailable: " + k)
		}
	}

	meta := g.rt.Meta(ctx, b, "", b.Mode == "observe")
	if qid != "" {
		meta["queue_id"] = qid
	}

	in["meta"] = meta

	cctx, cancel := context.WithTimeout(ctx, time.Duration(b.Timeout)*time.Millisecond+time.Second)
	defer cancel()

	raw, _, err := g.rt.Call(cctx, b, in)
	if err != nil {
		return luaapi.Result{}, err
	}

	return luaapi.Check(b, raw)
}

// errCheckBlocked refuses a candidate whose enforced config.check binding
// failed (lua.on_error: block_activation).
var errCheckBlocked = errors.New("config.check failed")

// checkConfig runs the active generation's config.check bindings over a
// candidate. A suggestion names a granted finding and a path; the path
// must be one of the candidate's (known), or the result breaks the
// contract and the binding's error policy applies. Verified findings of
// enforced bindings are warnings in the plan, never refusals; observed
// ones are logged only.
func (h *luaHolder) checkConfig(ctx context.Context, fields map[string]any, known func(string) bool) ([]admin.ConfigFinding, error) {
	g := h.acquire()
	defer h.release(g)

	if g == nil || len(g.check) == 0 {
		return nil, nil
	}

	check := func(ctx context.Context, b luaapi.Binding) (luaapi.Result, error) {
		res, err := g.call(ctx, b, fields, "")
		if err == nil && res.Action == "suggest" && !known(res.Path) {
			// The unverified path is script output: it stays out of
			// logs and answers.
			err = errUnknownPath
		}

		return res, err
	}

	// Observed bindings run apart, on their own deadline, so they can
	// never delay or veto a candidate.
	h.observe(g, g.check, func(ctx context.Context, b luaapi.Binding) {
		res, err := check(ctx, b)

		switch {
		case err != nil:
			h.log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "error", err)
		case res.Action == "suggest":
			h.log.Info("configuration finding observed", "rule", b.ID, "finding", res.Finding, "path", res.Path, "reason", res.Reason)
		}
	})

	var out []admin.ConfigFinding

	for _, b := range g.check {
		if b.Mode == "observe" {
			continue
		}

		f, err := h.enforce(ctx, b, check)
		if err != nil {
			return out, err
		}

		if f != nil {
			out = append(out, *f)
		}
	}

	return out, nil
}

// enforce runs one enforced config.check binding: a verified suggestion
// is a finding, a failure refuses the candidate, and a request that ran
// out of time judged nothing.
func (h *luaHolder) enforce(ctx context.Context, b luaapi.Binding, check func(context.Context, luaapi.Binding) (luaapi.Result, error)) (*admin.ConfigFinding, error) {
	capped := cappedBy(ctx, b)
	res, err := check(ctx, b)

	switch {
	case err != nil && (ctx.Err() != nil || capped && isTimeout(err)):
		return nil, fmt.Errorf("%w: %w", admin.ErrReloaderBusy, context.DeadlineExceeded)
	case err != nil:
		h.log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "error", err)

		return nil, fmt.Errorf("%w: binding %s: %w", errCheckBlocked, b.ID, err)
	case res.Action == "suggest":
		h.log.Warn("configuration finding", "rule", b.ID, "finding", res.Finding, "path", res.Path, "reason", res.Reason)

		return &admin.ConfigFinding{Binding: b.ID, Finding: res.Finding, Path: res.Path, Reason: res.Reason}, nil
	}

	return nil, nil
}

// errUnknownPath is a config.check suggestion whose path the candidate
// does not have.
var errUnknownPath = fmt.Errorf("%w: suggested path not in the candidate", luaapi.ErrInvalid)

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

// candidateFields builds config.check's input from a candidate: the
// changed paths of every role's view against the active generation
// (other instances left out), the candidate's rendered values at those
// paths (protected values left out) and the active generation's number.
// A bound script whose content changed under the same binding is listed
// as core.instances/<instance>/lua.bindings/<name>/lua.source_sha256
// with its new digest. known reports a path of the
// candidate: one of its values or a key path above one, segment by
// segment.
func candidateFields(cur, next *config.Generation, instance, generation string, curDigests, nextDigests map[string]string) (map[string]any, func(string) bool) {
	values := map[string]string{}
	protected := map[string]bool{}
	paths := map[string]bool{}

	add := func(p config.Path, v string, secret bool) {
		values[p.String()] = v
		protected[p.String()] = secret

		for i := 1; i <= len(p); i++ {
			paths[p[:i].String()] = true
		}
	}

	for _, l := range next.Leaves("") {
		if len(l.Path) > 1 && l.Path[0] == "core.instances" && l.Path[1] != instance {
			continue
		}

		add(l.Path, l.Value, l.Protected())
	}

	changed := config.Changes(cur, next, "", instance)

	for name, d := range nextDigests {
		p := config.Path{"core.instances", instance, "lua.bindings", name, "lua.source_sha256"}
		add(p, d, false)

		if curDigests[name] != d {
			changed = append(changed, p.String())
		}
	}

	slices.Sort(changed)

	list := make([]any, 0, len(changed))
	candidate := map[string]any{}

	for _, p := range changed {
		list = append(list, p)

		// Only non-secret values: a protected leaf is listed as changed
		// but its value, even redacted, is not offered. A removed path
		// has no value.
		if v, ok := values[p]; ok && !protected[p] {
			candidate[p] = v
		}
	}

	known := func(p string) bool { return paths[p] }

	return map[string]any{"candidate": candidate, "changed_paths": list, "previous_generation": generation}, known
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

// cappedBy reports a request that leaves the binding less than its own
// timeout: a timeout then means the request ran out of time, even when
// the worker, holding the same deadline, answers before the context's
// own timer fires.
func cappedBy(ctx context.Context, b luaapi.Binding) bool {
	dl, ok := ctx.Deadline()

	return ok && time.Until(dl) < time.Duration(b.Timeout)*time.Millisecond
}

func isTimeout(err error) bool {
	var ce *luaapi.CallError

	return errors.As(err, &ce) && ce.Class == luaapi.FailTimeout
}
