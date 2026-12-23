// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package role

import (
	"context"
	"strconv"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/service"
)

// The queue role's own rows (M7.1, ARCHITECTURE "Reports and additional
// advisory functions"): dsn.prepare, dsn.result, queue.classify,
// queue.pace and queue.retry. Every suggestion is logged with the value
// it replaces; a failed call keeps the queue manager's decision, except
// at dsn.prepare, whose plan type defers.

// advice is what the queue rows may name in one generation.
type advice struct {
	profiles map[string]queue.RetryProfile
	policy   queue.RetryPolicy
	maxPace  time.Duration
}

func newAdvice(ic config.Instance) advice {
	a := advice{profiles: map[string]queue.RetryProfile{}, policy: retryPolicy(ic.Retry), maxPace: ic.MaxPace.Std()}

	for name, p := range ic.RetryProfiles {
		a.profiles[name] = queue.RetryProfile{InitialInterval: p.InitialInterval.Std(), MaxInterval: p.MaxInterval.Std(), JitterPercent: p.JitterPercent}
	}

	return a
}

func retryPolicy(r config.Retry) queue.RetryPolicy {
	return queue.RetryPolicy{
		InitialInterval: r.InitialInterval.Std(), MaxInterval: r.MaxInterval.Std(),
		JitterPercent: r.JitterPercent, MaxAttempts: r.MaxAttempts, MaxAge: r.MaxAge.Std(),
	}
}

// classLimits are the parallel deliveries of each delivery class.
func classLimits(ic config.Instance) map[string]int {
	out := map[string]int{}
	for name, c := range ic.Classes {
		out[name] = int(c.MaxActive)
	}

	return out
}

// adviceQueue bounds the observed calls and notices that wait for the
// background worker; a full queue drops one with a warning.
const adviceQueue = 256

// background runs job off the caller's path, holding the generation until
// it returns.
func (h *luaHolder) background(g *luaGen, b luaapi.Binding, qid string, job func(context.Context)) {
	h.start.Do(func() {
		h.jobs = make(chan func(), adviceQueue)

		go func() {
			for j := range h.jobs {
				j()
			}
		}()
	})

	h.mu.Lock()
	g.refs++
	h.mu.Unlock()

	run := func() {
		defer h.release(g)

		job(context.Background())
	}

	select {
	case h.jobs <- run:
	default:
		h.release(g)

		// One warning per hundred drops.
		if n := h.dropped.Add(1); n%100 == 1 {
			h.log.Warn("observation call dropped", "stage", b.Stage, "rule", b.ID, "kind", "lua", "queue_id", qid, "dropped", n)
		}
	}
}

// decide runs the bindings of a row in order: the first enforced answer
// other than continue is handed to use, and an observed binding is only
// logged. A failed enforced call is handed to failed, which reports
// whether it decides too.
func (h *luaHolder) decide(ctx context.Context, stage, qid string, fields func(*luaGen) map[string]any, use func(*luaGen, luaapi.Binding, luaapi.Result), failed func(luaapi.Binding) bool) {
	g := h.acquire()
	defer h.release(g)

	if g == nil || len(g.rows[stage]) == 0 {
		return
	}

	in := fields(g)

	for _, b := range g.rows[stage] {
		if b.Mode == "observe" {
			h.background(g, b, qid, func(ctx context.Context) {
				res, err := g.call(ctx, b, in, qid)

				switch {
				case err != nil:
					h.failure(b, qid, err)
				case res.Action != "continue":
					h.log.Info("stage entry observed", "stage", stage, "rule", b.ID, "kind", "lua", "queue_id", qid, "intended", res.Action, "reason", res.Reason)
				}
			})

			continue
		}

		res, err := g.call(ctx, b, in, qid)

		switch {
		case err != nil:
			h.failure(b, qid, err)

			if failed != nil && failed(b) {
				return
			}
		case res.Action != "continue":
			use(g, b, res)

			return
		}
	}
}

func (h *luaHolder) failure(b luaapi.Binding, qid string, err error) {
	h.log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "queue_id", qid, "error", err)
}

// Classify implements service.Advisor. The job has no queue ID yet that a
// reader knows, so its log names none.
func (h *luaHolder) Classify(ctx context.Context, env queue.Envelope, length int64) string {
	var class string

	h.decide(ctx, "queue.classify", "", func(*luaGen) map[string]any {
		origin, kind := "external", "mail"

		switch {
		case env.Report != nil && env.Report.Alert:
			origin, kind = "system", "alert"
		case env.Report != nil:
			origin, kind = "system", "report"
		}

		return map[string]any{
			"origin": origin, "message_kind": kind, "message_bytes": length, "recipient_count": int64(len(env.Recipients)),
			"auth": map[string]any{"authenticated": env.Account != "", "account_id": luahost.UTF8(env.Account)},
		}
	}, func(_ *luaGen, b luaapi.Binding, res luaapi.Result) {
		class = res.ClassRef
		h.log.Info("delivery class accepted", "stage", b.Stage, "rule", b.ID, "reason", res.Reason, "previous", "", "class", class)
	}, nil)

	return class
}

// Retry implements service.Advisor.
func (h *luaHolder) Retry(ctx context.Context, f service.Failure) *queue.RetryProfile {
	var out *queue.RetryProfile

	h.decide(ctx, "queue.retry", string(f.QID), func(g *luaGen) map[string]any {
		return map[string]any{
			"binding": bindingFields(f), "last_result": lastResult(f), "attempts": f.Attempts,
			"consecutive_failures": f.Consecutive, "remaining_ms": f.Remaining.Milliseconds(),
			"limits": map[string]any{
				"max_attempts": g.advice.policy.MaxAttempts, "initial_interval_ms": g.advice.policy.InitialInterval.Milliseconds(),
				"max_interval_ms": g.advice.policy.MaxInterval.Milliseconds(),
			},
		}
	}, func(g *luaGen, b luaapi.Binding, res luaapi.Result) {
		// The load check refuses a grant without its profile.
		p, ok := g.advice.profiles[res.RetryProfileRef]
		if !ok {
			return
		}

		out = &p
		_, was := g.advice.policy.Delay(f.Consecutive, nil)
		_, base := g.advice.policy.Advised(&p, f.Consecutive, nil)

		h.log.Info("retry profile accepted", "stage", b.Stage, "rule", b.ID, "queue_id", string(f.QID), "reason", res.Reason, "category", res.Category,
			"profile", res.RetryProfileRef, "domain", f.Domain, "code", f.Result.Code, "previous_interval", was, "interval", base)
	}, nil)

	return out
}

// Pace implements service.Advisor. The worker applies the brake to its
// own limits and logs their previous and new values.
func (h *luaHolder) Pace(ctx context.Context, f service.Failure) *queuewire.Brake {
	var out *queuewire.Brake

	h.decide(ctx, "queue.pace", string(f.QID), func(g *luaGen) map[string]any {
		in := map[string]any{
			"binding": bindingFields(f), "recipient_domain": luahost.UTF8(f.Domain), "recent_failures": f.Recent,
			"limits": map[string]any{"max_duration_ms": g.advice.maxPace.Milliseconds()},
		}

		if f.Result.Code != 0 {
			in["reply"] = replyFields(f.Result.Code, f.Result.Enhanced)
		}

		return in
	}, func(g *luaGen, b luaapi.Binding, res luaapi.Result) {
		d := min(res.Duration, g.advice.maxPace)
		out = &queuewire.Brake{Domain: f.Domain, Percent: res.RatePercent, DurationMS: d.Milliseconds(), Rule: b.ID, Reason: res.Reason}

		h.log.Info("rate reduction accepted", "stage", b.Stage, "rule", b.ID, "queue_id", string(f.QID), "reason", res.Reason, "route", f.Route, "domain", f.Domain,
			"rate_percent", res.RatePercent, "suggested", res.Duration, "duration", d)
	}, nil)

	return out
}

// Has implements service.Advisor.
func (h *luaHolder) Has(stage string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.cur != nil && len(h.cur.rows[stage]) > 0
}

// DeferReport implements service.Advisor.
func (h *luaHolder) DeferReport(ctx context.Context, r service.ReportFacts) bool {
	deferred := false

	h.decide(ctx, "dsn.prepare", string(r.Original), func(*luaGen) map[string]any { return reportFields(r) },
		func(_ *luaGen, b luaapi.Binding, res luaapi.Result) {
			deferred = true

			h.log.Info("report deferred", "stage", b.Stage, "rule", b.ID, "queue_id", string(r.Original), "reason", res.Reason)
		},
		func(b luaapi.Binding) bool {
			deferred = b.OnError != "continue"

			return deferred
		})

	return deferred
}

// ReportResult implements service.Advisor.
func (h *luaHolder) ReportResult(r service.ReportFacts) {
	g := h.acquire()
	defer h.release(g)

	if g == nil {
		return
	}

	in := reportFields(r)

	for _, b := range g.rows["dsn.result"] {
		h.background(g, b, string(r.Original), func(ctx context.Context) {
			if _, err := g.call(ctx, b, in, string(r.Original)); err != nil {
				h.failure(b, string(r.Original), err)

				return
			}

			h.log.Debug("stage entry noticed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "queue_id", string(r.Original))
		})
	}
}

// Field shapes (ARCHITECTURE "Field dictionary and limits"), as deliver's.

func bindingFields(f service.Failure) map[string]any {
	return map[string]any{"bound": f.Bound, "route_name": luahost.UTF8(f.Route)}
}

func lastResult(f service.Failure) map[string]any {
	out := map[string]any{"recipient_id": strconv.Itoa(f.Result.Recipient), "class": string(f.Result.Outcome), "final": false}
	if f.Result.Code != 0 {
		out["reply"] = replyFields(f.Result.Code, f.Result.Enhanced)
	}

	return out
}

func replyFields(code int, enhanced string) map[string]any {
	class := "permanent"

	switch code / 100 {
	case 2:
		class = "positive"
	case 3:
		class = "intermediate"
	case 4:
		class = "temporary"
	}

	out := map[string]any{"code": int64(code), "class": class}
	if enhanced != "" {
		out["enhanced"] = enhanced
	}

	return out
}

func reportFields(r service.ReportFacts) map[string]any {
	results := make([]any, 0, len(r.Results))

	for _, x := range r.Results {
		m := map[string]any{"recipient_id": strconv.Itoa(x.Recipient), "class": x.Class, "final": x.Final}
		if x.Code != 0 {
			m["reply"] = replyFields(x.Code, x.Enhanced)
		}

		results = append(results, m)
	}

	in := map[string]any{"report_kind": r.Kind, "original_queue_id": string(r.Original), "results": results, "message_bytes": r.Bytes}
	if r.Return != "" {
		in["return_mode"] = r.Return
	}

	return in
}
