package luahost

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luareg"
)

// The review of a configuration candidate by the active generation's
// config.check bindings (M4.5 WP-3, for every role since M7.1).

// ErrCheckBlocked refuses a candidate whose enforced config.check binding
// failed (lua.on_error: block_activation), and ErrCheckTimeout one whose
// review ran out of the request's time and judged nothing.
var (
	ErrCheckBlocked = errors.New("config.check failed")
	ErrCheckTimeout = errors.New("config.check: request out of time")
)

// errUnknownPath is a config.check suggestion whose path the candidate
// does not have.
var errUnknownPath = fmt.Errorf("%w: suggested path not in the candidate", luaapi.ErrInvalid)

// Finding is one verified config.check suggestion.
type Finding struct{ Binding, Finding, Path, Reason string }

// Run calls one binding over the fields it may read; qid names the job it
// concerns, empty for none.
func (r *Runtime) Run(ctx context.Context, b luaapi.Binding, fields map[string]any, qid string) (luaapi.Result, error) {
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

	meta := r.Meta(ctx, b, "", b.Mode == "observe")
	if qid != "" {
		meta["queue_id"] = qid
	}

	in["meta"] = meta

	cctx, cancel := context.WithTimeout(ctx, time.Duration(b.Timeout)*time.Millisecond+time.Second)
	defer cancel()

	raw, _, err := r.Call(cctx, b, in)
	if err != nil {
		return luaapi.Result{}, err
	}

	return luaapi.Check(b, raw)
}

// check runs one config.check binding; a suggested path must be one of
// the candidate's (known), or the result breaks the contract.
func (r *Runtime) check(ctx context.Context, b luaapi.Binding, fields map[string]any, known func(string) bool) (luaapi.Result, error) {
	res, err := r.Run(ctx, b, fields, "")
	if err == nil && res.Action == "suggest" && !known(res.Path) {
		// The unverified path is script output: it stays out of logs and
		// answers.
		err = errUnknownPath
	}

	return res, err
}

// CheckConfig runs the enforced bindings of list over a candidate.
// Verified findings are warnings, never refusals; a failed binding refuses
// the candidate.
func (r *Runtime) CheckConfig(ctx context.Context, list []luaapi.Binding, fields map[string]any, known func(string) bool, log *slog.Logger) ([]Finding, error) {
	var out []Finding

	for _, b := range list {
		if b.Mode == "observe" {
			continue
		}

		capped := cappedBy(ctx, b)
		res, err := r.check(ctx, b, fields, known)

		switch {
		case err != nil && (ctx.Err() != nil || capped && isTimeout(err)):
			return out, ErrCheckTimeout
		case err != nil:
			log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "error", err)

			return out, fmt.Errorf("%w: binding %s: %w", ErrCheckBlocked, b.ID, err)
		case res.Action == "suggest":
			log.Warn("configuration finding", "rule", b.ID, "finding", res.Finding, "path", res.Path, "reason", res.Reason)

			out = append(out, Finding{Binding: b.ID, Finding: res.Finding, Path: res.Path, Reason: res.Reason})
		}
	}

	return out, nil
}

// ObserveConfig runs one observed config.check binding, which only logs.
func (r *Runtime) ObserveConfig(ctx context.Context, b luaapi.Binding, fields map[string]any, known func(string) bool, log *slog.Logger) {
	res, err := r.check(ctx, b, fields, known)

	switch {
	case err != nil:
		log.Warn("stage entry failed", "stage", b.Stage, "rule", b.ID, "kind", "lua", "error", err)
	case res.Action == "suggest":
		log.Info("configuration finding observed", "rule", b.ID, "finding", res.Finding, "path", res.Path, "reason", res.Reason)
	}
}

// CandidateFields builds config.check's input from a candidate: the
// changed paths of every role's view against the active generation
// (other instances left out), the candidate's rendered values at those
// paths (protected values left out) and the active generation's number.
// A bound script whose content changed under the same binding is listed
// as core.instances/<instance>/lua.bindings/<name>/lua.source_sha256
// with its new digest. known reports a path of the
// candidate: one of its values or a key path above one, segment by
// segment.
func CandidateFields(cur, next *config.Generation, instance, generation string, curDigests, nextDigests map[string]string) (map[string]any, func(string) bool) {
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

// Reviewer reviews the candidates of a role that activates on its own
// SIGHUP, with the config.check bindings of its active generation. The
// queue manager reviews with its management API's runtime instead. A nil
// Reviewer has no binding and accepts.
type Reviewer struct {
	instance string
	log      *slog.Logger
	gen      *config.Generation
	digests  map[string]string
	rt       *Runtime
	checks   []luaapi.Binding
	observed sync.WaitGroup
}

// NewReviewer starts the review runtime of a generation, one worker per
// mode: a review runs once per reload.
func NewReviewer(instance string, ic config.Instance, gen *config.Generation, log *slog.Logger) (*Reviewer, error) {
	r := &Reviewer{instance: instance, log: log, gen: gen, digests: Digests(ic)}

	one := ic
	one.LuaWorker.Processes = 1

	rt, err := Open(instance, one, nil, luareg.RoleConfig)
	if err != nil || rt == nil {
		return r, err
	}

	r.rt = rt

	for _, c := range ic.LuaCalls {
		if b, ok := rt.Bindings[c.BindingRef]; ok && b.Stage == c.Stage {
			r.checks = append(r.checks, b)
		}
	}

	return r, nil
}

// Next reviews a candidate and starts its own review runtime, which the
// caller closes when the activation fails and keeps, closing r, when it
// succeeds. A candidate never reviews itself. generation is the active
// generation's number.
func (r *Reviewer) Next(ctx context.Context, ic config.Instance, gen *config.Generation, generation uint64) (*Reviewer, error) {
	if r == nil {
		return nil, nil //nolint:nilnil // a role without reloads
	}

	next, err := NewReviewer(r.instance, ic, gen, r.log)
	if err != nil {
		return nil, fmt.Errorf("lua: %w", err)
	}

	if len(r.checks) == 0 || r.gen == nil || gen == nil {
		return next, nil
	}

	fields, known := CandidateFields(r.gen, gen, r.instance, strconv.FormatUint(generation, 10), r.digests, next.digests)

	for _, b := range r.checks {
		if b.Mode == "observe" {
			r.observed.Go(func() { r.rt.ObserveConfig(context.Background(), b, fields, known, r.log) })
		}
	}

	if _, err := r.rt.CheckConfig(ctx, r.checks, fields, known, r.log); err != nil {
		next.Close()

		return nil, err
	}

	return next, nil
}

// Findings are what the active config.check bindings say about the candidate; an
// error refuses it. Observed bindings wait for the activation.
func (r *Reviewer) Findings(ctx context.Context, ic config.Instance, gen *config.Generation, generation string) ([]Finding, error) {
	if r == nil || len(r.checks) == 0 || r.gen == nil || gen == nil {
		return nil, nil
	}

	next, err := NewReviewer(r.instance, ic, gen, r.log)
	if err != nil {
		return nil, fmt.Errorf("lua: %w", err)
	}
	defer next.Close()

	fields, known := CandidateFields(r.gen, gen, r.instance, generation, r.digests, next.digests)

	return r.rt.CheckConfig(ctx, r.checks, fields, known, r.log)
}

// Close ends the runtime after the observed calls, each on its own
// deadline, without holding up the caller.
func (r *Reviewer) Close() {
	if r == nil || r.rt == nil {
		return
	}

	go func() {
		r.observed.Wait()
		r.rt.Close()
	}()
}
