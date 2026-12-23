// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package role

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/admin"
	"github.com/croessner/switchpost/internal/queue/service"
)

// Candidate is a configuration offered for reload.
type Candidate struct {
	Config config.Config
	Gen    *config.Generation
}

// reloader is the queue role's part of a configuration change (manage.Control); a
// failed one keeps the active values.
type reloader struct {
	o      Options
	svc    *service.Service
	base   service.Reports // the report settings fixed at start
	active map[string]any  // the start view of the active values
	// cur is the active generation, the base of the live changes a plan
	// lists.
	cur *config.Generation
	// admission learns of a change of the overload state (M15.1).
	admission func(service.Admission, int64)
	// prime gives new routes their counters, store takes the retry schedule.
	prime func(routes []string)
	store interface{ SetRetry(queue.RetryPolicy) error }
	// generation reports the active generation's sequence number.
	generation func() uint64
	// lua holds the active generation's config.check and ops.explain
	// runtime (M4.5 WP-3); nil runs none.
	lua *luaHolder
	// digests are the bound scripts' digests of the active generation,
	// so a review sees a changed script.
	digests map[string]string
}

func newReloader(o Options, svc *service.Service, base service.Reports) *reloader {
	return &reloader{
		o: o, svc: svc, base: base, cur: o.Gen, generation: func() uint64 { return 1 },
		active: startView(o.Config, o.Profiles, o.Quotas), digests: luahost.Digests(o.Config),
	}
}

// started is the configuration the role runs from its start, to which a rollback
// may return.
func started(o Options) Candidate {
	if o.Gen == nil {
		return Candidate{}
	}

	return Candidate{Config: o.Gen.View("queue"), Gen: o.Gen}
}

// control serves SIGHUP and the management API over r.
func (r *reloader) control() *manage.Control[Candidate] {
	c := manage.NewControl(manage.Loader[Candidate]{
		Load: func() (Candidate, error) {
			if r.o.Candidates == nil || r.o.Gen == nil {
				return Candidate{}, errors.New("no configuration source for reload")
			}

			return r.o.Candidates()
		},
		Revision: func(c Candidate) string {
			if c.Gen == nil {
				return ""
			}

			return c.Gen.Revision()
		},
		Trusts: func(active, next Candidate) error { return active.Gen.AllowsNext(next.Gen, time.Now()) },
		Judge:  r.judge, Build: r.build,
		Bounds: func(c Candidate) config.ReloadBounds { return manage.Bounds(c.Gen) },
		Changed: func(_ uint64, err error) {
			if r.o.Reloaded != nil {
				r.o.Reloaded(err)
			}
		},
	}, started(r.o), r.o.Log)
	r.generation = c.Generation

	return c
}

// judge plans the candidate: the paths of the queue view that differ from the
// active generation, the values that need a restart, and what the active
// generation's own checks find.
func (r *reloader) judge(ctx context.Context, c Candidate) (admin.ConfigPlan, error) {
	plan := admin.ConfigPlan{Generation: strconv.FormatUint(r.generation(), 10)}

	ic, ok := c.Config.Instances[r.o.Instance]
	if !ok || c.Gen == nil {
		return plan, errors.New("queue: unknown instance")
	}

	r.plan(&plan, c, ic)

	if len(plan.Restart) > 0 {
		return plan, nil
	}

	if err := r.review(ctx, c, luahost.Digests(ic), &plan); err != nil {
		return plan, err
	}

	if ic.TemplateRef != "" && template(ic.TemplateRef, c.Config.DSNTemplates) == nil {
		return plan, fmt.Errorf("dsn.template_ref %q names no dsn.templates entry", ic.TemplateRef)
	}

	return plan, nil
}

// build starts the candidate's own Lua bindings; a script that cannot start
// refuses it.
func (r *reloader) build(_ context.Context, c Candidate, _ uint64) (*manage.Ready, error) {
	ic := c.Config.Instances[r.o.Instance]

	policy := retryPolicy(ic.Retry)
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("queue.retry: %w", err)
	}

	lg, err := openLuaGen(r.o.Instance, ic)
	if err != nil {
		return nil, fmt.Errorf("lua: %w", err)
	}

	reports := r.base
	liveReports(&reports, ic, c.Config.DSNTemplates)

	closeLua := func() {
		if lg != nil {
			lg.rt.Close()
		}
	}

	return &manage.Ready{Drop: closeLua, Publish: func() {
		if r.prime != nil {
			r.prime(slices.Sorted(maps.Keys(c.Config.Routes)))
		}

		if r.store != nil {
			_ = r.store.SetRetry(policy) // valid, as checked above
		}

		r.svc.Reload(service.Live{Retry: policy, Limits: leaseLimits(ic, c.Config.Routes), Routes: leaseRoutes(c.Config.Routes, ic), SoftBounce: ic.SoftBounce, DSNMaxAge: ic.Retry.DSNMaxAge.Std(), Reports: &reports, Classes: classLimits(ic), Overload: overload(ic, r.admission)})
		r.active, r.cur, r.digests = startView(ic, c.Config.PostgreSQL, c.Config.InboundRateLimits), c.Gen, luahost.Digests(ic)

		if r.lua != nil {
			r.lua.swap(lg)
		} else {
			closeLua()
		}

		if r.o.Activated != nil {
			r.o.Activated(c)
		}
	}}, nil
}

// review runs the active generation's config.check bindings over the
// candidate; a candidate never reviews itself (ARCHITECTURE "Reports and
// additional advisory functions").
func (r *reloader) review(ctx context.Context, c Candidate, digests map[string]string, plan *admin.ConfigPlan) error {
	fields, known := luahost.CandidateFields(r.cur, c.Gen, r.o.Instance, plan.Generation, r.digests, digests)

	findings, err := r.lua.checkConfig(ctx, fields, known)
	plan.Findings = findings

	return err
}

// plan fills the restart reasons and changed paths of candidate c.
func (r *reloader) plan(plan *admin.ConfigPlan, c Candidate, ic config.Instance) {
	// Restart-class values compare with the start generation; the values
	// the role builds once at start compare with the active ones.
	bound := slices.DeleteFunc(config.RestartChanges(r.o.Gen, c.Gen, "queue", r.o.Instance), r.foreign)
	next := startView(ic, c.Config.PostgreSQL, c.Config.InboundRateLimits)

	for k, v := range next {
		if !reflect.DeepEqual(v, r.active[k]) {
			bound = append(bound, k)
		}
	}

	slices.Sort(bound)
	plan.Restart = append(plan.Restart, slices.Compact(bound)...)

	if r.cur != nil {
		plan.Changed = append(plan.Changed, slices.DeleteFunc(config.Changes(r.cur, c.Gen, "queue", r.o.Instance), r.foreign)...)
	}
}

// foreign reports a path of the queue view that this instance does not
// use: another instance's remote listener, or a TLS profile other than
// the one its own listener serves (M4.5 WP-2d). TLS profiles are in the
// view only for that listener, so a change of a delivery or submission
// profile never holds back the queue's reload.
func (r *reloader) foreign(path string) bool {
	own := []string{}
	if rc, ok := r.o.AdminRemote[r.o.Instance]; ok {
		own = append(own, string(rc.TLSProfile))
	}

	// The scrape listener's profile is the queue's own too.
	if r.o.ScrapeTLS != "" {
		own = append(own, r.o.ScrapeTLS)
	}

	// Compare with the path as the compiler renders it, so a name it
	// quotes (one with "/" or a space) is matched as a whole.
	mine := func(top string, names ...string) bool {
		for _, n := range names {
			p := config.Path{top, n}.String()
			if path == p || strings.HasPrefix(path, p+"/") {
				return true
			}
		}

		return false
	}

	switch {
	case strings.HasPrefix(path, "admin.remote/"):
		return !mine("admin.remote", r.o.Instance)
	case strings.HasPrefix(path, "tls.profiles/"):
		return !mine("tls.profiles", own...)
	}

	return false
}

// startView is what the queue role builds once at start, by the
// configuration names an operator recognizes: the store, outage control, sockets,
// DKIM2 and quotas. A reload that changes any of it is refused; everything else
// applies in place (M4.5 WP-1), since M16.3 also the retry schedule, the
// concurrency and the routes.
func startView(ic config.Instance, profiles map[string]config.PostgreSQLProfile, quotas map[string]config.InboundRateProfile) map[string]any {
	selected := map[string]config.InboundRateProfile{}
	for _, q := range ic.RateLimitsRef {
		selected[q] = quotas[q]
	}

	return map[string]any{
		"core.hostname": ic.Hostname, "core.runtime_directory": ic.RuntimeDirectory, "core.ipc": ic.IPC,
		"dkim2": ic.DKIM2, "queue.store": ic.Store, "queue.reserve_bytes": ic.ReserveBytes, "queue.lease": ic.Lease,
		"smtp.target_outage": ic.TargetOutage, "prometheus.textfile": ic.MetricsFile,
		"smtpd.rate_limits_ref": selected, "postgresql.profiles": profiles[string(ic.Store.ProfileRef)],
	}
}

// liveReports sets the report settings a reload may change.
func liveReports(r *service.Reports, ic config.Instance, templates map[string]config.DSNTemplate) {
	r.Route = reportRoute(ic)
	r.DelayAfter = delayAfter(ic.DelayNotice)
	r.Template = template(ic.TemplateRef, templates)
	r.ReturnFull = ic.FailureReport.DefaultReturn == "full"
	r.MaxFull = maxFull(ic.FailureReport, ic.Store)
	r.DoubleBounce = cmp.Or(ic.DoubleBounceRecipient, ic.Postmaster)
	r.Postmaster = ic.Postmaster
	r.MaxAge = dsnMaxAge(ic.Retry)
}
