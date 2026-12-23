// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package role

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/queue/admin"
	"github.com/croessner/switchpost/internal/queue/service"
)

// Candidate is a configuration offered for reload.
type Candidate struct {
	Config config.Config
	Gen    *config.Generation
}

// reloader applies candidates on SIGHUP and on the management API's
// requests, one at a time; a failed reload keeps the active values.
type reloader struct {
	o      Options
	svc    *service.Service
	base   service.Reports // the report settings fixed at start
	active map[string]any  // the start view of the active values
	// cur is the active generation, the base of the live changes a plan
	// lists.
	cur *config.Generation
	// activated counts an activation; nil counts none.
	activated func()
	// admission learns of a change of the overload state (M15.1).
	admission func(service.Admission, int64)
	// generation reports the active generation's sequence number.
	generation func() uint64
	// requests carries the management API's check and activate calls
	// (M4.5 WP-2b).
	requests chan reloadRequest
	// lua holds the active generation's config.check and ops.explain
	// runtime (M4.5 WP-3); nil runs none.
	lua *luaHolder
	// digests are the bound scripts' digests of the active generation,
	// so a review sees a changed script.
	digests map[string]string
}

// reloadRequest is one management call; dry only plans.
type reloadRequest struct {
	ctx context.Context
	dry bool
	// expected, for an activation, is the generation the plan was made
	// against.
	expected string
	reply    chan reloadAnswer
}

type reloadAnswer struct {
	plan admin.ConfigPlan
	err  error
}

func newReloader(o Options, svc *service.Service, base service.Reports) *reloader {
	return &reloader{o: o, svc: svc, base: base, cur: o.Gen, requests: make(chan reloadRequest)}
}

func (r *reloader) loop(ctx context.Context) {
	r.active = startView(r.o.Config, r.o.Routes, r.o.Profiles, r.o.Quotas)
	r.digests = luahost.Digests(r.o.Config)

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.o.Reload:
			_, err := r.reload(ctx, false)
			r.logged(err)
		case req := <-r.requests:
			if !req.dry && r.generation != nil && req.expected != strconv.FormatUint(r.generation(), 10) {
				req.reply <- reloadAnswer{plan: admin.ConfigPlan{Generation: strconv.FormatUint(r.generation(), 10), Changed: []string{}, Restart: []string{}}, err: admin.ErrStaleGeneration}

				continue
			}

			// A stop of the role also stops an API request before it
			// activates, as for SIGHUP.
			rctx, cancel := context.WithCancel(req.ctx)
			stop := context.AfterFunc(ctx, cancel)
			plan, err := r.reload(rctx, req.dry)

			stop()
			cancel()

			if !req.dry {
				r.logged(err)
			}

			req.reply <- reloadAnswer{plan: plan, err: err}
		}
	}
}

func (r *reloader) logged(err error) {
	if err != nil {
		r.o.Log.Error("reload refused, keeping the active generation", "error", err)
	} else {
		r.o.Log.Info("reload activated")
	}

	if r.o.Reloaded != nil {
		r.o.Reloaded(err)
	}
}

// call hands a request to the loop and waits for its answer; ctx bounds
// the wait, and a stop of the loop answers unavailable.
func (r *reloader) call(ctx, stop context.Context, dry bool, expected string) (admin.ConfigPlan, error) {
	req := reloadRequest{ctx: ctx, dry: dry, expected: expected, reply: make(chan reloadAnswer, 1)}

	select {
	case r.requests <- req:
	case <-ctx.Done():
		return admin.ConfigPlan{}, fmt.Errorf("%w: %w", admin.ErrReloaderBusy, ctx.Err())
	case <-stop.Done():
		return admin.ConfigPlan{}, fmt.Errorf("%w: queue manager stopping", admin.ErrReloaderBusy)
	}

	// An activation, once taken, is waited for to its outcome; a check
	// gives up with its caller, and its buffered answer is dropped.
	if !dry {
		a := <-req.reply

		return a.plan, a.err
	}

	select {
	case a := <-req.reply:
		return a.plan, a.err
	case <-ctx.Done():
		return admin.ConfigPlan{}, fmt.Errorf("%w: %w", admin.ErrReloaderBusy, ctx.Err())
	case <-stop.Done():
		return admin.ConfigPlan{}, fmt.Errorf("%w: queue manager stopping", admin.ErrReloaderBusy)
	}
}

// reload plans the candidate and, unless dry, activates it. The plan
// lists the paths of the queue view that differ from the active
// generation and the values that need a restart; any of the latter
// refuses the activation.
func (r *reloader) reload(ctx context.Context, dry bool) (admin.ConfigPlan, error) {
	plan := admin.ConfigPlan{Changed: []string{}, Restart: []string{}}
	if r.generation != nil {
		plan.Generation = strconv.FormatUint(r.generation(), 10)
	}

	if r.o.Candidates == nil || r.o.Gen == nil {
		return plan, errors.New("no configuration source for reload")
	}

	c, err := r.o.Candidates()
	if err != nil {
		return plan, err
	}

	ic, ok := c.Config.Instances[r.o.Instance]
	if !ok || c.Gen == nil {
		return plan, errors.New("queue: unknown instance")
	}

	next := r.plan(&plan, c, ic)

	if len(plan.Restart) > 0 {
		return plan, fmt.Errorf("changes need a restart of the queue role: %s", strings.Join(plan.Restart, ", "))
	}

	digests := luahost.Digests(ic)

	if err := r.review(ctx, c, digests, &plan); err != nil {
		return plan, err
	}

	reports := r.base
	liveReports(&reports, ic, c.Config.DSNTemplates)

	if ic.TemplateRef != "" && reports.Template == nil {
		return plan, fmt.Errorf("dsn.template_ref %q names no dsn.templates entry", ic.TemplateRef)
	}

	if dry {
		return plan, nil
	}

	plan, err = r.activate(ctx, c, ic, next, reports, plan)
	if err == nil {
		r.digests = digests
	}

	return plan, err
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

// activate starts the candidate's Lua runtime and makes c the active
// generation.
func (r *reloader) activate(ctx context.Context, c Candidate, ic config.Instance, next map[string]any, reports service.Reports, plan admin.ConfigPlan) (admin.ConfigPlan, error) {
	// A stop during the compile activates nothing.
	if err := ctx.Err(); err != nil {
		return plan, err
	}

	// The candidate's own bindings start before it activates; a script
	// that cannot start refuses the candidate.
	lg, err := openLuaGen(r.o.Instance, ic)
	if err != nil {
		return plan, fmt.Errorf("lua: %w", err)
	}

	// Starting workers takes time of its own: a stop or an expired
	// request meanwhile activates nothing.
	if err := ctx.Err(); err != nil {
		if lg != nil {
			lg.rt.Close()
		}

		return plan, err
	}

	r.svc.Reload(service.Live{SoftBounce: ic.SoftBounce, DSNMaxAge: ic.Retry.DSNMaxAge.Std(), Reports: &reports, Classes: classLimits(ic), Overload: overload(ic, r.admission)})
	r.active, r.cur = next, c.Gen

	switch {
	case r.lua != nil:
		r.lua.swap(lg)
	case lg != nil:
		lg.rt.Close()
	}

	if r.activated != nil {
		r.activated()
	}

	if r.generation != nil {
		plan.Generation = strconv.FormatUint(r.generation(), 10)
	}

	plan.Activated = true

	if r.o.Activated != nil {
		r.o.Activated(c)
	}

	return plan, nil
}

// plan fills the restart reasons and changed paths of candidate c and
// returns its start view.
func (r *reloader) plan(plan *admin.ConfigPlan, c Candidate, ic config.Instance) map[string]any {
	// Restart-class values compare with the start generation; the values
	// the role builds once at start compare with the active ones.
	bound := slices.DeleteFunc(config.RestartChanges(r.o.Gen, c.Gen, "queue", r.o.Instance), r.foreign)
	next := startView(ic, c.Config.Routes, c.Config.PostgreSQL, c.Config.InboundRateLimits)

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

	return next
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
// configuration names an operator recognizes: the store, retry policy
// (but for queue.dsn_max_age), limits, outage control, sockets, DKIM2,
// quotas and the lease shapes of the routes. A reload that changes any
// of it is refused; soft bounce, the report settings and the log level
// apply in place (M4.5 WP-1).
func startView(ic config.Instance, routes map[string]config.Route, profiles map[string]config.PostgreSQLProfile, quotas map[string]config.InboundRateProfile) map[string]any {
	retry := ic.Retry
	retry.DSNMaxAge = 0

	mx, bindings := map[string]bool{}, map[string]string{}

	for name, r := range routes {
		mx[name] = r.NextHop == "mx"
		bindings[name] = config.EgressIdentity(name, r, ic)
	}

	selected := map[string]config.InboundRateProfile{}
	for _, q := range ic.RateLimitsRef {
		selected[q] = quotas[q]
	}

	return map[string]any{
		"core.hostname": ic.Hostname, "core.runtime_directory": ic.RuntimeDirectory, "core.ipc": ic.IPC,
		"dkim2": ic.DKIM2, "queue.store": ic.Store, "queue.reserve_bytes": ic.ReserveBytes, "queue.lease": ic.Lease, "queue.retry": retry, "queue.concurrency": ic.Concurrency,
		"smtp.target_outage": ic.TargetOutage, "prometheus.textfile": ic.MetricsFile,
		"smtpd.rate_limits_ref": selected, "postgresql.profiles": profiles[string(ic.Store.ProfileRef)],
		"routing.routes (mx leases)": mx, "routing.routes (egress identities)": bindings,
		"routing.routes (final delivery)": finalRoutes(routes), "routing.routes (per-recipient headers)": perRecipient(routes),
		"routing.routes (recipient caps)": recipientCaps(routes), "routing.routes (concurrency)": routeConcurrency(routes),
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
