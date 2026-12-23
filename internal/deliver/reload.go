package deliver

import (
	"context"
	"errors"
	"time"

	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/manage"
)

// reloader is the role's part of a configuration change (manage.Control); the
// active generation stays on any failure (POLICY "Preserve the last valid
// generation").
type reloader struct {
	o       RoleOptions
	svc     *Service
	budgets *Budgets
	// active are the routes of the active generation.
	active map[string]Route
	// review runs the active generation's config.check bindings over a
	// candidate (M7.1).
	review *luahost.Reviewer
}

func (r *reloader) control() *manage.Control[Candidate] {
	var c *manage.Control[Candidate]

	c = manage.NewControl(manage.Loader[Candidate]{
		Load: func() (Candidate, error) {
			if r.o.Candidates == nil {
				return Candidate{}, errors.New("no configuration source for reload")
			}

			return r.o.Candidates()
		},
		Revision: func(c Candidate) string { return manage.Revision(c.Gen) },
		Judge: func(_ context.Context, n Candidate) (manage.ConfigPlan, error) {
			routes, bound, err := r.routes(n)
			closeRelays(routes)

			if err != nil {
				return manage.ConfigPlan{}, err
			}

			return manage.Compare(r.o.Gen, c.Active().Gen, n.Gen, "deliver", r.o.Instance, bound), nil
		},
		Build: r.build, Changed: r.o.Reloaded,
	}, Candidate{Config: r.o.Config, Gen: r.o.Gen, LogLevel: r.o.Config.LogLevel}, r.o.Log)

	return c
}

// routes builds the candidate's routes and names what of them the running role
// cannot take over.
func (r *reloader) routes(c Candidate) (map[string]Route, []string, error) {
	ic, ok := c.Config.Instances[r.o.Instance]
	if !ok {
		return nil, nil, errors.New("deliver: unknown instance")
	}

	routes, err := buildRoutes(c.Config, ic, r.svc.cfg.RelayGate)
	if err != nil {
		return nil, nil, err
	}

	horizon, err := routeLimits(c.Config, ic, routes)
	if err != nil {
		return routes, nil, err
	}

	bound := append(sharedChanges(r.active, routes), shareBudgets(r.active, routes)...)

	if horizon > r.horizon() {
		bound = append(bound, "smtp.destination_limit_map (a window beyond the open egress budgets)")
	}

	return routes, bound, nil
}

func (r *reloader) build(ctx context.Context, c Candidate, id uint64) (*manage.Ready, error) {
	// Judged just before: nothing here is bound to a restart.
	routes, _, err := r.routes(c)
	if err != nil {
		closeRelays(routes)

		return nil, err
	}

	ic := c.Config.Instances[r.o.Instance]

	review, err := r.review.Next(ctx, ic, c.Gen, r.svc.Generation())
	if err != nil {
		closeRelays(routes)

		return nil, err
	}

	regs, err := openHooks(ic, c.Config.TLS)
	if err != nil {
		closeRelays(routes)
		review.Close()

		return nil, err
	}

	plan, err := openPlans(r.o.Instance, ic, c.Config.Routes, c.Config.TLS, r.o.Log)
	if err != nil {
		closeRelays(routes)
		closeHooks(0, gen{hooks: regs})
		review.Close()

		return nil, err
	}

	next := gen{routes: routes, hooks: regs, maps: plan.maps, lua: plan.lua}

	return &manage.Ready{
		Drop: func() {
			closeHooks(id, next)
			review.Close()
		},
		Publish: func() {
			r.svc.cfg.Telemetry.prime(routes)
			r.svc.Activate(Update{ID: id, Routes: routes, Selection: plan.sel, Senders: plan.senders, Maps: plan.maps, LimitMaps: plan.limits, Policies: plan.policies, Profiles: plan.profiles, Hooks: regs, LocalName: localName(ic), Timeouts: ic.SMTPTimeouts, Lua: plan.lua, Revision: manage.Revision(c.Gen), Instance: ic})
			r.active = routes

			r.review.Close()
			r.review = review

			if r.o.Activated != nil {
				r.o.Activated(c)
			}
		},
	}, nil
}

// horizon is the longest window the open egress budgets keep.
func (r *reloader) horizon() time.Duration {
	if r.budgets == nil {
		return 0
	}

	return r.budgets.horizon
}

// shareBudgets hands each srsmail route's working set on to the next
// generation, so attempts of the old one and the new one draw from one
// budget; a changed size needs a restart.
func shareBudgets(old, next map[string]Route) []string {
	var out []string

	for name, n := range next {
		o, ok := old[name]
		if !ok || n.SRSMail == nil || o.SRSMail == nil {
			continue
		}

		if o.SRSMail.Budget.Size() != n.SRSMail.Budget.Size() {
			out = append(out, "routing.routes."+name+".forwarding.srsmail.forwarding.working_set_bytes (attempts of every generation share it)")

			continue
		}

		n.SRSMail.Budget = o.SRSMail.Budget
	}

	return out
}

// sharedChanges lists route changes the queue manager also holds: it
// does not reload, so they need a restart of queue and deliver. The
// queue leases one domain per mx route, keeps the copies of final routes
// from forwarding and binds recipients to the egress identity
// (internal/queue/role), and gives a route with per-recipient headers
// one recipient per lease.
func sharedChanges(old, next map[string]Route) []string {
	var out []string

	for name, o := range old {
		n, ok := next[name]

		switch {
		case !ok:
			out = append(out, "routing.routes."+name+" (removed; shared with the queue)")
		case o.MX != n.MX, o.FinalDelivery != n.FinalDelivery, o.LMTP != n.LMTP, o.Binding != n.Binding,
			o.Headers.PerRecipient() != n.Headers.PerRecipient(), o.MaxRecipients != n.MaxRecipients:
			out = append(out, "routing.routes."+name+" (next hop kind, final delivery, per-recipient headers, recipient cap or egress identity; shared with the queue)")
		}
	}

	for name := range next {
		if _, ok := old[name]; !ok {
			out = append(out, "routing.routes."+name+" (added; shared with the queue)")
		}
	}

	return out
}
