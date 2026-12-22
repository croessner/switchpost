package deliver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
)

// reloader builds and activates candidates; the active generation stays
// on any failure (POLICY "Preserve the last valid generation").
type reloader struct {
	o       RoleOptions
	svc     *Service
	budgets *Budgets
	// active are the routes of the active generation.
	active map[string]Route
	next   uint64
	// review runs the active generation's config.check bindings over a
	// candidate (M7.1).
	review *luahost.Reviewer
}

func (r *reloader) loop(ctx context.Context) {
	r.next = 2

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.o.Reload:
			err := r.reload(ctx)
			if err == nil {
				r.next++
			}

			id := r.svc.Generation()
			if err != nil {
				r.o.Log.Error("reload refused, keeping the active generation", "generation", id, "error", err)
			} else {
				r.o.Log.Info("reload activated", "generation", id)
			}

			if r.o.Reloaded != nil {
				r.o.Reloaded(id, err)
			}
		}
	}
}

func (r *reloader) reload(ctx context.Context) error {
	if r.o.Candidates == nil {
		return errors.New("no configuration source for reload")
	}

	c, err := r.o.Candidates()
	if err != nil {
		return err
	}

	ic, ok := c.Config.Instances[r.o.Instance]
	if !ok {
		return errors.New("deliver: unknown instance")
	}

	var bound []string
	// Restart-class values compare with the start generation, not the
	// active one: only a restart can change them.
	if r.o.Gen != nil && c.Gen != nil {
		bound = config.RestartChanges(r.o.Gen, c.Gen, "deliver", r.o.Instance)
	}

	routes, err := buildRoutes(c.Config, ic, r.svc.cfg.RelayGate)
	if err != nil {
		return err
	}

	active := false

	defer func() {
		if !active {
			closeRelays(routes)
		}
	}()

	horizon, err := routeLimits(c.Config, ic, routes)
	if err != nil {
		return err
	}

	bound = append(bound, sharedChanges(r.active, routes)...)
	bound = append(bound, shareBudgets(r.active, routes)...)

	if horizon > r.horizon() {
		bound = append(bound, "smtp.destination_limit_map (a window beyond the open egress budgets)")
	}

	if len(bound) > 0 {
		slices.Sort(bound)

		return fmt.Errorf("changes need a restart: %s", strings.Join(slices.Compact(bound), ", "))
	}

	review, err := r.review.Next(ctx, ic, c.Gen, r.svc.Generation())
	if err != nil {
		return err
	}

	regs, err := openHooks(ic, c.Config.TLS)
	if err != nil {
		review.Close()

		return err
	}

	plan, err := openPlans(r.o.Instance, ic, c.Config.Routes, c.Config.TLS, r.o.Log)
	if err != nil {
		closeHooks(0, gen{hooks: regs})
		review.Close()

		return err
	}

	r.svc.cfg.Telemetry.prime(routes)
	r.svc.Activate(Update{ID: r.next, Routes: routes, Selection: plan.sel, Senders: plan.senders, Maps: plan.maps, LimitMaps: plan.limits, Policies: plan.policies, Profiles: plan.profiles, Hooks: regs, LocalName: localName(ic), Timeouts: ic.SMTPTimeouts, Lua: plan.lua})
	r.active, active = routes, true

	r.review.Close()
	r.review = review

	if r.o.Activated != nil {
		r.o.Activated(c)
	}

	return nil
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
