package deliver

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// Preview explains the route a new, unbound recipient would take on its
// first attempt under a compiled configuration (ARCHITECTURE "Route
// selection diagnostics"). It reads the configuration only: it runs no
// hook, script or live lookup and changes no state, so a hook entry that
// is reached makes the outcome unknown.
type Preview struct {
	Instance  string `json:"instance"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	// Inbound is the route receive assigns (smtpd.inbound_domains), or
	// the route given for a relayed recipient.
	Inbound string `json:"inbound_route"`
	// Route is the route of the first attempt; empty when Unknown.
	Route string `json:"route,omitempty"`
	// Entry is the smtp.route_selection position that decided (from 1),
	// 0 when the inbound route stays.
	Entry int    `json:"entry,omitempty"`
	Why   string `json:"why"`
	// Unknown names the hook the outcome depends on; UnknownLua the Lua
	// binding (M4.4 WP-3b); UnknownMap a transport map behind a lookup
	// connection (M5).
	Unknown    string `json:"unknown_hook,omitempty"`
	UnknownLua string `json:"unknown_lua_binding,omitempty"`
	UnknownMap string `json:"unknown_map,omitempty"`
	NextHop    string `json:"next_hop,omitempty"`
	// SenderRule is the smtp.sender_routes position that decided (from 1),
	// Group its route group with Members as weighed. Which member takes a
	// recipient depends on its job, so Route is empty without one.
	SenderRule int             `json:"sender_rule,omitempty"`
	Group      string          `json:"route_group,omitempty"`
	Members    []PreviewMember `json:"route_group_members,omitempty"`
	// Deferred is the reason an attempt would defer instead.
	Deferred string `json:"deferred,omitempty"`
}

// PreviewMember is a route of a group with its weight.
type PreviewMember struct {
	Route  string `json:"route"`
	Weight uint64 `json:"weight"`
}

// PreviewJob names a queued recipient, by its queue ID and position, whose
// share of a route group the preview computes as delivery did. Members left
// out then, for an exhausted budget or a pause, are in deliver's log.
type PreviewJob struct {
	QueueID   string
	Recipient int
	Without   []string
}

// PreviewRoute builds the preview for sender and recipient on instance.
// route is the inbound route; empty takes it from smtpd.inbound_domains.
func PreviewRoute(c config.Config, instance, sender, recipient, route string, job PreviewJob) (Preview, error) {
	ic, ok := c.Instances[instance]
	if !ok {
		return Preview{}, fmt.Errorf("unknown instance %q", instance)
	}

	if err := checkEnvelope(sender, recipient); err != nil {
		return Preview{}, err
	}

	p := Preview{Instance: instance, Sender: sender, Recipient: recipient, Inbound: route}

	if p.Inbound == "" {
		d := addrDomain(recipient)

		for _, e := range ic.InboundDomains {
			if strings.EqualFold(strings.TrimSuffix(e.Domain, "."), d) {
				p.Inbound = string(e.Route)
			}
		}

		if p.Inbound == "" {
			return Preview{}, fmt.Errorf("%s is no smtpd.inbound_domains entry of %s; give the route of a relayed recipient", d, instance)
		}
	}

	in, ok := c.Routes[p.Inbound]
	if !ok {
		return Preview{}, fmt.Errorf("unknown route %q", p.Inbound)
	}

	previewSelection(ic, in, sender, recipient, &p)
	settle(c.Routes, config.ArchiveRoutes(c), in, &p)

	if p.Entry == 0 && p.Route == p.Inbound && in.Transport != "srsmail" && !in.FinalDelivery && in.Transport != "discard" {
		p.NextHop = ""

		previewSender(c, ic, instance, sender, job, &p)
		settle(c.Routes, config.ArchiveRoutes(c), in, &p)
	}

	return p, nil
}

// previewSelection walks smtp.route_selection.
func previewSelection(ic config.Instance, in config.Route, sender, recipient string, p *Preview) {
	sel := routeSelection(ic)
	final := in.FinalDelivery || in.Transport == "discard"

	switch {
	case final && !hasFinalChoice(sel):
		p.Route, p.Why = p.Inbound, "final delivery route: never selected again"
	case in.Transport == "srsmail":
		p.Route, p.Why = p.Inbound, "srsmail route: its recipients take no part in route selection"
	case len(sel) == 0:
		p.Route, p.Why = p.Inbound, "no smtp.route_selection"
	default:
		previewWalk(sel, sender, recipient, final, p)
	}
}

// settle applies what delivery applies to a chosen route: a choice of
// an srsmail route, an archive route or one gaining X-Original-To is
// ignored
// (gainsOriginalTo), an unknown route defers, a known one names its next
// hop.
func settle(routes map[string]config.Route, archive map[string]bool, in config.Route, p *Preview) {
	if p.Route != "" && p.Route != p.Inbound {
		if why := ignoredChoice(routes, archive, in, p.Route); why != "" {
			p.Route, p.Why = p.Inbound, "the chosen route "+p.Route+" "+why+": the choice is ignored"
		}
	}

	if p.Route != "" {
		if rt, ok := routes[p.Route]; ok {
			p.NextHop = rt.NextHop
		} else {
			p.Deferred = reasonRouteUnknown
		}
	}
}

// ignoredChoice says why delivery ignores the choice of route to for a
// recipient on the inbound route in, or "" when it takes it.
func ignoredChoice(routes map[string]config.Route, archive map[string]bool, in config.Route, to string) string {
	final := func(r config.Route) bool { return r.FinalDelivery || r.Transport == "discard" }

	switch {
	case final(in) && !final(routes[to]):
		return "is no final delivery route and the recipient's is"
	case routes[to].Transport == "srsmail":
		return "forwards through srsmail and takes only recipients receive admitted there"
	case archive[to]:
		return "is reserved for archive copies"
	case routes[to].DeliveryHeaders.XOriginalTo && !in.DeliveryHeaders.XOriginalTo:
		return "writes X-Original-To and the inbound route does not"
	}

	return ""
}

// checkEnvelope checks the envelope with the protocol parser, so a
// preview never explains an address SMTP would refuse (RFC 5321 §4.1.2). An empty sender is the null reverse-path.
func checkEnvelope(sender, recipient string) error {
	if _, err := smtp.ParseMailbox(recipient); err != nil {
		return fmt.Errorf("recipient %q is no mailbox", recipient)
	}

	if sender != "" {
		if _, err := smtp.ParseMailbox(sender); err != nil {
			return fmt.Errorf("sender %q is no mailbox", sender)
		}
	}

	return nil
}

func entryKind(c Choice) string {
	if c.Map != nil || c.Re != nil {
		return "transport map entry"
	}

	return "sender or recipient domain condition"
}

// previewWalk finds the deciding entry as delivery's walk would, without
// running a hook or script.
func previewWalk(sel []Choice, sender, recipient string, final bool, p *Preview) {
	i, r := firstStatic(sel, sender, recipient, 0, final)
	for i < len(sel) && r == "" && sel[i].Lua != "" && sel[i].Observe {
		// An observed binding never decides: the walk goes on, as
		// delivery's does.
		i, r = firstStatic(sel, sender, recipient, i+1, final)
	}

	switch {
	case i == len(sel):
		p.Route, p.Why = p.Inbound, "no smtp.route_selection entry matches"
	case r == "" && sel[i].Lookup != "":
		p.Entry, p.UnknownMap, p.Why = i+1, sel[i].Lookup, "the lookup service decides at the attempt; preview runs no live lookup"
	case r == "" && sel[i].Lua != "":
		p.Entry, p.UnknownLua, p.Why = i+1, sel[i].Lua, "the Lua binding decides at the attempt; preview runs no script"
	case r == "":
		p.Entry, p.Unknown, p.Why = i+1, sel[i].Hook, "the hook decides at the attempt; preview runs no hook"
	default:
		p.Route, p.Entry, p.Why = r, i+1, entryKind(sel[i])
	}
}

// previewSender walks smtp.sender_routes for a recipient that route
// selection left on the relay host.
func previewSender(c config.Config, ic config.Instance, instance, sender string, job PreviewJob, p *Preview) {
	plan := newSenderPlan(ic)
	if plan.relayHost == "" {
		plan.relayHost = string(c.RoutingDefaults.RelayHost)
	}

	if p.Inbound != plan.relayHost {
		return
	}

	for i, r := range plan.rules {
		if !r.matches(sender) {
			continue
		}

		route := r.route

		switch {
		case r.byMap != nil && r.byMap.Lookup != "":
			p.Route, p.SenderRule, p.UnknownMap, p.Why = "", i+1, r.byMap.Lookup, "the lookup service decides at the attempt; preview runs no live lookup"

			return
		case r.byMap != nil:
			hit := false
			if route, hit, _ = staticHit(*r.byMap, sender, ""); !hit {
				continue
			}
		case r.group != "":
			previewGroup(plan, r.group, instance, i, job, p)

			return
		}

		p.Route, p.SenderRule, p.Why = route, i+1, fmt.Sprintf("smtp.sender_routes entry %d", i+1)

		return
	}

	p.Why += "; no smtp.sender_routes entry matches"
}

func previewGroup(plan senderPlan, group, instance string, rule int, job PreviewJob, p *Preview) {
	g := plan.groups[group]
	p.Route, p.SenderRule, p.Group = "", rule+1, group

	var free []groupMember

	for _, m := range g.members {
		p.Members = append(p.Members, PreviewMember{Route: m.route, Weight: m.weight})

		if !slices.Contains(job.Without, m.route) {
			free = append(free, m)
		}
	}

	if job.QueueID == "" {
		p.Why = "the job and the recipient decide which member of the route group sends; name them for the choice"

		return
	}

	if len(free) == 0 {
		free = g.members
	}

	p.Route, p.Why = pickMember(free, instance, job.QueueID, job.Recipient, g.version), fmt.Sprintf("smtp.sender_routes entry %d: member of route group %s by the recipient's share", rule+1, group)
}

// WritePreview writes p as text or JSON. The text says that the preview
// describes a candidate, not a recorded decision.
func WritePreview(w io.Writer, p Preview, asJSON bool) error {
	if asJSON {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")

		return e.Encode(p)
	}

	sender := p.Sender
	if sender == "" {
		sender = "<>"
	}

	_, err := fmt.Fprintf(w, "preview (candidate configuration, not a recorded decision; addresses are the effective envelope after aliases and rewrites, automatic copies keep their route)\ninstance:  %s\nsender:    %s\nrecipient: %s\ninbound:   %s\n", p.Instance, sender, p.Recipient, p.Inbound)
	if err != nil {
		return err
	}

	if p.SenderRule > 0 && p.Route == "" {
		return writeSender(w, p)
	}

	switch {
	case p.Unknown != "":
		_, err = fmt.Fprintf(w, "route:     unknown (smtp.route_selection entry %d, hook %s)\nwhy:       %s\n", p.Entry, p.Unknown, p.Why)
	case p.UnknownMap != "":
		_, err = fmt.Fprintf(w, "route:     unknown (smtp.route_selection entry %d, map %s)\nwhy:       %s\n", p.Entry, p.UnknownMap, p.Why)
	case p.UnknownLua != "":
		_, err = fmt.Fprintf(w, "route:     unknown (smtp.route_selection entry %d, Lua binding %s)\nwhy:       %s\n", p.Entry, p.UnknownLua, p.Why)
	case p.Entry > 0:
		_, err = fmt.Fprintf(w, "route:     %s (smtp.route_selection entry %d)\nwhy:       %s\n", p.Route, p.Entry, p.Why)
	default:
		_, err = fmt.Fprintf(w, "route:     %s\nwhy:       %s\n", p.Route, p.Why)
	}

	if err != nil {
		return err
	}

	switch {
	case p.Deferred != "":
		_, err = fmt.Fprintf(w, "attempt:   defers (%s: this instance has no such route)\n", p.Deferred)
	case p.NextHop != "":
		_, err = fmt.Fprintf(w, "next hop:  %s\n", p.NextHop)
	}

	return err
}

// writeSender ends a preview whose sender route leaves the route open.
func writeSender(w io.Writer, p Preview) error {
	out := fmt.Sprintf("sender:    smtp.sender_routes entry %d\n", p.SenderRule)

	for _, m := range p.Members {
		out += fmt.Sprintf("member:    %s of group %s, weight %d\n", m.Route, p.Group, m.Weight)
	}

	if p.UnknownMap != "" {
		out += "route:     unknown (map " + p.UnknownMap + ")\n"
	} else {
		out += "route:     one of the members\n"
	}

	_, err := io.WriteString(w, out+"why:       "+p.Why+"\n")

	return err
}
