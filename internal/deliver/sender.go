package deliver

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/config"
)

// senderRule is one smtp.sender_routes entry (M12.1): a condition on the
// effective envelope sender, none for every sender, and a route, a group or
// a map searched by the sender.
type senderRule struct {
	null         bool
	domain       string
	byMap        *Choice
	route, group string
}

// routeGroup is one smtp.route_groups entry. version names its members and
// weights: recipients are spread anew when they change.
type routeGroup struct {
	members []groupMember
	version string
}

type groupMember struct {
	route  string
	weight uint64
}

// senderPlan chooses for external recipients: those still on the relay host.
type senderPlan struct {
	relayHost string
	rules     []senderRule
	groups    map[string]routeGroup
}

func newSenderPlan(ic config.Instance) senderPlan {
	p := senderPlan{relayHost: string(ic.RoutingDefaults.RelayHost), groups: map[string]routeGroup{}}

	for name, g := range ic.RouteGroups {
		rg := routeGroup{}
		h := sha256.New()

		for _, m := range g.Members {
			rg.members = append(rg.members, groupMember{route: string(m.RouteRef), weight: uint64(m.Weight)}) //nolint:gosec // positive by the schema
			_, _ = h.Write([]byte(string(m.RouteRef) + "=" + strconv.FormatInt(m.Weight, 10) + "\n"))
		}

		rg.version = hex.EncodeToString(h.Sum(nil)[:8])
		p.groups[name] = rg
	}

	for _, e := range ic.SenderRoutes {
		r := senderRule{null: e.EmptySender, domain: e.SenderDomain, route: string(e.RouteRef), group: e.GroupRef}

		if e.SenderMap != "" {
			c := mapChoice(ic, config.RouteChoice{MapRef: e.SenderMap, LookupKey: "sender", Routes: e.Routes})
			r.byMap = &c
		}

		p.rules = append(p.rules, r)
	}

	return p
}

// matches reports whether the rule's own condition takes the sender; a map
// decides by its lookup.
func (r senderRule) matches(from string) bool {
	switch {
	case r.null:
		return from == ""
	case r.domain != "":
		return from != "" && strings.EqualFold(budgetDomain(addrDomain(from)), budgetDomain(r.domain))
	case r.byMap != nil:
		return from != "" // the null sender has its own condition
	}

	return true
}

// external reports a recipient the sender routes choose for: unbound,
// visible, on the relay host, and left there by route selection (ARCHITECTURE
// "Recipient and sender routing sequence"). A scanner that deferred it comes
// first: the choice is made once it may be sent, so it stays unbound.
func (a *run) external(k int) bool {
	r := a.l.Recipients[k]
	route, ok := a.g.routes[a.l.Route]

	return ok && len(a.g.senders.rules) > 0 && a.l.Route == a.g.senders.relayHost &&
		!r.Selected && !r.Hidden && !finalRoute(route) && route.SRSMail == nil && a.l.Route != a.l.RedirectRoute && a.l.SRSMode == "" &&
		a.sel.chosen[k] == "" && a.sel.held[k] == "" && !a.sel.kept[k]
}

// selectSender applies smtp.sender_routes after route selection.
func (a *run) selectSender() {
	for k := range a.l.Recipients {
		if !a.external(k) {
			continue
		}

		if a.hk != nil && !a.hk[k].sent() {
			a.sel.pending[k] = true

			continue
		}

		for i, r := range a.g.senders.rules {
			if !r.matches(a.l.From) {
				continue
			}

			route, decided := r.route, true

			switch {
			case r.byMap != nil:
				route, decided = a.senderMapRoute(k, *r.byMap)
			case r.group != "":
				route = a.memberFor(k, i, r.group)
			}

			if !decided {
				continue
			}

			if route != "" {
				a.sel.chosen[k] = a.permitted(route)
				a.s.cfg.Log.Info("sender route chosen", "queue_id", a.l.QueueID, "recipient", a.l.Recipients[k].Index, "rule", i+1, "group", r.group, "route", route, "generation", a.gen)
			}

			break
		}
	}
}

// senderMapRoute searches a sender map; a failed lookup holds the
// recipient, as in route selection.
func (a *run) senderMapRoute(k int, c Choice) (string, bool) {
	if c.Lookup != "" {
		return a.mapRoute(k, c)
	}

	route, hit, _ := staticHit(c, a.l.From, "")

	return route, hit
}

// memberFor picks a group's route for recipient k: a stable hash of the job,
// the recipient and the group's version falls into the weights of the
// members that can send now, so any worker repeats the choice. With none
// left the recipient waits on its share of all members.
func (a *run) memberFor(k, rule int, group string) string {
	g := a.g.senders.groups[group]
	free := slices.DeleteFunc(slices.Clone(g.members), func(m groupMember) bool {
		return slices.Contains(a.l.Paused, m.route) || !a.hasRoom(a.g.routes[m.route], addrDomain(a.l.Recipients[k].Address))
	})

	if len(free) < len(g.members) {
		var out []string

		for _, m := range g.members {
			if !slices.Contains(free, m) {
				out = append(out, m.route)
			}
		}

		a.s.cfg.Log.Info("route group members left out", "queue_id", a.l.QueueID, "recipient", a.l.Recipients[k].Index, "rule", rule+1, "group", group, "left_out", out)
	}

	if len(free) == 0 {
		free = g.members
	}

	return pickMember(free, a.s.cfg.Instance, a.l.QueueID, a.l.Recipients[k].Index, g.version)
}

func pickMember(members []groupMember, instance, qid string, rcpt int, version string) string {
	var total uint64
	for _, m := range members {
		total += m.weight
	}

	if total == 0 {
		return ""
	}

	sum := sha256.Sum256([]byte(instance + "\x00" + qid + "\x00" + strconv.Itoa(rcpt) + "\x00" + version))
	at := binary.BigEndian.Uint64(sum[:8]) % total

	for _, m := range members {
		if at < m.weight {
			return m.route
		}

		at -= m.weight
	}

	return ""
}

// hasRoom reports whether the egress budget of a route's source would admit
// one more recipient at domain now, over any address family it may use.
func (a *run) hasRoom(route Route, domain string) bool {
	b := a.s.cfg.Budgets
	if b == nil || strings.HasPrefix(route.NextHop, "unix:") || route.Relay != nil {
		return true
	}

	limits, err := a.limitsFor(route, domain)
	if err != nil {
		return false
	}

	for _, remote := range []netip.Addr{netip.IPv6Unspecified(), netip.IPv4Unspecified()} {
		if !route.Source.allows(remote) {
			continue
		}

		if _, blocked := b.Peek(route.Source.local(remote), []Claim{{Domain: domain, Limits: limits}}); !blocked {
			return true
		}
	}

	return false
}
