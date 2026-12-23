package deliver

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/lookupconn"
	"github.com/croessner/switchpost/smtp"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// Choice is one smtp.route_selection entry of the deliver view (M3.4
// WP-9a): a static transport map (Map), a condition (Sender and Domain,
// either may be empty, with Route) or an outbound hook registration
// (Hook) whose route name grant may choose, or an outbound.route Lua
// binding (Lua, M4.4 WP-3b) whose select names a granted route.
type Choice struct {
	// Map holds lower-case lookup keys and the route each names.
	Map map[string]string
	// Lookup names a transport map behind a lookup connection (M5),
	// Dyn is its client and Allowed the routes its results may name.
	Lookup  string
	Dyn     lookup.Map
	Allowed map[string]bool
	// Re is a regexp transport map (M5): one lookup with the whole
	// lower-cased address, as Postfix searches a pcre table.
	Re lookup.Map
	// BySender searches the map by the envelope sender instead of the
	// recipient, as Postfix sender_dependent_default_transport_maps.
	BySender bool
	// Delims start an address extension (lookup.recipient_delimiter): the
	// address without it is a key of its own.
	Delims         string
	Sender, Domain string
	Route          string
	Hook           string
	Lua            string
	// Observe marks an observed Lua binding, which never decides; the
	// preview walks past it.
	Observe bool
	// Final applies the entry also to recipients on a final delivery
	// route (smtp.final_recipients, M5.3); for them it may choose a
	// final route only.
	Final bool
}

// reasonRouteUnknown defers a recipient whose chosen route this
// instance does not have; reasonRouteSelected (queue.ReasonRouteSelected)
// binds a recipient to the other route it waits for.
const (
	reasonRouteUnknown  = "route.unknown"
	reasonRouteSelected = "route.selected"
	// reasonArchiveReserved defers visible recipients queued on a route
	// that now serves archive copies only (M4.3 WP-2).
	reasonArchiveReserved = "route.archive_reserved"
	// reasonDiscarded marks a recipient a discard route reported
	// delivered without a connection (M5.3).
	reasonDiscarded = "route.discarded"
	// reasonLimited (queue.ReasonLimited) marks a recipient the peer's
	// LIMITS left out; the queue makes it due again at once.
	reasonLimited = "limits.recipients"
	// reasonRouteLookup (queue.ReasonRouteLookup) holds a recipient
	// unbound whose transport map lookup failed or named a route
	// outside its allowlist (M5).
	reasonRouteLookup = "route.lookup"
)

// addrDomain is the domain of an address, lower case.
func addrDomain(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}

	return ""
}

// eligible reports a recipient whose route selection may still choose:
// not bound, not an automatic copy, and not on a final delivery route,
// which is a fixed destination such as a mailbox (ARCHITECTURE
// "Selection for an unbound recipient"), unless an entry applies to
// such recipients too (smtp.final_recipients). The queue binds a recipient
// with its first result, also without a selection configured, and
// with a risk marker before a possible handoff; a lease lost before
// either leaves it unbound.
func (a *run) eligible(k int) bool {
	r := a.l.Recipients[k]
	if r.Selected || r.Hidden || len(a.g.selection) == 0 {
		return false
	}

	route, ok := a.g.routes[a.l.Route]

	// A recipient on an srsmail route never takes part in route
	// selection: no choice can bind it to a route without SRS, also
	// after a hook deferred it (ARCHITECTURE "Forwarding without shared
	// queue access").
	// Nor does a redirect still on the relay host it was admitted for,
	// whatever that route is now (redirectRouteLost).
	return ok && (!finalRoute(route) || hasFinalChoice(a.g.selection)) && route.SRSMail == nil && a.l.Route != a.l.RedirectRoute && a.l.SRSMode == ""
}

// finalRoute reports a route that ends delivery: a final delivery route
// or a discard route, which counts as one.
func finalRoute(r Route) bool {
	return r.FinalDelivery || r.Discard
}

// hasFinalChoice reports an entry that applies to recipients on a final
// delivery route.
func hasFinalChoice(sel []Choice) bool {
	return slices.ContainsFunc(sel, func(c Choice) bool { return c.Final })
}

// chooseStatic walks smtp.route_selection for recipient k from entry
// from on, up to the next hook entry. It returns the chosen route, if
// any, and where it stopped: the hook entry's index or len.
//
// A Lua entry runs its binding for the recipient on the way (M4.4
// WP-3b): a select decides, a defer or failed call holds the recipient
// unbound, anything else moves on.
func (a *run) chooseStatic(k, from int) (string, int) {
	for {
		i, route := firstStatic(a.g.selection, a.l.From, a.l.Recipients[k].Address, from, finalRoute(a.g.routes[a.l.Route]))
		if route != "" {
			return a.choice(k, route), len(a.g.selection)
		}

		if i < len(a.g.selection) && a.g.selection[i].Lookup != "" {
			if route, stop := a.mapRoute(k, a.g.selection[i]); stop {
				return a.choice(k, route), len(a.g.selection)
			}

			from = i + 1

			continue
		}

		if i >= len(a.g.selection) || a.g.selection[i].Lua == "" {
			return "", i
		}

		if a.hk != nil && !a.hk[k].sent() {
			// A scanner decided the recipient's status: no script runs
			// for it, and it stays unbound, so that the
			// script runs at its next attempt.
			a.sel.held[k] = reasonLuaDeferred

			return "", len(a.g.selection)
		}

		route, stop := a.luaRoute(k, a.g.selection[i].Lua)
		if stop {
			return a.choice(k, route), len(a.g.selection)
		}

		from = i + 1
	}
}

// choice is permitted for recipient k, which stays where it is when the
// rules forbid the route.
func (a *run) choice(k int, to string) string {
	r := a.permitted(to)
	a.sel.kept[k] = a.sel.kept[k] || r == "" && to != ""

	return r
}

// permitted is a choice, or "" for one the route rules forbid: an
// archive route or one that gains X-Original-To. It is checked when the
// choice is made, so that no later scanner decision can bind it; the recipient keeps its route, as reroute decides.
func (a *run) permitted(to string) string {
	switch {
	case to == "" || to == a.l.Route:
		return to
	case finalRoute(a.g.routes[a.l.Route]) && !finalRoute(a.g.routes[to]):
		// A recipient on a final delivery route stays at a final
		// destination: relay authorization admitted it as served.
		a.s.cfg.Log.Warn("route choice ignored: a recipient on a final delivery route may move to another final route only",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		return ""
	case a.g.routes[to].SRSMail != nil:
		// srsmail trusts a forwarding route's marker and return domain
		// because receive admitted the recipient there from its input;
		// no choice may move a recipient in, also one a scanner defers.
		a.s.cfg.Log.Warn("route choice ignored: the chosen route forwards through srsmail",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		return ""
	case a.g.routes[to].Archive:
		a.s.cfg.Log.Warn("route choice ignored: the chosen route is reserved for archive copies",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		return ""
	case gainsOriginalTo(a.g.routes, a.l.Route, to):
		a.s.cfg.Log.Warn("route choice ignored: the chosen route writes X-Original-To and the recipient's route does not",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		return ""
	}

	return to
}

// firstStatic returns the first entry of sel from from on that decides
// for addr: a static choice that matches, with its route, or a hook or
// Lua entry (route empty); len(sel) when none does. With final, for a
// recipient on a final delivery route, only entries with
// smtp.final_recipients count. Delivery and the route preview
// share it, so a preview names the entry an attempt would use.
func firstStatic(sel []Choice, from, addr string, start int, final bool) (int, string) {
	for i := start; i < len(sel); i++ {
		c := sel[i]
		if final && !c.Final {
			// Only entries with smtp.final_recipients choose for a
			// recipient on a final delivery route.
			continue
		}

		if c.Hook != "" || c.Lua != "" || c.Lookup != "" {
			return i, ""
		}

		route, hit, end := staticHit(c, from, addr)
		switch {
		case end:
			// A hit without a route ends the walk without a choice, as
			// before the shared chooser; validation excludes it.
			return len(sel), ""
		case hit:
			return i, route
		}
	}

	return len(sel), ""
}

// staticHit tries one static entry: a regexp map, a static map or a
// condition. end reports a static map hit without a route.
func staticHit(c Choice, from, addr string) (route string, hit, end bool) {
	switch {
	case c.Re != nil:
		key := mapKey(addr)
		if c.BySender {
			key = senderKeys(from, "")[0]
		}

		if res := c.Re.Lookup(context.Background(), key); res.Kind == lookup.Hit && len(res.List) == 1 {
			return res.List[0], true, false
		}
	case c.Map != nil:
		keys := transportKeys(addr, c.Delims)
		if c.BySender {
			keys = senderKeys(from, c.Delims)
		}

		if r, ok := staticLookup(c.Map, keys); ok {
			return r, r != "", r == ""
		}
	case matches(c, from, addr):
		return c.Route, true, false
	}

	return "", false, false
}

// matches compares a condition with the effective envelope sender and
// recipient domain; a null reverse-path never matches a sender
// (ARCHITECTURE "Comparison rules").
func matches(c Choice, from, addr string) bool {
	if c.Sender != "" && (from == "" || !sameMailbox(from, c.Sender)) {
		return false
	}

	return c.Domain == "" || strings.EqualFold(budgetDomain(addrDomain(addr)), budgetDomain(c.Domain))
}

// sameMailbox compares two mailboxes: the local part exactly, whatever quoting
// SMTP allows for it, and the domain in its canonical form.
func sameMailbox(a, b string) bool {
	al, ad := splitMailbox(a)
	bl, bd := splitMailbox(b)

	return al == bl && ad == bd
}

func splitMailbox(addr string) (local, domain string) {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return addr, ""
	}

	return smtp.CanonicalLocal(addr[:i]), budgetDomain(addr[i+1:])
}

// staticLookup returns the route of the first key m holds.
func staticLookup(m map[string]string, keys []string) (string, bool) {
	for _, k := range keys {
		if r, ok := m[k]; ok {
			return r, true
		}
	}

	return "", false
}

// transportKeys are the keys of a recipient in the Postfix transport(5)
// order on the lower-cased address: the full address, the address without its
// extension, the domain, its parent domains as ".suffix" from longest to
// shortest, then "*". An address literal has no parents.
func transportKeys(addr, delims string) []string {
	addr = mapKey(addr)
	d := addrDomain(addr)
	keys := []string{addr}

	if base, _, ok := config.SplitExtension(addr, delims); ok {
		keys = append(keys, base)
	}

	keys = append(keys, d)

	for rest := d; !strings.HasPrefix(d, "["); {
		_, parent, found := strings.Cut(rest, ".")
		if !found || parent == "" {
			break
		}

		keys = append(keys, "."+parent)
		rest = parent
	}

	return append(keys, "*")
}

// senderKeys are the keys of an envelope sender in the order of Postfix
// sender_dependent_default_transport_maps: the lower-cased address, the address
// without its extension, then @domain; the null sender is "<>".
func senderKeys(from, delims string) []string {
	if from == "" {
		return []string{"<>"}
	}

	from = mapKey(from)
	keys := []string{from}

	if base, _, ok := config.SplitExtension(from, delims); ok {
		keys = append(keys, base)
	}

	return append(keys, "@"+addrDomain(from))
}

// mapRoute searches a transport map behind a lookup connection for
// recipient k (M5). A hit names a route of the entry's allowlist and
// decides; a miss of every key goes on to the next entry; a failed
// lookup or a result outside the allowlist holds the recipient unbound
// (reasonRouteLookup), so that its selection runs again at the next
// attempt, as Postfix defers on a failed transport lookup. Neither the
// key nor the value is logged.
func (a *run) mapRoute(k int, c Choice) (string, bool) {
	if a.hk != nil && !a.hk[k].sent() {
		// A scanner decided the recipient's status: it stays unbound,
		// so that the lookup runs at its next attempt.
		a.sel.held[k] = reasonLuaDeferred

		return "", true
	}

	keys := transportKeys(a.l.Recipients[k].Address, c.Delims)
	if c.BySender {
		keys = senderKeys(a.l.From, c.Delims)
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	for _, key := range keys {
		res := c.Dyn.Lookup(ctx, key)

		switch {
		case res.Kind == lookup.Miss:
			continue
		case res.Failed():
			// The provider's diagnostic may name the key: only the kind is
			// logged.
			a.s.cfg.Log.Warn("route lookup failed", "queue_id", a.l.QueueID, "map", c.Lookup, "result", res.Kind.String())
		default:
			if route, ok := transportValue(string(res.Value)); ok && c.Allowed[route] {
				return route, true
			}

			a.s.cfg.Log.Warn("route lookup named no allowed route", "queue_id", a.l.QueueID, "map", c.Lookup)
		}

		a.sel.held[k] = reasonRouteLookup

		return "", true
	}

	return "", false
}

// transportValue is the route a transport map result names: a route
// name, optionally followed by a colon without a next hop, as Postfix
// writes a transport without a destination ("smtp-enforced-tls:"). A
// next hop is not a route and is refused.
func transportValue(v string) (string, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimSuffix(v, ":")

	if v == "" || strings.ContainsAny(v, ": \t") {
		return "", false
	}

	return v, true
}

// mapKey normalises a transport map key or a looked-up address the way
// conditions compare domains (budgetDomain: no trailing dot, A-labels,
// lower case), so a U-label or trailing-dot recipient hits the key of
// its domain. The local part is lower-cased, a quoted one in its
// canonical spelling (smtp.CanonicalLocal), so equivalent spellings hit
// the same key.
func mapKey(k string) string {
	switch {
	case k == "*":
		return k
	case strings.HasPrefix(k, "."):
		return "." + budgetDomain(k[1:])
	}

	if i := strings.LastIndexByte(k, '@'); i >= 0 {
		return strings.ToLower(smtp.CanonicalLocal(k[:i])) + "@" + budgetDomain(k[i+1:])
	}

	return budgetDomain(k)
}

// selection holds the route selection of one lease: per position the
// chosen route ("" for none yet), whether the choice is closed, and
// where the walk stopped; ran holds the registrations that have run at
// route.
type selection struct {
	chosen []string
	// override are the properties a scanner chose beside the route (M14.3).
	override []string
	closed   []bool
	// held is the reason of a recipient an outbound.route binding or a
	// transport map lookup deferred: it waits unbound without an
	// attempt (M4.4 WP-3b, M5); "" when none.
	held []string
	next []int
	ran  map[string]bool
	// kept marks a recipient whose choice the route rules ignored: it stays
	// on its route, and no sender route chooses again.
	kept []bool
	// pending marks a recipient a scanner stopped before its sender route
	// was chosen.
	pending []bool
}

// selectBefore runs the entries before the first hook entry, so that a
// recipient they decide is not offered to a scanner as a choice
// (ARCHITECTURE "Scope of precedence").
func (a *run) selectBefore() {
	n := len(a.l.Recipients)
	a.sel = &selection{chosen: make([]string, n), override: make([]string, n), closed: make([]bool, n), held: make([]string, n), next: make([]int, n), ran: map[string]bool{}, kept: make([]bool, n), pending: make([]bool, n)}

	for k := range n {
		if !a.eligible(k) {
			a.sel.closed[k] = true

			continue
		}

		a.sel.chosen[k], a.sel.next[k] = a.chooseStatic(k, 0)
		// A walk that ended, also by a held or ignored choice, leaves no
		// choice to a scanner.
		a.sel.closed[k] = a.sel.chosen[k] != "" || a.sel.next[k] >= len(a.g.selection)
	}
}

// open reports a recipient whose route a scanner may still name.
func (a *run) openChoice(k int) bool {
	return a.sel != nil && !a.sel.closed[k]
}

// routeName is the route shown to a scanner for recipient k.
func (a *run) routeName(k int) string {
	if a.sel != nil && a.sel.chosen[k] != "" {
		return a.sel.chosen[k]
	}

	return a.l.Route
}

// ranRoute records that a registration has run at route and moves
// the walk on, so that a later scanner sees the route already chosen
// and may not name another.
func (a *run) ranRoute(reg string) {
	if a.sel == nil {
		return
	}

	a.sel.ran[reg] = true
	a.advance()
}

// advance continues the walk of every open recipient: a hook entry
// whose registration has run takes its choice, the entries after it
// run as before, and the walk waits at a hook entry whose registration
// has not run yet.
func (a *run) advance() {
	for k := range a.l.Recipients {
		for i := a.sel.next[k]; !a.sel.closed[k] && i < len(a.g.selection); {
			c := a.g.selection[i]
			if c.Hook != "" && !a.sel.ran[c.Hook] {
				break
			}

			if a.hk != nil {
				if r := a.hk[k].routes[c.Hook]; r != "" {
					// A scanner's choice meets the same route rules.
					if a.sel.chosen[k], a.sel.closed[k] = a.choice(k, r), true; a.sel.chosen[k] != "" {
						a.sel.override[k] = a.hk[k].overrides[c.Hook]
					}

					break
				}
			}

			a.sel.chosen[k], i = a.chooseStatic(k, i+1)
			a.sel.next[k] = i
			a.sel.closed[k] = a.sel.chosen[k] != "" || i >= len(a.g.selection)
		}
	}
}

// selectAfter finishes the walk: a registration that did not run, or
// none at all, chooses nothing.
func (a *run) selectAfter() {
	if a.sel == nil {
		return
	}

	for _, c := range a.g.selection {
		if c.Hook != "" {
			a.sel.ran[c.Hook] = true
		}
	}

	a.advance()
	a.selectSender()

	for k := range a.sel.closed {
		a.sel.closed[k] = true
	}
}

// reroute is the result of a recipient whose selection chose another
// route: it waits for it, bound to it, without an attempt. A scanner's
// decision on its status comes first.
func (a *run) reroute(k int) (queuewire.Result, bool) {
	if a.sel == nil {
		return queuewire.Result{}, false
	}

	if a.sel.held[k] != "" && (a.hk == nil || a.hk[k].sent()) {
		res := luaDeferFill([]queuewire.Result{{Recipient: a.l.Recipients[k].Index}}, []int{0})[0]
		res.Reason = a.sel.held[k]

		return res, true
	}

	to := a.sel.chosen[k]
	if to == "" || to == a.l.Route && a.sel.override[k] == "" || (a.hk != nil && !a.hk[k].sent()) {
		return queuewire.Result{}, false
	}

	if a.g.routes[a.l.Route].SRSMail != nil {
		// A redirect on a forwarding route leaves only through srsmail;
		// its own unmarked route is the one move, after the marker was
		// read (ARCHITECTURE "Forwarding without shared queue access").
		a.s.cfg.Log.Warn("route choice ignored: the recipient's route forwards through srsmail",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		a.sel.chosen[k] = ""

		return queuewire.Result{}, false
	}

	if a.g.routes[to].Archive {
		// Only archive copies take an archive route, and those are never
		// selected (ARCHITECTURE "Archive copies and role-specific
		// controls").
		a.s.cfg.Log.Warn("route choice ignored: the chosen route is reserved for archive copies",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		// bind must not take the ignored choice after a deferral.
		a.sel.chosen[k] = ""

		return queuewire.Result{}, false
	}

	if gainsOriginalTo(a.g.routes, a.l.Route, to) {
		// Receive kept received addresses apart only for the route it
		// admitted the recipient on, so the choice is ignored.
		a.s.cfg.Log.Warn("route choice ignored: the chosen route writes X-Original-To and the recipient's route does not",
			"queue_id", a.l.QueueID, "route", a.l.Route, "chosen", to)

		a.sel.chosen[k] = ""

		return queuewire.Result{}, false
	}

	res := queuewire.Result{Recipient: a.l.Recipients[k].Index, Outcome: queuewire.OutcomeDeferred, Reason: reasonRouteSelected, Route: to, Override: a.sel.override[k]}

	if _, ok := a.g.routes[to]; !ok {
		res.Reason, res.Route, res.Override = reasonRouteUnknown, "", ""
	}

	return res, true
}

// gainsOriginalTo reports a move from a route without X-Original-To to
// one with it (M4.1 WP-3). Receive decides at admission whether two
// received addresses of one mailbox stay apart, by the admission route,
// so route selection cannot move a recipient onto such a route.
func gainsOriginalTo(routes map[string]Route, from, to string) bool {
	return routes[to].Headers.XOriginalTo && !routes[from].Headers.XOriginalTo
}

// bind marks every result of an unbound visible recipient with the
// route it is bound to now, also without a selection configured: the
// chosen one, also when a scanner deferred or ended the recipient,
// else the lease's. A recipient a failed scanner
// skipped, or whose chosen route is unknown, stays unbound: it saw no
// attempt, and its selection runs again.
func (a *run) bind(results []queuewire.Result) []queuewire.Result {
	pos := make(map[int]int, len(a.l.Recipients))
	for k, r := range a.l.Recipients {
		pos[r.Index] = k
	}

	for i := range results {
		k, ok := pos[results[i].Recipient]
		if !ok {
			continue
		}

		if !a.bindable(k, results[i]) {
			continue
		}

		to := a.l.Route
		if a.sel != nil && a.sel.chosen[k] != "" {
			to = a.sel.chosen[k]
		}

		if _, known := a.g.routes[to]; known {
			results[i].Route = to
			if a.sel != nil {
				results[i].Override = a.sel.override[k]
			}
		}
	}

	return results
}

// bindable reports an unbound visible recipient whose result binds it:
// not one whose chosen route is unknown or reserved, nor one a failed
// scanner skipped or an outbound.route binding held.
func (a *run) bindable(k int, res queuewire.Result) bool {
	r := a.l.Recipients[k]

	switch {
	// A recipient held for a changed srsmail setting stays unclassified:
	// restoring the setting may still move it to the unmarked route.
	// An unadmitted lease is held likewise, whatever deferred it first.
	case r.Selected, r.Hidden, res.Route != "", res.Reason == reasonRouteUnknown, res.Reason == reasonArchiveReserved, res.Reason == reasonSRSRouteChanged, a.l.Unadmitted:
		return false
	case a.hk != nil && a.hk[k].skipped, a.sel != nil && (a.sel.held[k] != "" || a.sel.pending[k]):
		return false
	case (a.srsPending || redirectBinding(r.Binding)) && !a.srsTaken[k]:
		// An srsmail route that has not read the marker yet, or one the
		// queue's binding still names as a redirect route while this
		// generation does not: the recipient may still move to the
		// unmarked route.
		return false
	}

	return true
}

// redirectBinding reports an egress identity of an srsmail redirect
// route (config.EgressIdentity).
func redirectBinding(b string) bool {
	return strings.HasPrefix(b, "route=") && strings.Contains(b, " srsmail=") && strings.Contains(b, " mode=redirect ")
}

// routeChoices takes the routes a scanner chose in a valid result: a changed
// route object, or a name the patch sets explicitly, so that a scanner may
// confirm the route shown (ARCHITECTURE "Selection for an unbound recipient").
// Only an open recipient may get another route: a change for a bound recipient,
// or one an earlier entry decided, makes the whole patch invalid, as a change
// outside the grant does (ARCHITECTURE "Scope of precedence"; MTA Hooks -03
// §6.6). The grants already limit names and properties; what the route cannot
// take makes the patch invalid too.
func (a *run) routeChoices(ks []int, sub *hooks.Subscription, patch hooks.Patch, orig, res any) (map[int]routeChoice, error) {
	ot, _ := hooks.Get(orig, hooks.Pointer{"envelope", "to"})
	nt, _ := hooks.Get(res, hooks.Pointer{"envelope", "to"})
	olds, _ := ot.([]any)
	news, _ := nt.([]any)

	choices := map[int]routeChoice{}

	for i, k := range ks {
		if i >= len(news) || i >= len(olds) {
			continue
		}

		changed := !sameRoute(olds[i], news[i])
		if !changed && !setsRoute(patch, i) {
			continue
		}

		if !a.openChoice(k) {
			// A scanner cannot tell an open recipient from a decided one:
			// naming the route shown again changes nothing, naming another one invalidates the patch.
			if !changed {
				continue
			}

			return nil, fmt.Errorf("%w: route of a bound recipient", hooks.ErrInvalid)
		}

		// A confirmation is a choice: the grant's values apply as to a
		// change.
		if !changed {
			if err := sub.CheckWrite(res, hooks.Pointer{"envelope", "to", strconv.Itoa(i), "route", "name"}); err != nil {
				return nil, err
			}
		}

		c, err := a.routeChosen(news[i], sub.Relaxes("envelope", "to", strconv.Itoa(i), "route", "tls"))
		if err != nil {
			return nil, err
		}

		choices[k] = c
	}

	return choices, nil
}

// choose takes the routes of a result that is valid as a whole.
func (a *run) choose(reg string, choices map[int]routeChoice) {
	for k, c := range choices {
		a.hk[k].choose(reg, c)

		a.s.cfg.Log.Info("outbound hook chose route", "registration", reg, "queue_id", a.l.QueueID,
			"recipient", a.logAddress(k), "route", c.name, "override", c.override)

		o, _ := queuewire.DecodeRouteOverride(c.override)
		if r, known := a.g.routes[c.name]; known && o.TLS != "" && queuewire.TLSRank(o.TLS) < tlsRank(r) {
			a.s.cfg.Log.Warn("outbound hook lowered the TLS requirement", "registration", reg, "queue_id", a.l.QueueID,
				"recipient", a.logAddress(k), "route", c.name, "before", tlsRankName(tlsRank(r)), "after", o.TLS)
		}
	}
}

// routeChoice is a route by name with the properties beside it.
type routeChoice struct{ name, override string }

// routeChosen reads a route object; without a name the recipient's own route
// stands (§6.6 "null").
func (a *run) routeChosen(rcpt any, relaxed bool) (routeChoice, error) {
	o, err := overrideOf(rcpt, relaxed)
	if err != nil {
		return routeChoice{}, err
	}

	c := routeChoice{name: cmp.Or(routeOf(rcpt), a.l.Route), override: o.Encode()}

	if r, known := a.g.routes[c.name]; known {
		if why := checkOverride(r, o); why != "" {
			return routeChoice{}, fmt.Errorf("%w: %s", hooks.ErrInvalid, why)
		}
	}

	return c, nil
}

func (h *hookRcpt) choose(reg string, c routeChoice) {
	if h.routes == nil {
		h.routes, h.overrides = map[string]string{}, map[string]string{}
	}

	h.routes[reg], h.overrides[reg] = c.name, c.override
}

// sameRoute compares two route objects; an omitted property is null.
func sameRoute(x, y any) bool {
	a, _ := overrideOf(x, false)
	b, err := overrideOf(y, false)

	return err == nil && routeOf(x) == routeOf(y) && a.Encode() == b.Encode()
}

// setsRoute reports a patch operation that writes the route name of
// the recipient at position i, or its route object.
func setsRoute(patch hooks.Patch, i int) bool {
	idx := strconv.Itoa(i)

	for _, o := range patch {
		switch o.Op {
		case "add", "replace", "copy", "move":
		default:
			continue
		}

		p := o.Path
		if len(p) >= 4 && len(p) <= 5 && p[0] == "envelope" && p[1] == "to" && p[2] == idx && p[3] == "route" && (len(p) == 4 || p[4] == "name") {
			return true
		}
	}

	return false
}

func routeOf(rcpt any) string {
	m, _ := rcpt.(map[string]any)
	r, _ := m["route"].(map[string]any)
	n, _ := r["name"].(string)

	return n
}

// routeSelection builds the deliver view of smtp.route_selection; the load
// checks ensured static maps whose hits each name one route.
func routeSelection(ic config.Instance) []Choice {
	out := make([]Choice, 0, len(ic.RouteSelection))

	for _, e := range ic.RouteSelection {
		switch {
		case e.MapRef != "":
			out = append(out, mapChoice(ic, e))
		case e.HookRef != "":
			out = append(out, Choice{Hook: e.HookRef})
		case e.LuaRef != "":
			out = append(out, Choice{Lua: e.LuaRef, Observe: ic.LuaBindings[e.LuaRef].Mode == "observe"})
		default:
			out = append(out, Choice{Sender: e.When.EnvelopeSender, Domain: e.When.RecipientDomain, Route: string(e.RouteRef), Final: e.FinalRecipients})
		}
	}

	return out
}

// mapChoice is the entry of a transport map.
func mapChoice(ic config.Instance, e config.RouteChoice) Choice {
	c := Choice{BySender: e.LookupKey == "sender", Final: e.FinalRecipients, Delims: ic.RecipientDelimiter}

	switch m := ic.Maps[e.MapRef]; {
	case m.Dynamic():
		c.Lookup, c.Allowed = e.MapRef, map[string]bool{}
		for _, r := range e.Routes {
			c.Allowed[r] = true
		}
	case m.Regexp():
		c.Re = regexpMap(m)
	default:
		c.Map = map[string]string{}
		for k, v := range m.Entries {
			c.Map[mapKey(k)] = v[0]
		}
	}

	return c
}

// plans are the parts of a generation that open files or connections.
type plans struct {
	lua     *luaStages
	sel     []Choice
	senders senderPlan
	// maps holds the clients of the maps behind a lookup connection (M5);
	// it closes with the generation.
	maps   *lookupconn.Set
	limits map[string]lookup.Map
	// policies are the TLS policy maps and profiles what they name (M12.2).
	policies map[string]lookup.Map
	profiles map[string]tlsProfile
}

// lookups are the entries whose map is behind a lookup connection.
func (p *plans) lookups() []*Choice {
	var out []*Choice

	for i := range p.sel {
		if p.sel[i].Lookup != "" {
			out = append(out, &p.sel[i])
		}
	}

	for _, r := range p.senders.rules {
		if r.byMap != nil && r.byMap.Lookup != "" {
			out = append(out, r.byMap)
		}
	}

	return out
}

// openMaps is the route selection and the destination limit maps with the
// clients they need.
func (p *plans) openMaps(files *lookup.Files, instance string, ic config.Instance, routes map[string]config.Route) error {
	p.sel, p.senders = routeSelection(ic), newSenderPlan(ic)
	want := map[string]bool{}

	for _, c := range p.lookups() {
		want[c.Lookup] = true
	}

	limited, policy := map[string]bool{}, map[string]bool{}

	need := func(set map[string]bool, name string) {
		set[name] = true

		for _, m := range append([]string{name}, ic.Maps[name].MapsRef...) {
			if ic.Maps[m].Dynamic() {
				want[m] = true
			}
		}
	}

	for _, r := range routes {
		if _, ok := ic.Maps[r.DestinationLimitMap]; ok && !plainMap(ic.Maps[r.DestinationLimitMap]) {
			need(limited, r.DestinationLimitMap)
		}

		// Without the map a job on a route this instance does not use waits.
		if _, ok := ic.Maps[r.PolicyMap]; ok {
			need(policy, r.PolicyMap)
		}
	}

	if len(want) > 0 {
		set, err := lookupconn.Open(instance, ic, files, func(name string) bool { return want[name] })
		if err != nil {
			return err
		}

		p.maps = set
	}

	for _, c := range p.lookups() {
		c.Dyn = p.maps.Maps[c.Lookup]
	}

	p.limits = map[string]lookup.Map{}

	for name := range limited {
		p.limits[name] = p.keyedMap(ic, name, budgetDomain)
	}

	p.policies = map[string]lookup.Map{}

	for name := range policy {
		p.policies[name] = p.keyedMap(ic, name, config.PolicyKey)
	}

	return nil
}

// plainMap is a static map, whose limits are compiled once.
func plainMap(m config.LookupMap) bool { return !m.Dynamic() && !m.Regexp() && !m.List() }

// keyedMap is a map as deliver asks it, with one key in the spelling of norm.
func (p *plans) keyedMap(ic config.Instance, name string, norm func(string) string) lookup.Map {
	m := ic.Maps[name]

	switch {
	case m.List():
		out := make(lookup.First, 0, len(m.MapsRef))
		for _, ref := range m.MapsRef {
			out = append(out, p.keyedMap(ic, ref, norm))
		}

		return out
	case m.Dynamic():
		return p.maps.Maps[name]
	case m.Regexp():
		return regexpMap(m)
	}

	s := lookup.Static{}
	for k, v := range m.Entries {
		s[norm(k)] = v
	}

	return s
}

// openPlans opens the outbound Lua call sites and the lookup clients; a
// failure closes what was opened.
func openPlans(instance string, ic config.Instance, routes map[string]config.Route, tls map[string]config.TLSProfile, log *slog.Logger) (*plans, error) {
	files := &lookup.Files{}

	lua, err := openLua(files, instance, ic, log)
	if err != nil {
		return nil, err
	}

	p := &plans{lua: lua}

	if p.profiles, err = tlsProfiles(ic, tls); err != nil {
		lua.close()

		return nil, err
	}

	if err := p.openMaps(files, instance, ic, routes); err != nil {
		lua.close()

		return nil, err
	}

	return p, nil
}

// regexpMap compiles a regexp transport map; the load checks compiled
// its patterns, so a failure leaves a map that never hits.
func regexpMap(m config.LookupMap) lookup.Map {
	ps := make([]lookup.Pattern, len(m.Patterns))
	for i, p := range m.Patterns {
		ps[i] = lookup.Pattern(p)
	}

	re, err := lookup.NewRegexp(ps)
	if err != nil {
		return lookup.Static{}
	}

	return re
}
