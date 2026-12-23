package deliver

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/smtp"
)

// reasonLuaDeferred is the reason of a recipient an outbound Lua plan
// deferred (M4.4 WP-3). Like a skipping scanner it made no attempt at
// the peer (queue.NoAttempt).
const reasonLuaDeferred = "lua.deferred"

// errLuaDeferred stops the client at a hook.
var errLuaDeferred = errors.New("deferred by an outbound Lua plan")

// luaStages are the deliver role's Lua call sites of one generation: the
// lua.calls entries at outbound stages, in order (ARCHITECTURE "Outbound
// delivery", docs/developers/lua-v1.md). Plans run in the attempt;
// notices run on a bounded queue and never hold up the transaction.
type luaStages struct {
	rt      *luahost.Runtime
	calls   map[string][]luaapi.Binding
	log     *slog.Logger
	notices chan func()
	stop    chan struct{}
	done    sync.WaitGroup
	once    sync.Once
	dropped atomic.Int64
}

// luaNoticeQueue bounds the notices waiting for a worker; a full queue
// drops one with a warning.
const luaNoticeQueue = 256

// openLua starts the Lua runtime of the deliver role; nil without an
// outbound binding.
func openLua(files *lookup.Files, instance string, ic config.Instance, log *slog.Logger) (*luaStages, error) {
	rt, err := luahost.Open(instance, ic, files, luareg.RoleDeliver)
	if err != nil || rt == nil {
		return nil, err
	}

	l := &luaStages{rt: rt, calls: map[string][]luaapi.Binding{}, log: log}

	for _, c := range ic.LuaCalls {
		if b, ok := rt.Bindings[c.BindingRef]; ok && b.Stage == c.Stage {
			l.calls[c.Stage] = append(l.calls[c.Stage], b)
		}
	}

	// Notices and observed plans run here, never in the transaction.
	l.notices, l.stop = make(chan func(), luaNoticeQueue), make(chan struct{})
	l.done.Go(l.notify)

	return l, nil
}

func (l *luaStages) has(stage string) bool { return l != nil && len(l.calls[stage]) > 0 }

// close stops the notice worker, after the queued notices within a
// bound, and the workers.
func (l *luaStages) close() {
	if l == nil {
		return
	}

	l.once.Do(func() {
		if l.stop != nil {
			close(l.stop)
			l.done.Wait()
		}

		l.rt.Close()
	})
}

// luaBudget counts one attempt's enforced calls and their time
// (lua.max_message_calls, lua.max_message_cpu).
type luaBudget struct {
	calls int64
	spent time.Duration
}

var errLuaBudget = errors.New("lua: attempt budget spent")

// plan runs the bindings of a plan stage in order over fields; the first
// enforced defer wins. It returns whether the stage deferred and the
// extensions every enforced require result named.
func (l *luaStages) plan(ctx context.Context, stage string, ids luahost.IDs, fields map[string]any, b *luaBudget) (bool, []string) {
	var require []string

	for _, bd := range l.calls[stage] {
		if bd.Mode == "observe" {
			// Observation has no effect, not even on the attempt's time.
			l.enqueue(stage, bd, ids, fields, func(res luaapi.Result) {
				if res.Action != "continue" {
					l.log.Info("stage entry observed", "stage", stage, "rule", bd.ID, "kind", "lua", "queue_id", ids.Queue, "intended", res.Action, "reason", res.Reason)
				}
			})

			continue
		}

		res, err := l.call(ctx, bd, ids, fields, b)

		switch {
		case err != nil:
			l.log.Warn("stage entry failed", "stage", stage, "rule", bd.ID, "kind", "lua", "queue_id", ids.Queue, "error", err)

			if bd.OnError != "continue" {
				return true, nil
			}
		case res.Action == "continue":
		case res.Action == "defer":
			l.log.Info("outbound plan deferred", "stage", stage, "rule", bd.ID, "queue_id", ids.Queue, "reason", res.Reason)

			return true, nil
		case res.Action == "require":
			require = append(require, res.Extensions...)
		case res.Action == "require_tls":
			require = append(require, "require_tls")
		}
	}

	return false, require
}

// call runs one binding with its granted fields; a required field the
// stage cannot give fails the call.
func (l *luaStages) call(ctx context.Context, bd luaapi.Binding, ids luahost.IDs, fields map[string]any, b *luaBudget) (luaapi.Result, error) {
	in := map[string]any{}

	for _, k := range bd.Read {
		if v, ok := fields[k]; ok && v != nil {
			in[k] = luahost.Granted(bd, k, v)
		}
	}

	for _, k := range bd.Required {
		if _, ok := in[k]; !ok {
			return luaapi.Result{}, errors.New("lua: required field unavailable: " + k)
		}
	}

	meta := l.rt.Meta(ctx, bd, "", bd.Mode == "observe")
	ids.Mark(meta)

	in["meta"] = meta

	enforced := bd.Mode != "observe" && b != nil
	if enforced && (b.calls >= l.rt.MaxCalls || (l.rt.MaxTime > 0 && b.spent >= l.rt.MaxTime)) {
		return luaapi.Result{}, errLuaBudget
	}

	raw, spent, err := l.rt.Call(ctx, bd, in)

	if enforced {
		b.calls++
		b.spent += spent
	}

	if err != nil {
		return luaapi.Result{}, err
	}

	return luaapi.Check(bd, raw)
}

// notice queues the bindings of a notice stage; they never change the
// delivery.
func (l *luaStages) notice(stage string, ids luahost.IDs, fields map[string]any) {
	for _, bd := range l.calls[stage] {
		l.enqueue(stage, bd, ids, fields, func(luaapi.Result) {
			l.log.Debug("stage entry noticed", "stage", stage, "rule", bd.ID, "kind", "lua", "queue_id", ids.Queue)
		})
	}
}

// enqueue runs one call on the notice queue, outside every attempt
// budget; a full queue drops it with a warning.
func (l *luaStages) enqueue(stage string, bd luaapi.Binding, ids luahost.IDs, fields map[string]any, done func(luaapi.Result)) {
	job := func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(bd.Timeout)*time.Millisecond+time.Second)
		defer cancel()

		res, err := l.call(ctx, bd, ids, fields, nil)
		if err != nil {
			l.log.Warn("stage entry failed", "stage", stage, "rule", bd.ID, "kind", "lua", "queue_id", ids.Queue, "error", err)

			return
		}

		done(res)
	}

	select {
	case l.notices <- job:
	default:
		// One warning per hundred drops.
		if n := l.dropped.Add(1); n%100 == 1 {
			l.log.Warn("observation call dropped", "stage", stage, "rule", bd.ID, "kind", "lua", "queue_id", ids.Queue, "dropped", n)
		}
	}
}

func (l *luaStages) notify() {
	for {
		select {
		case <-l.stop:
			deadline := time.Now().Add(noticeDrain)

			for {
				select {
				case job := <-l.notices:
					if time.Now().After(deadline) {
						l.log.Warn("outbound notices dropped at close", "count", len(l.notices)+1)

						return
					}

					job()
				default:
					return
				}
			}
		case job := <-l.notices:
			job()
		}
	}
}

// noticeDrain bounds the time a closing generation spends on queued
// notices.
const noticeDrain = 2 * time.Second

// luaIDs are the job, the session it came in by and this attempt.
func (a *run) luaIDs() luahost.IDs {
	ids := luahost.IDs{Queue: a.l.QueueID, Attempt: a.l.Attempt}
	if p, _ := queuewire.DecodeProvenance(a.l.Provenance); p.Accepted != nil {
		ids.Session = p.Accepted.Session
	}

	return ids
}

// Field shapes (ARCHITECTURE "Field dictionary and limits").

func luaRoute(name string, r Route) map[string]any {
	return map[string]any{"name": name, "next_hop": r.NextHop}
}

func luaBinding(name string, r Route, local string) map[string]any {
	b := map[string]any{"bound": r.Binding != ""}
	if r.Binding != "" {
		b["route_name"], b["ehlo_name"] = name, local

		// A route with an address per family has no single one before the dial.
		if v4, v6 := r.Source.V4, r.Source.V6; v4.IsValid() != v6.IsValid() {
			b["source_ip"] = cmp.Or(v4, v6).String()
		}
	}

	return b
}

// luaEndpoint describes the peer of a connection or a dial target.
func luaEndpoint(host string, addr net.Addr) map[string]any {
	e := map[string]any{}
	if host != "" {
		e["host"] = luahost.UTF8(host)
	}

	if a, ok := addr.(*net.TCPAddr); ok {
		e["ip"], e["port"] = a.IP.String(), int64(a.Port)
	}

	return e
}

// luaProtocol names the route's transport for Lua facts: lmtp, srsmail
// or smtp.
func luaProtocol(r Route) string {
	if r.LMTP {
		return "lmtp"
	}

	// srsmail takes the copy over its REST API, not over SMTP (M6.1).
	if r.SRSMail != nil {
		return "srsmail"
	}

	return "smtp"
}

// luaReply never carries the peer's text.
func luaReply(rp smtp.Reply) map[string]any {
	class := "permanent"

	switch rp.Code / 100 {
	case 2:
		class = "positive"
	case 3:
		class = "intermediate"
	case 4:
		class = "temporary"
	}

	out := map[string]any{"code": int64(rp.Code), "class": class}
	if !rp.Enhanced.IsZero() {
		out["enhanced"] = rp.Enhanced.String()
	}

	return out
}

func luaStrings(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = luahost.UTF8(s)
	}

	return out
}

// luaResults describes the report entries for outbound.delivery.
func luaResults(results []queuewire.Result) []any {
	out := make([]any, 0, len(results))

	for _, r := range results {
		// Deferred and uncertain outcomes stay open.
		final := r.Outcome != queuewire.OutcomeDeferred && r.Outcome != queuewire.OutcomeUncertain
		m := map[string]any{"recipient_id": strconv.Itoa(r.Recipient), "class": r.Outcome, "final": final}

		if r.Code != 0 {
			m["reply"] = luaReply(smtp.Reply{Code: r.Code, Enhanced: parseEnhanced(r.Enhanced)})
		}

		out = append(out, m)
	}

	return out
}

// parseEnhanced reads an enhanced status code; zero when malformed.
func parseEnhanced(s string) smtp.EnhancedCode {
	e, _ := smtp.ParseEnhanced(s)

	return e
}

// mailbox is a path without angle brackets; the null path is empty.
func luaMailbox(p smtp.Path) string {
	s := p.String()

	return luahost.UTF8(s[1 : len(s)-1])
}

// hopAddr is the address of a next hop given as an IP and port; nil
// for a name or a socket path.
func hopAddr(hop string) net.Addr {
	if ap, err := netip.ParseAddrPort(hop); err == nil {
		return net.TCPAddrFromAddrPort(ap)
	}

	return nil
}

// hopEndpoint describes a next hop before the connection: its host and
// port.
func hopEndpoint(hop string) map[string]any {
	e := luaEndpoint(hopHost(hop), hopAddr(hop))
	if _, port, err := net.SplitHostPort(hop); err == nil {
		if n, err := strconv.Atoi(port); err == nil {
			e["port"] = int64(n)
		}
	}

	return e
}

// hopHost is the host of a next hop, without the port.
func hopHost(hop string) string {
	if h, _, err := net.SplitHostPort(hop); err == nil {
		return h
	}

	return ""
}

// luaDeferFill defers the recipients idx by an outbound plan before a
// connection, with the local reply a hook deferral carries.
func luaDeferFill(results []queuewire.Result, idx []int) []queuewire.Result {
	rp := smtp.ReplyLocalDeferred

	for _, k := range idx {
		results[k].Outcome, results[k].Reason = queuewire.OutcomeDeferred, reasonLuaDeferred
		results[k].Code, results[k].Enhanced = rp.Code, rp.Enhanced.String()
	}

	return results
}

// luaExchanger runs outbound.connect before an exchanger's dial; a
// defer ends the search. A run that already had a session keeps its
// result prev.
func (a *run) luaExchanger(ctx context.Context, route Route, t target, port uint16, sessions int, prev smtp.Result, n int) (smtp.Result, bool) {
	if !a.luaConnect(ctx, route, luaEndpoint(t.host, net.TCPAddrFromAddrPort(netip.AddrPortFrom(t.addr, port)))) {
		return prev, false
	}

	if sessions > 0 {
		return prev, true
	}

	return luaDeferAll(n), true
}

// luaStopped reports a session an outbound plan stopped.
func luaStopped(res smtp.Result) bool {
	return slices.ContainsFunc(res.Recipients, func(r smtp.RecipientResult) bool { return r.Hooked })
}

// luaDeferAll is a client result that defers every recipient by an
// outbound plan, before any connection.
func luaDeferAll(n int) smtp.Result {
	res := smtp.Result{Recipients: make([]smtp.RecipientResult, n), Err: errLuaDeferred}
	for i := range res.Recipients {
		res.Recipients[i] = smtp.RecipientResult{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseGreeting, Reply: smtp.ReplyLocalDeferred, Local: true, Hooked: true}
	}

	return res
}

// luaConnect runs outbound.connect before a connection is opened; true
// defers the recipients to send.
func (a *run) luaConnect(ctx context.Context, route Route, endpoint map[string]any) bool {
	l := a.g.lua
	if !l.has("outbound.connect") {
		return false
	}

	deferred, _ := l.plan(ctx, "outbound.connect", a.luaIDs(), map[string]any{
		"route": luaRoute(a.l.Route, route), "binding": luaBinding(a.l.Route, route, a.localName(route)),
		"endpoint": endpoint, "reused": false,
	}, &a.lb)

	return deferred
}

// localName is the EHLO name of a route.
func (a *run) localName(route Route) string {
	if route.LocalName != "" {
		return route.LocalName
	}

	return a.g.local
}

// luaHooks builds the client hooks of the transaction stages: greeting,
// capabilities, mail_from, rcpt and before_data plan, reply notices
// (M4.4 WP-3). subIdx maps the envelope's recipients to lease positions.
func (a *run) luaHooks(ctx context.Context, route Route, conn net.Conn, host string, env smtp.Envelope, subIdx []int) smtp.Hooks {
	l := a.g.lua
	if l == nil {
		return smtp.Hooks{}
	}

	var (
		h        smtp.Hooks
		keywords []string
		secure   bool
	)

	endpoint, protocol, ids := luaEndpoint(host, conn.RemoteAddr()), luaProtocol(route), a.luaIDs()
	plan := func(stage string, fields map[string]any) error {
		if deferred, _ := l.plan(ctx, stage, ids, fields, &a.lb); deferred {
			return errLuaDeferred
		}

		return nil
	}

	if l.has("outbound.greeting") {
		h.Greeting = func(rp smtp.Reply) error {
			return plan("outbound.greeting", map[string]any{"endpoint": endpoint, "reply": luaReply(rp), "protocol": protocol})
		}
	}

	h.Hello = func(kw []string, tls bool) error {
		// The client calls it once, with the capabilities the
		// transaction uses (inside TLS after STARTTLS).
		keywords, secure = kw, tls

		if !l.has("outbound.capabilities") {
			return nil
		}

		return a.luaCapabilities(ctx, endpoint, protocol, kw, tls)
	}

	if l.has("outbound.auth") {
		h.BeforeAuth = func(mech string) error {
			return plan("outbound.auth", map[string]any{"endpoint": endpoint, "tls": map[string]any{"encrypted": secure}, "mechanism": mech, "reused": false})
		}
	}

	if l.has("outbound.mail_from") {
		h.BeforeMail = func(from smtp.Path, params []string) error {
			return plan("outbound.mail_from", map[string]any{
				"sender": luaMailbox(from), "mail_options": luaStrings(params), "route": luaRoute(a.l.Route, route),
				"protocol": protocol, "tls": map[string]any{"encrypted": secure},
			})
		}
	}

	if !a.hiddenLease() {
		a.luaRecipientHooks(&h, plan, route, protocol, env, subIdx, &keywords)
	}

	if l.has("outbound.reply") {
		h.Reply = func(command string, i int, final bool, rp smtp.Reply) {
			fields := map[string]any{"protocol": protocol, "command": command, "reply": luaReply(rp), "final": final}
			if i >= 0 && i < len(env.To) && !a.hiddenLease() {
				fields["recipient"] = luaMailbox(env.To[i])
			}

			l.notice("outbound.reply", ids, fields)
		}
	}

	return h
}

// luaRecipientHooks adds the rcpt and before_data plans.
func (a *run) luaRecipientHooks(h *smtp.Hooks, plan func(string, map[string]any) error, route Route, protocol string, env smtp.Envelope, subIdx []int, keywords *[]string) {
	l := a.g.lua

	if l.has("outbound.rcpt") {
		h.BeforeRcpt = func(_ int, to smtp.Path, params []string) error {
			return plan("outbound.rcpt", map[string]any{
				"recipient": luaMailbox(to), "recipient_domain": luahost.UTF8(to.Domain), "rcpt_options": luaStrings(params),
				"route": luaRoute(a.l.Route, route), "protocol": protocol,
			})
		}
	}

	if l.has("outbound.before_data") {
		// The copy as sent: delivery headers and signatures change the
		// envelope size.
		size := env.Size

		h.BeforeData = func(accepted []int) error {
			list := make([]any, len(accepted))
			for k, i := range accepted {
				list[k] = map[string]any{"id": strconv.Itoa(a.l.Recipients[subIdx[i]].Index), "address": luaMailbox(env.To[i])}
			}

			return plan("outbound.before_data", map[string]any{
				"recipients": list, "protocol": protocol, "message_bytes": size, "capabilities": luaStrings(*keywords),
			})
		}
	}
}

// luaCapabilities runs outbound.capabilities: a defer, or a required
// extension the peer does not offer, stops the transaction.
func (a *run) luaCapabilities(ctx context.Context, endpoint map[string]any, protocol string, kw []string, tls bool) error {
	deferred, require := a.g.lua.plan(ctx, "outbound.capabilities", a.luaIDs(), map[string]any{
		"endpoint": endpoint, "protocol": protocol, "capabilities": luaStrings(kw), "tls": map[string]any{"encrypted": tls},
	}, &a.lb)
	if deferred {
		return errLuaDeferred
	}

	for _, r := range require {
		if !slices.Contains(kw, r) {
			a.s.cfg.Log.Info("outbound plan deferred", "stage", "outbound.capabilities", "queue_id", a.l.QueueID, "reason", "required extension not offered", "extension", r)

			return errLuaDeferred
		}
	}

	return nil
}

// luaDelivery queues outbound.delivery once the attempt's outcomes are
// recorded.
func (a *run) luaDelivery(results []queuewire.Result, elapsed time.Duration) {
	route, ok := a.g.routes[a.l.Route]
	if !a.g.lua.has("outbound.delivery") || !ok {
		return
	}

	a.g.lua.notice("outbound.delivery", a.luaIDs(), map[string]any{
		"route": luaRoute(a.l.Route, route), "results": luaResults(results), "elapsed_ms": elapsed.Milliseconds(),
	})
}

// luaRoute runs an outbound.route binding for unbound recipient k
// (M4.4 WP-3b). It returns the selected route and whether the walk
// stops: on a select, and on a defer or failed call, which hold the
// recipient unbound for its next attempt. An observed binding never
// decides.
func (a *run) luaRoute(k int, name string) (string, bool) {
	l := a.g.lua

	var (
		bd luaapi.Binding
		ok bool
	)

	if l != nil && l.rt != nil {
		bd, ok = l.rt.Bindings[name]
	}

	if !ok {
		// Unreachable after the load checks; fail closed.
		a.sel.held[k] = reasonLuaDeferred

		return "", true
	}

	fields := a.luaRouteFields(k)

	if bd.Mode == "observe" {
		l.enqueue("outbound.route", bd, a.luaIDs(), fields, func(res luaapi.Result) {
			if res.Action != "continue" {
				l.log.Info("stage entry observed", "stage", "outbound.route", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "intended", res.Action, "reason", res.Reason)
			}
		})

		return "", false
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	res, err := l.call(ctx, bd, a.luaIDs(), fields, &a.lb)

	switch {
	case err != nil:
		l.log.Warn("stage entry failed", "stage", "outbound.route", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "error", err)

		if bd.OnError == "continue" {
			return "", false
		}
	case res.Action == "select":
		return res.RouteRef, true
	case res.Action != "defer":
		return "", false
	default:
		l.log.Info("outbound plan deferred", "stage", "outbound.route", "rule", bd.ID, "queue_id", a.l.QueueID, "reason", res.Reason)
	}

	a.sel.held[k] = reasonLuaDeferred

	return "", true
}

// luaRouteFields describes an unbound recipient for outbound.route.
func (a *run) luaRouteFields(k int) map[string]any {
	r := a.l.Recipients[k]
	route := a.g.routes[a.l.Route]

	f := map[string]any{
		"sender": luahost.UTF8(a.l.From), "recipient": luahost.UTF8(r.Address), "recipient_domain": luahost.UTF8(addrDomain(r.Address)),
		"route": luaRoute(a.l.Route, route), "binding": map[string]any{"bound": false}, "attempts": r.Attempts,
	}

	if r.Code != 0 {
		f["last_result"] = map[string]any{
			"recipient_id": strconv.Itoa(r.Index), "class": queuewire.OutcomeDeferred, "final": false,
			"reply": luaReply(smtp.Reply{Code: r.Code, Enhanced: parseEnhanced(r.Enhanced)}),
		}
	}

	return f
}

// luaResolve runs outbound.resolve over the candidates of an mx route
// (M4.4 WP-3b): a restrict keeps the named candidates in their order,
// so MX preference and family order stay; a defer, a failed call or a
// restrict naming none of them defers the recipients without a
// connection. DNS and security data are never substituted.
func (a *run) luaResolve(ctx context.Context, route Route, domain string, targets []target) ([]target, bool) {
	l := a.g.lua
	if !l.has("outbound.resolve") {
		return targets, false
	}

	candidates := make([]any, len(targets))
	ids := make(map[string]int, len(targets))

	for i, t := range targets {
		id := "c" + strconv.Itoa(i+1)
		ids[id] = i
		c := luaEndpoint(t.host, net.TCPAddrFromAddrPort(netip.AddrPortFrom(t.addr, a.s.cfg.MX.Port)))
		c["id"], c["preference"] = id, int64(t.pref)
		candidates[i] = c
	}

	status := "none"
	if len(targets) > 0 && targets[0].mxStatus != "" {
		status = targets[0].mxStatus
	}

	fields := map[string]any{
		"route": luaRoute(a.l.Route, route), "binding": luaBinding(a.l.Route, route, a.localName(route)),
		"recipient_domain": luahost.UTF8(domain), "candidates": candidates, "dns_status": status,
	}

	keep := make([]bool, len(targets))
	for i := range keep {
		keep[i] = true
	}

	for _, bd := range l.calls["outbound.resolve"] {
		if !a.luaRestrict(ctx, bd, fields, ids, keep) {
			return nil, true
		}
	}

	out := make([]target, 0, len(targets))
	for i, t := range targets {
		if keep[i] {
			out = append(out, t)
		}
	}

	return out, false
}

// luaRestrict runs one outbound.resolve binding and narrows keep; false
// defers. An observed binding never narrows.
func (a *run) luaRestrict(ctx context.Context, bd luaapi.Binding, fields map[string]any, ids map[string]int, keep []bool) bool {
	l := a.g.lua

	if bd.Mode == "observe" {
		l.enqueue("outbound.resolve", bd, a.luaIDs(), fields, func(res luaapi.Result) {
			if res.Action != "continue" {
				l.log.Info("stage entry observed", "stage", "outbound.resolve", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "intended", res.Action, "reason", res.Reason)
			}
		})

		return true
	}

	res, err := l.call(ctx, bd, a.luaIDs(), fields, &a.lb)

	switch {
	case err != nil:
		l.log.Warn("stage entry failed", "stage", "outbound.resolve", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "error", err)

		return bd.OnError == "continue"
	case res.Action == "defer":
		l.log.Info("outbound plan deferred", "stage", "outbound.resolve", "rule", bd.ID, "queue_id", a.l.QueueID, "reason", res.Reason)

		return false
	case res.Action != "restrict":
		return true
	}

	named := make([]bool, len(keep))

	for _, id := range res.Candidates {
		i, ok := ids[id]
		if !ok {
			// An ID this call did not offer breaks the contract.
			l.log.Warn("stage entry failed", "stage", "outbound.resolve", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "error", "unknown candidate id")

			return bd.OnError == "continue"
		}

		named[i] = true
	}

	left := false

	for i := range keep {
		keep[i] = keep[i] && named[i]
		left = left || keep[i]
	}

	if !left {
		l.log.Info("outbound plan deferred", "stage", "outbound.resolve", "rule", bd.ID, "queue_id", a.l.QueueID, "reason", res.Reason)
	}

	return left
}

// luaTLS runs outbound.tls before the connection is used (M4.4 WP-3b).
// A require_tls makes STARTTLS mandatory on top of the effective
// policy, never weaker: a route without TLS cannot encrypt, so its
// recipients defer. A defer or failed call stops the session; true is
// returned then.
func (a *run) luaTLS(ctx context.Context, ct *smtp.ClientTLS, conn net.Conn, host string) (*smtp.ClientTLS, bool) {
	l := a.g.lua
	if !l.has("outbound.tls") {
		return ct, false
	}

	fields := map[string]any{
		"endpoint": luaEndpoint(host, conn.RemoteAddr()), "tls": luaTLSPolicy(ct),
		"policy_sources": luaPolicySources(a.tlsFrom), "reused": false,
	}

	deferred, require := l.plan(ctx, "outbound.tls", a.luaIDs(), fields, &a.lb)
	if deferred {
		return nil, true
	}

	if !slices.Contains(require, "require_tls") {
		return ct, false
	}

	if ct == nil {
		l.log.Warn("outbound plan deferred", "stage", "outbound.tls", "queue_id", a.l.QueueID, "reason", "require_tls on a route without TLS")

		return nil, true
	}

	required := *ct
	required.Required = true

	return &required, false
}

// luaTLSPolicy describes the TLS the effective policy asks for before
// the connection is used: requirements "encrypt" and "verify".
func luaTLSPolicy(ct *smtp.ClientTLS) map[string]any {
	req := []any{}

	if ct != nil && ct.Required {
		req = append(req, "encrypt")

		if ct.Config != nil && (!ct.Config.InsecureSkipVerify || ct.Config.VerifyConnection != nil) {
			req = append(req, "verify")
		}
	}

	return map[string]any{"encrypted": false, "requirements": req}
}

// luaPolicySources names where the policy came from: the route, and for
// an exchanger DANE or MTA-STS when they set it.
func luaPolicySources(from []any) []any {
	if from == nil {
		return []any{"route"}
	}

	return from
}

// luaDSNTransmit runs dsn.transmit before a generated report is handed
// off, on each attempt (M4.4 WP-3c); true defers the report. An
// administrative alert is no DSN and carries no report link, so it never
// reaches the stage; the ordinary outbound stages run for the report
// as for any message.
func (a *run) luaDSNTransmit(ctx context.Context, route Route, env smtp.Envelope) bool {
	l := a.g.lua
	if a.l.Report == "" || !l.has("dsn.transmit") {
		return false
	}

	fields := map[string]any{
		"report_kind": a.l.ReportKind, "original_queue_id": a.l.Report, "route": luaRoute(a.l.Route, route),
		"recipient": luaMailbox(env.To[0]), "return_mode": a.l.ReportReturn, "tls": luaTLSPolicy(route.TLS),
	}

	// From a queue older than M4.4 WP-3c, or a report it generated:
	// unknown, never guessed, so a binding requiring it fails.
	if a.l.ReportKind == "" {
		fields["report_kind"] = nil
	}

	if a.l.ReportReturn == "" {
		fields["return_mode"] = nil
	}

	deferred, _ := l.plan(ctx, "dsn.transmit", a.luaIDs(), fields, &a.lb)

	return deferred
}
