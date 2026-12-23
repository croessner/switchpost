package deliver

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// Reasons of outcomes a scanner decided at an outbound stage (M3.3 WP-7).
const (
	reasonHookDeferred  = "hook.deferred"
	reasonHookFailed    = "hook.failed"
	reasonHookDiscarded = "hook.discarded"
	reasonHookSkipped   = "hook.skipped" // queue.ReasonHookSkipped
)

// Statuses of draft-03 Table 2.
const (
	statusAccepted  = "accepted"
	statusDeferred  = "deferred"
	statusFailed    = "failed"
	statusDelivered = "delivered"
	statusDiscarded = "discarded"
)

// hookRcpt is the outbound hook view of one leased recipient, aligned
// with the lease's recipients.
type hookRcpt struct {
	status   string
	by       string         // decidedBy
	response map[string]any // nil: none
	next     string         // nextAttemptAt set by a scanner, RFC 3339 UTC
	dsnAt    string         // nextDsnAt set by a scanner, RFC 3339 UTC
	decided  bool           // a scanner changed status, response or schedule
	skipped  bool           // a tempfail scanner prevented the attempt (§7.3)
	excluded bool           // not shown at delivery: an uncertain handoff
	hidden   bool           // an automatic copy: never shown, sent as without hooks
	// routes are the route names scanners chose at route, by
	// registration name (M3.4 WP-9a).
	routes map[string]string
	// overrides are the properties chosen beside them (M14.3).
	overrides map[string]string
	// tried reports an attempt that reached for the next hop, evidence what
	// identified it.
	tried    bool
	evidence string
}

func (h *hookRcpt) open() bool { return h.status == statusAccepted || h.status == statusDeferred }

// sent reports a recipient the transaction carries: open, and neither
// decided by a scanner nor skipped. A recipient a scanner deferred is
// never sent in this attempt (ARCHITECTURE "Scope of precedence").
func (h *hookRcpt) sent() bool { return h.open() && !h.decided && !h.skipped }

// hookState builds the initial views: accepted before the first attempt,
// deferred after one, with the last reply.
func (a *run) hookState() []hookRcpt {
	out := make([]hookRcpt, len(a.l.Recipients))

	for k, r := range a.l.Recipients {
		out[k] = hookRcpt{status: statusAccepted, by: "mta", hidden: r.Hidden}
		// A report stays accepted at the dsn stage, its only one: the
		// scanner sees it before each attempt and may only discard it
		// (§6.5 Table 5).
		if r.Attempts > 0 && a.l.Report == "" {
			out[k].status = statusDeferred
		}

		// An accepted report shows no earlier reply.
		if r.Code != 0 && a.l.Report == "" {
			out[k].response = response(r.Code, r.Enhanced)
		}
	}

	return out
}

func response(code int, enhanced string) map[string]any {
	var e any
	if enhanced != "" {
		e = enhanced
	}

	// Never peer text in a hook request: the reply code says what is
	// needed (POLICY "Trust and scope").
	return map[string]any{"code": json.Number(strconv.Itoa(code)), "enhancedCode": e, "message": ""}
}

// stageHooks runs one outbound stage over the members (lease positions)
// through every registration in order (§2.4). At route and delivery each
// recipient takes the first subscription of a registration whose filter
// matches it alone; at transmit the transaction is matched as a whole
// (§4.1).
func (a *run) stageHooks(ctx context.Context, stage string, members []int) {
	for _, reg := range a.g.hooks {
		live := a.members(stage, members)
		if len(live) == 0 {
			return // §2.5: nothing left for the chain
		}

		groups := map[int][]int{}

		var order []int

		if stage == hooks.StageTransmit || stage == hooks.StageDSN {
			if idx := a.firstSub(reg, stage, live); idx >= 0 {
				groups[idx], order = live, []int{idx}
			}
		} else {
			for _, k := range live {
				idx := a.firstSub(reg, stage, []int{k})
				if idx < 0 {
					continue
				}

				if groups[idx] == nil {
					order = append(order, idx)
				}

				groups[idx] = append(groups[idx], k)
			}
		}

		slices.Sort(order)

		for _, idx := range order {
			a.invoke(ctx, reg, idx, stage, groups[idx])
		}

		if stage == hooks.StageRoute {
			a.ranRoute(reg.Name)
		}
	}
}

// members are the recipients a stage still covers: open ones at route,
// the ones still in the transaction at transmit, at delivery all but
// skipped and uncertain ones.
func (a *run) members(stage string, members []int) []int {
	var out []int

	for _, k := range members {
		h := &a.hk[k]

		switch {
		case h.skipped, h.excluded, h.hidden:
		case stage == hooks.StageDelivery,
			stage == hooks.StageRoute && h.open(),
			stage == hooks.StageDSN && h.open(),
			stage == hooks.StageTransmit && h.sent():
			out = append(out, k)
		}
	}

	return out
}

func (a *run) firstSub(reg *hookhost.Reg, stage string, ks []int) int {
	unread := a.unread[reg.Name] != nil

	f := hooks.Facts{HaveEnvelope: true, From: a.l.From}
	if !unread {
		f.Message = a.msg
	}

	for _, k := range ks {
		f.To = append(f.To, a.l.Recipients[k].Address)
	}

	for i, s := range reg.Subs {
		if !slices.Contains(s.Stages, stage) {
			continue
		}

		// Whether a filter on an unread message applies is unknown: its
		// scanner fails (invoke) rather than being passed by.
		if unread && s.Filter.NeedsMessage() || s.Filter.Match(f) {
			return i
		}
	}

	return -1
}

// invoke calls one subscription with its recipients and applies a valid
// result; a failure follows the subscription's onFailure (§7.3).
func (a *run) invoke(ctx context.Context, reg *hookhost.Reg, idx int, stage string, ks []int) {
	state := a.state(stage, ks)
	inv := hooks.Invocation{Sub: idx, State: state, Context: a.l.QueueID, RequestID: rand.Text()}

	if a.msg != nil && a.unread[reg.Name] == nil {
		reg.Subs[idx].PutMessage(state, a.msg)
		inv.Size = a.msg.Size()
	}

	var (
		patch hooks.Patch
		sub   hooks.Subscription
		err   error
		orig  = hooks.Clone(state)
		id    = inv.RequestID
	)

	if err = a.unreadFor(reg, idx); err == nil {
		patch, sub, err = reg.Client.Invoke(ctx, inv)
	}

	if err == nil {
		var (
			res     any
			choices map[int]routeChoice
		)

		res, err = sub.Check(stage, orig, patch, hooks.Limits{})
		if err == nil {
			choices, err = a.routeChoices(ks, &sub, patch, orig, res)
		}

		if err == nil {
			err = keepable(res)
		}

		if err == nil {
			err = a.changeCopy(reg, orig, res)
		}

		reg.Client.Checked(err)

		if err == nil {
			hooks.MarkDecided(orig, res, reg.Label)
			a.choose(reg.Name, choices)
			a.apply(stage, reg.Label, ks, orig, res)
			a.keep(orig, res)

			return
		}
	}

	cause := hooks.CauseUnavailable

	var he *hooks.Error

	switch {
	case errors.As(err, &he):
		cause = he.Cause
	case errors.Is(err, hooks.ErrInvalid):
		cause = hooks.CauseInvalidPatch
	}

	tempfail := reg.Subs[idx].OnFailure == "tempfail" && stage != hooks.StageDelivery

	a.s.cfg.Log.Warn("outbound hook failed", "stage", stage, "registration", reg.Label, "queue_id", a.l.QueueID,
		"request_id", id, "cause", cause, "tempfail", tempfail)

	if !tempfail {
		return // continue; at delivery the outcomes are final
	}

	for _, k := range ks {
		if a.hk[k].open() {
			a.hk[k].skipped = true
		}
	}
}

// unreadFor is why a subscription cannot be shown the message it needs.
func (a *run) unreadFor(reg *hookhost.Reg, idx int) error {
	if s := &reg.Subs[idx]; s.NeedsContent() || s.Filter.NeedsMessage() {
		return a.unread[reg.Name]
	}

	return nil
}

// state is the request of one invocation: the queue, the envelope with the
// invocation's recipients and what scanners kept with the message (§§5.4, 5.7,
// 5.8).
func (a *run) state(stage string, ks []int) map[string]any {
	to := make([]any, 0, len(ks))
	for _, k := range ks {
		to = append(to, a.recipientView(stage, k))
	}

	queueView := map[string]any{"id": a.l.QueueID, "expiresAt": a.expiresAt()}
	if stage == hooks.StageDSN {
		// queue names the reported original message, whose lifetime
		// deliver does not know; the report's own ID stays the request
		// context (MTA-Hooks-Context) and the log's queue_id.
		queueView = map[string]any{"id": a.l.Report, "expiresAt": nil}
	}

	return map[string]any{
		"stage": stage, "timestamp": time.Now().UTC().Format(time.RFC3339), "timeoutMs": json.Number("0"),
		"queue": queueView, "traceId": orNull(a.traceID), "ext": hooks.Clone(a.ext),
		"envelope": map[string]any{"from": map[string]any{"address": orNull(a.l.From), "parameters": a.mailParameters()}, "to": to},
	}
}

// overrideShown are the properties recipient k is bound to, or that an earlier
// scanner chose.
func (a *run) overrideShown(k int) queuewire.RouteOverride {
	s := a.l.Override
	if a.sel != nil && a.sel.override[k] != "" {
		s = a.sel.override[k]
	}

	o, _ := queuewire.DecodeRouteOverride(s)

	return o
}

func (a *run) recipientView(stage string, k int) map[string]any {
	r, h := a.l.Recipients[k], a.hk[k]

	var resp any
	if h.response != nil {
		resp = hooks.Clone(h.response)
	}

	next, dsnAt := orNull(h.next), orNull(h.dsnAt)
	if next == nil && stage != hooks.StageDelivery {
		next = utcDate(r.Due) // this attempt
	}

	if dsnAt == nil {
		dsnAt = utcDate(r.DelayAt)
	}

	params := map[string]any{}
	if r.Notify != "" {
		params["NOTIFY"] = r.Notify
	}

	if r.ORCPT != "" {
		params["ORCPT"] = r.ORCPT
	}

	return map[string]any{
		"address": r.Address, "parameters": params, "status": h.status, "decidedBy": h.by,
		"response": resp, "originalRecipient": orNull(r.Original), "attempts": json.Number(strconv.FormatInt(r.Attempts, 10)),
		"nextAttemptAt": next, "nextDsnAt": dsnAt, "route": routeView(a.routeName(k), a.overrideShown(k)), "lastAttempt": a.lastAttempt(stage, k),
	}
}

// expiresAt is when the last leased recipient's lifetime ends; unknown
// while one is held (ARCHITECTURE "Outbound MTA Hooks").
func (a *run) expiresAt() any {
	var last time.Time

	for _, r := range a.l.Recipients {
		if r.Hidden {
			continue // never shown, so it does not shift the value
		}

		if r.Expires.IsZero() {
			return nil
		}

		if r.Expires.After(last) {
			last = r.Expires
		}
	}

	return last.UTC().Format(time.RFC3339)
}

// apply takes the changed recipients of a valid result. Every change is
// logged with the registration and the recipient (§6.5).
func (a *run) apply(stage, label string, ks []int, orig, res any) {
	ot, _ := hooks.Get(orig, hooks.Pointer{"envelope", "to"})
	nt, _ := hooks.Get(res, hooks.Pointer{"envelope", "to"})
	olds, _ := ot.([]any)
	news, _ := nt.([]any)

	for i, k := range ks {
		// A route name is a choice of route selection (routeChoices),
		// not a decision on the recipient.
		if i >= len(news) || hooks.Equal(withoutRoute(olds[i]), withoutRoute(news[i])) {
			continue
		}

		n, _ := news[i].(map[string]any)
		h := &a.hk[k]
		before := h.status

		// A new delay notice time alone is no decision on the delivery:
		// the attempt goes on and the time joins whatever deferral
		// results.
		if t, ok := n["nextDsnAt"].(string); ok {
			h.dsnAt = t
		}

		if hooks.Equal(without(olds[i], "route", "nextDsnAt"), without(news[i], "route", "nextDsnAt")) {
			a.s.cfg.Log.Info("outbound hook rescheduled delay notice", "stage", stage, "registration", label, "queue_id", a.l.QueueID,
				"recipient", a.logAddress(k), "next_dsn_at", h.dsnAt)

			continue
		}

		h.status, _ = n["status"].(string)
		h.response, _ = n["response"].(map[string]any)
		h.next, _ = n["nextAttemptAt"].(string)
		h.by, h.decided = label, true

		a.s.cfg.Log.Info("outbound hook changed recipient", "stage", stage, "registration", label, "queue_id", a.l.QueueID,
			"recipient", a.logAddress(k), "status_before", before, "status", h.status, "next_dsn_at", h.dsnAt)
	}
}

// fromResults sets the views after the transaction for the delivery
// stage: an uncertain handoff is not shown, since no scanner may make it
// more restrictive (ARCHITECTURE "Control suppression").
func (a *run) fromResults(results []queuewire.Result) {
	for k, r := range results {
		h := &a.hk[k]
		h.tried, h.evidence = h.sent() || h.hidden, r.Evidence

		if h.skipped || h.decided {
			continue
		}

		switch r.Outcome {
		case queuewire.OutcomeDelivered, queuewire.OutcomeRelayed:
			h.status = statusDelivered
		case queuewire.OutcomeFailed:
			h.status = statusFailed
		case queuewire.OutcomeDeferred:
			h.status = statusDeferred
		default:
			h.excluded = true
		}

		h.response = nil
		if r.Code != 0 {
			h.response = response(r.Code, r.Enhanced)
		}
	}
}

// hookEvidence names the registration that decided a recipient.
func hookEvidence(by string) string {
	e := "hook=" + strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' || r == '=' {
			return '?'
		}

		return r
	}, by)

	return e[:min(len(e), 200)]
}

// hookResults turns the views into the report: a skipped recipient is a
// deferral that the queue does not count as an attempt; a scanner's
// decision replaces the transaction's result.
func (a *run) hookResults(results []queuewire.Result) []queuewire.Result {
	for k := range results {
		h := a.hk[k]
		idx := a.l.Recipients[k].Index

		switch {
		case h.skipped:
			results[k] = queuewire.Result{Recipient: idx, Outcome: queuewire.OutcomeDeferred, Reason: reasonHookSkipped}
		case !h.decided:
		case h.status == statusDiscarded:
			// Who discards an accepted message stays on record.
			results[k] = queuewire.Result{Recipient: idx, Outcome: queuewire.OutcomeDiscarded, Reason: reasonHookDiscarded, Evidence: hookEvidence(h.by)}
		case h.status == statusFailed:
			results[k] = decided(idx, queuewire.OutcomeFailed, reasonHookFailed, h.response, 550, "5.7.1")
		case h.status == statusDeferred:
			results[k] = decided(idx, queuewire.OutcomeDeferred, reasonHookDeferred, h.response, 451, "4.7.1")

			if t, err := time.Parse(time.RFC3339Nano, h.next); err == nil {
				results[k].NotBefore = t
			}

		}

		// A scanner's delay notice time joins any deferral, its own or
		// the attempt's (M3.5 WP-7a).
		if t, err := time.Parse(time.RFC3339Nano, h.dsnAt); err == nil && results[k].Outcome == queuewire.OutcomeDeferred {
			results[k].DelayAt = t
		}
	}

	return results
}

// decided is a scanner's outcome with its response, or a default reply
// when the response is missing or of another class: a status change that
// keeps the last attempt's 4xx reply must not fail with it.
func decided(idx int, outcome, reason string, resp map[string]any, code int, enhanced string) queuewire.Result {
	r := queuewire.Result{Recipient: idx, Outcome: outcome, Reason: reason, Code: code, Enhanced: enhanced}

	n, ok := resp["code"].(json.Number)
	if !ok {
		return r
	}

	c, err := strconv.Atoi(n.String())
	if err != nil || c/100 != code/100 {
		return r
	}

	r.Code, r.Enhanced = c, ""
	if e, ok := resp["enhancedCode"].(string); ok {
		r.Enhanced = e
	}

	return r
}

// transmit runs the transmit stage for the transaction and returns the
// positions still sent: a status change keeps the recipient out of this
// and later attempts, a tempfail failure skips the transaction (§§6.7,
// 7.3).
func (a *run) transmit(ctx context.Context, sendIdx []int) []int {
	if _, waits := a.copyStage(); a.l.Report == "" && !waits {
		a.stageHooks(ctx, hooks.StageTransmit, sendIdx) // a report passes dsn only
	}

	return a.stillSent(sendIdx)
}

// stillSent keeps the positions no scanner took out of the transaction.
func (a *run) stillSent(sendIdx []int) []int {
	keep := sendIdx[:0:0]

	for _, k := range sendIdx {
		if a.hk[k].sent() {
			keep = append(keep, k)
		}
	}

	return keep
}

// withoutRoute is a recipient view without its route member and the
// decidedBy that MarkDecided adds for a route change alone.
func withoutRoute(rcpt any) any { return without(rcpt, "route") }

// without returns a recipient view without the named members and
// decidedBy.
func without(rcpt any, keys ...string) any {
	m, ok := rcpt.(map[string]any)
	if !ok {
		return rcpt
	}

	c := make(map[string]any, len(m))
	for k, v := range m {
		if k != "decidedBy" && !slices.Contains(keys, k) {
			c[k] = v
		}
	}

	return c
}

// logAddress is recipient k as a diagnostic names it: on a return lease
// the local part is srsmail's return token, which never reaches a log
// (M6.1).
func (a *run) logAddress(k int) string {
	addr := a.l.Recipients[k].Address
	if r, ok := a.g.routes[a.l.Route]; a.l.SRSMode == "return" || (ok && r.SRSMail != nil && r.SRSMail.Return) {
		return "(return address)@" + addr[strings.LastIndexByte(addr, '@')+1:]
	}

	return addr
}
