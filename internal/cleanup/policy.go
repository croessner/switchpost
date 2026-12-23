package cleanup

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
)

// Policy is the local before_queue stage of an instance and its
// committed notices (ARCHITECTURE "Pre-queue cleanup", step 4, and
// "cleanup.committed"). A nil Policy streams every message straight to
// the queue.
type Policy struct {
	rules     []rule
	def       string
	lua       *luahost.Runtime
	committed []luaapi.Binding
	log       *slog.Logger
	notices   chan func()
	stop      chan struct{}
	done      sync.WaitGroup
	closeOnce sync.Once
}

// rule is one cleanup.before_queue_rules entry.
type rule struct {
	id, mode, action string
	when             config.CleanupCondition
	lua              *luaapi.Binding
	// check is a content map (cleanup.header_map_ref,
	// cleanup.mime_header_map_ref, cleanup.body_map_ref) and kind the
	// text it checks.
	check lookup.Map
	kind  textKind
}

// noticeQueue bounds the committed notices waiting for a worker; a full
// queue drops one with a warning.
const noticeQueue = 256

// NewPolicy compiles the instance's before_queue list and committed calls
// over the role's Lua runtime, which may be nil without bindings. It
// returns nil when the stage has nothing to do.
func NewPolicy(ic config.Instance, rt *luahost.Runtime, log *slog.Logger) *Policy {
	p := &Policy{def: ic.BeforeQueueDefault, lua: rt, log: log}
	if p.def == "" {
		p.def = "permit"
	}

	for i, r := range ic.BeforeQueueRules {
		c := rule{id: cmp.Or(r.ID, "before_queue/"+strconv.Itoa(i)), mode: cmp.Or(r.Mode, "enforce"), action: r.Action, when: r.When}

		c.check, c.kind = contentRule(ic, r)

		if r.LuaRef != "" {
			if rt == nil {
				// Validation makes this unreachable; a rule without its
				// runtime defers rather than passing.
				c.action = "defer"
			} else if b, ok := rt.Bindings[r.LuaRef]; ok {
				c.lua = &b
				c.mode = b.Mode
			} else {
				c.action = "defer"
			}
		}

		p.rules = append(p.rules, c)
	}

	for _, call := range ic.LuaCalls {
		if call.Stage != "cleanup.committed" || rt == nil {
			continue
		}

		if b, ok := rt.Bindings[call.BindingRef]; ok {
			p.committed = append(p.committed, b)
		}
	}

	if len(p.rules) == 0 && p.def == "permit" && len(p.committed) == 0 {
		return nil
	}

	if len(p.committed) > 0 {
		p.notices, p.stop = make(chan func(), noticeQueue), make(chan struct{})
		p.done.Go(p.notify)
	}

	return p
}

// stages reports whether the before_queue list runs. A Policy with
// committed notices only still stages, so the notice knows the message
// kind.
func (p *Policy) stages() bool {
	return p != nil && (len(p.rules) > 0 || p.def != "permit")
}

// Close stops the notice worker and the Lua runtime.
func (p *Policy) Close() {
	if p == nil {
		return
	}

	p.closeOnce.Do(func() {
		if p.stop != nil {
			close(p.stop)
			p.done.Wait()
		}

		p.lua.Close()
	})
}

// facts is what the before_queue stage may see of one message.
type facts struct {
	ids luahost.IDs
	// ownLimit: smtpd.before_queue ends the list, before the handoff
	// timeout does.
	ownLimit   bool
	sender     string
	recipients []string
	// at are the positions of recipients in receive's list.
	at          []int
	headers     []luahost.Field
	sectionOK   bool // the header section ends with an empty line
	size        int64
	ingress     string
	messageKind string
	// origin is external for receive's messages and system for the queue
	// manager's reports (ARCHITECTURE "Origin of reports").
	origin string
	// content is what the content rules found while the message was
	// staged; nil without such rules.
	content *contentFindings
	// redirect marks a redirect input (M6.1): no rule that can edit runs
	// on it, whatever generation admitted it, so the marker deliver
	// reads reaches the queue unchanged.
	redirect bool
	// limits and findings are the ctx fields of these names (M10.6).
	limits   map[string]int
	findings []cleanupwire.Finding
}

// outcome is the stage's decision: the action and the header section to
// seal when changes were granted.
type outcome struct {
	action  string // permit, reject or defer
	headers []luahost.Field
	edited  bool
	// removed names who removed the recipient at a position of receive's list
	// (M13.2).
	removed map[int]string
	// late: a call failed after the list bound shortened its deadline.
	late bool
}

// budget counts one message's Lua calls and time
// (lua.max_message_calls, lua.max_message_cpu).
type budget struct {
	calls int64
	spent time.Duration
	late  bool
}

var errBudget = errors.New("lua: message budget spent")

// lateMargin is how close to the list bound a failed call must end to
// count as running out of time.
const lateMargin = 50 * time.Millisecond

// decide runs the list in order: the first terminal result of an enforced
// rule wins, an observed rule only logs, edits accumulate; the default
// applies at the normal end of the list.
func (p *Policy) decide(ctx context.Context, f facts) (out outcome) {
	out = outcome{action: p.def, headers: f.headers}

	var b budget

	defer func() { out.late = b.late }()

	for i := range p.rules {
		r := &p.rules[i]
		if !r.matches(f) {
			continue
		}

		action := r.action

		if r.check != nil {
			action = p.contentAction(i, r, f.content)
		}

		if r.lua != nil {
			var changed edit

			action, changed = p.callRule(ctx, r, f, out.headers, &b)
			if changed.headers != nil {
				out.headers, out.edited = changed.headers, true
			}

			f = out.remove(f, changed.gone, "lua:"+r.id)
		}

		switch {
		case action == "continue":
			continue
		case r.mode == "observe":
			p.log.Info("cleanup rule observed", "stage", "before_queue", "rule", r.id, "index", i, "intended", action)

			continue
		}

		p.log.Info("cleanup rule", "stage", "before_queue", "rule", r.id, "index", i, "result", action)

		out.action = action

		return out
	}

	return out
}

// edit is what one rule changed: the section, or nil, and the positions of
// removed recipients in the list the rule saw.
type edit struct {
	headers []luahost.Field
	gone    map[int]bool
}

// remove takes recipients out of what later rules see.
func (o *outcome) remove(f facts, gone map[int]bool, by string) facts {
	if len(gone) == 0 {
		return f
	}

	if o.removed == nil {
		o.removed = map[int]string{}
	}

	var (
		rcpts []string
		at    []int
	)

	for i, r := range f.recipients {
		if gone[i] {
			o.removed[f.at[i]] = by

			continue
		}

		rcpts, at = append(rcpts, r), append(at, f.at[i])
	}

	f.recipients, f.at = rcpts, at

	return f
}

// removals splits the recipient removals from a result's changes. The ID is
// "r" and the position in ctx.recipients, from 1; one recipient at least
// stays, since nothing was refused yet that a report could name.
func removals(changes []luaapi.Change, n int) ([]luaapi.Change, map[int]bool, error) {
	var (
		header []luaapi.Change
		gone   map[int]bool
	)

	for _, c := range changes {
		if c.Op != "remove_recipient" {
			header = append(header, c)

			continue
		}

		i, err := strconv.Atoi(strings.TrimPrefix(c.ID, "r"))
		if err != nil || c.ID != "r"+strconv.Itoa(i) || i < 1 || i > n || gone[i-1] {
			return nil, nil, errors.New("lua: unknown recipient")
		}

		if gone == nil {
			gone = map[int]bool{}
		}

		gone[i-1] = true
	}

	if len(gone) > 0 && len(gone) == n {
		return nil, nil, errors.New("lua: no recipient left")
	}

	return header, gone, nil
}

// callRule calls one Lua rule on the section as changed so far; it
// returns the action and what the rule changed.
func (p *Policy) callRule(ctx context.Context, r *rule, f facts, current []luahost.Field, b *budget) (string, edit) {
	res, err := p.call(ctx, *r.lua, f, current, b)
	if err != nil {
		p.log.Warn("stage entry failed", "stage", "before_queue", "rule", r.id, "kind", "lua", "error", err)

		if r.mode == "observe" {
			return "continue", edit{}
		}

		return onError(*r.lua), edit{}
	}

	switch res.Action {
	case "reject", "defer":
		action, _ := luareg.ReplyAction(r.lua.Stage, res.Action, res.ReplyKey)

		return action, edit{}
	case "edit":
		if r.mode == "observe" {
			return "continue", edit{}
		}

		header, gone, err := removals(res.Changes, len(f.recipients))
		if err != nil {
			p.log.Warn("stage entry failed", "stage", "before_queue", "rule", r.id, "kind", "lua", "error", err)

			return onError(*r.lua), edit{}
		}

		if len(header) == 0 {
			return "continue", edit{gone: gone}
		}

		if !f.sectionOK {
			p.log.Warn("stage entry failed", "stage", "before_queue", "rule", r.id, "kind", "lua", "error", "no header section to change")

			return onError(*r.lua), edit{}
		}

		changed, err := luahost.Apply(r.lua.HeaderNames, current, header)
		if err != nil {
			p.log.Warn("stage entry failed", "stage", "before_queue", "rule", r.id, "kind", "lua", "error", err)

			return onError(*r.lua), edit{}
		}

		return "continue", edit{headers: changed, gone: gone}
	default:
		return res.Action, edit{}
	}
}

// call runs a binding with the granted fields of f; a required field the
// stage cannot provide fails the call.
func (p *Policy) call(ctx context.Context, bd luaapi.Binding, f facts, current []luahost.Field, b *budget) (luaapi.Result, error) {
	in := map[string]any{}

	if err := f.fill(in, bd, current); err != nil {
		return luaapi.Result{}, err
	}

	meta := p.lua.Meta(ctx, bd, "", bd.Mode == "observe")
	f.ids.Mark(meta)
	in["meta"] = meta

	observed := bd.Mode == "observe"
	if !observed && (b.calls >= p.lua.MaxCalls || (p.lua.MaxTime > 0 && b.spent >= p.lua.MaxTime)) {
		return luaapi.Result{}, errBudget
	}

	// A deadline below the binding's own comes from the list bound. A
	// failure means the list ran out of time only when the call lasted
	// to that deadline (the worker may report its own timeout slightly
	// early); a script error before it keeps its error policy, so an
	// observed binding never changes the mail flow. Only the handoff
	// timeout refuses for an observed call too: receive waits no longer.
	dl, ok := ctx.Deadline()
	bounded := ok && time.Until(dl) < time.Duration(bd.Timeout)*time.Millisecond

	raw, spent, err := p.lua.Call(ctx, bd, in)
	b.late = b.late || err != nil && bounded && time.Until(dl) < lateMargin && (!observed || !f.ownLimit)

	if !observed {
		b.calls++
		b.spent += spent
	}

	if err != nil {
		return luaapi.Result{}, err
	}

	return luaapi.Check(bd, raw)
}

// fill puts the binding's granted fields into its input.
func (f facts) fill(in map[string]any, bd luaapi.Binding, current []luahost.Field) error {
	for _, k := range bd.Read {
		if v := f.field(k, current); v != nil {
			in[k] = luahost.Granted(bd, k, v)
		}
	}

	for _, k := range bd.Required {
		if _, ok := in[k]; !ok {
			return errors.New("lua: required field unavailable: " + k)
		}
	}

	return nil
}

// field is one ctx field of the before_queue stage, or nil.
func (f facts) field(k string, current []luahost.Field) any {
	switch k {
	case "sender":
		return luahost.UTF8(f.sender)
	case "recipients":
		list := make([]any, len(f.recipients))
		for i, r := range f.recipients {
			list[i] = map[string]any{"id": "r" + strconv.Itoa(i+1), "address": luahost.UTF8(r)}
		}

		return list
	case "headers":
		if !f.sectionOK {
			return nil
		}

		return luahost.Snapshot(current)
	case "message_bytes":
		return f.size
	case "ingress":
		if f.ingress == "" {
			return nil
		}

		return f.ingress
	case "origin":
		return f.origin
	case "message_kind":
		return f.messageKind
	case "limits":
		if f.limits == nil {
			return nil
		}

		out := make(map[string]any, len(f.limits))
		for k, v := range f.limits {
			out[k] = int64(v)
		}

		return out
	case "findings":
		return cleanupwire.FindingList(f.findings)
	default:
		return nil
	}
}

// matches reports whether the condition holds for f: a message from
// receive is external, a report from the queue manager system (M3.5
// WP-2).
func (r *rule) matches(f facts) bool {
	w := r.when

	if f.redirect && (r.lua != nil || r.check != nil) {
		return false
	}

	return (len(w.Origins) == 0 || slices.Contains(w.Origins, f.origin)) &&
		(len(w.MessageKinds) == 0 || slices.Contains(w.MessageKinds, f.messageKind)) &&
		(len(w.Ingress) == 0 || slices.Contains(w.Ingress, f.ingress))
}

// committedNotice queues the cleanup.committed calls of a released
// message; they never change the result and never hold up the reply.
func (p *Policy) committedNotice(ids luahost.IDs, origin, kind string, recipients int, at time.Time) {
	if p == nil || len(p.committed) == 0 {
		return
	}

	in := map[string]any{"origin": origin, "message_kind": kind, "recipient_count": int64(recipients), "commit_time": at.UTC().Format(time.RFC3339)}

	for _, b := range p.committed {
		job := func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(b.Timeout)*time.Millisecond+time.Second)
			defer cancel()

			meta := p.lua.Meta(ctx, b, "", true)
			ids.Mark(meta)

			call := map[string]any{"meta": meta}

			for _, k := range b.Read {
				if v, ok := in[k]; ok {
					call[k] = v
				}
			}

			raw, _, err := p.lua.Call(ctx, b, call)
			if err == nil {
				_, err = luaapi.Check(b, raw)
			}

			if err != nil {
				p.log.Warn("stage entry failed", "stage", "committed", "rule", b.ID, "kind", "lua", "error", err)

				return
			}

			p.log.Info("stage entry observed", "stage", "committed", "rule", b.ID, "kind", "lua", "queue_id", ids.Queue)
		}

		select {
		case p.notices <- job:
		default:
			p.log.Warn("observation call dropped", "stage", "committed", "rule", b.ID, "kind", "lua")
		}
	}
}

func (p *Policy) notify() {
	for {
		select {
		case <-p.stop:
			// Notices queued before the stop still run: a reload closes a
			// generation right after its last message published. The drain as a whole is bounded, so a
			// slow runtime cannot stall the release path.
			p.drain(time.Now().Add(noticeDrain))

			return
		case job := <-p.notices:
			job()
		}
	}
}

// noticeDrain bounds the time a closing policy spends on queued notices.
const noticeDrain = 2 * time.Second

// drain runs queued notices until none is left or the deadline passed;
// the rest are dropped with one warning.
func (p *Policy) drain(deadline time.Time) {
	for {
		select {
		case job := <-p.notices:
			if time.Now().After(deadline) {
				p.log.Warn("committed notices dropped at close", "count", len(p.notices)+1)

				return
			}

			job()
		default:
			return
		}
	}
}

// splitHeader splits a header section into fields; folded lines stay with
// their field. ok is false when no empty line ends the section, unless
// whole says b is the entire content and it consists of complete field
// lines (a message without a body).
func splitHeader(b []byte, whole bool) (fields []luahost.Field, end int, ok bool) {
	for pos := 0; pos < len(b); {
		nl := bytes.IndexByte(b[pos:], '\n')
		if nl < 0 {
			return fields, len(b), false
		}

		line := b[pos : pos+nl+1]

		switch {
		case len(bytes.TrimRight(line, "\r\n")) == 0:
			return fields, pos, true
		case (line[0] == ' ' || line[0] == '\t') && len(fields) > 0:
			last := &fields[len(fields)-1]
			last.Raw = append(last.Raw, line...)
		default:
			name, _, found := bytes.Cut(line, []byte(":"))
			if !found {
				return fields, pos, false
			}

			fields = append(fields, luahost.Field{Name: string(bytes.TrimSpace(name)), Raw: slices.Clone(line)})
		}

		pos += nl + 1
	}

	// A message of complete field lines without a body is a header
	// section that ends with the content (RFC 5322 §3.5: the body is
	// optional); an added field goes at its end.
	return fields, len(b), whole && len(fields) > 0
}

// messageKind classifies a message by its first Content-Type field.
func messageKind(fields []luahost.Field) string {
	for _, h := range fields {
		if strings.EqualFold(h.Name, "Content-Type") {
			_, v, _ := strings.Cut(string(h.Raw), ":")

			return luahost.ReportKind(v)
		}
	}

	return "message"
}

// onError is the result of an enforced binding that failed.
func onError(b luaapi.Binding) string {
	if b.OnError == "continue" {
		return "continue"
	}

	return "defer"
}

// contentRule compiles the content map of a rule and the text it checks;
// nil for a rule without one.
func contentRule(ic config.Instance, r config.CleanupRule) (lookup.Map, textKind) {
	for _, cm := range []struct {
		ref  string
		kind textKind
	}{{r.HeaderMapRef, textHeader}, {r.MIMEHeaderMapRef, textMIME}, {r.BodyMapRef, textBody}} {
		if cm.ref != "" {
			return contentMap(ic.Maps[cm.ref]), cm.kind
		}
	}

	return nil, 0
}

// contentMap compiles a content map; validation compiled its patterns,
// so a failure leaves a map that defers every message.
func contentMap(m config.LookupMap) lookup.Map {
	ps := make([]lookup.Pattern, len(m.Patterns))
	for i, p := range m.Patterns {
		ps[i] = lookup.Pattern(p)
	}

	re, err := lookup.NewRegexp(ps)
	if err != nil {
		return failedMap{}
	}

	return re
}

type failedMap struct{}

func (failedMap) Lookup(context.Context, string) lookup.Result {
	return lookup.Result{Kind: lookup.Unavailable, Detail: "map unavailable"}
}

// contentFindings are the content rules' results for one message: per
// rule the first REJECT or DEFER and whether an INFO matched, and per
// kind of text whether the scan saw it whole.
type contentFindings struct {
	action     []string
	info       []bool
	incomplete [textBody + 1]bool
}

// contentAction is the action of content rule i once the list reaches
// it: its REJECT or DEFER, reject when the scan could not see the text
// it checks whole (ARCHITECTURE "Bounded parsing"), else continue after
// logging an INFO match. A rule without its scan result defers.
func (p *Policy) contentAction(i int, r *rule, cf *contentFindings) string {
	if cf == nil || i >= len(cf.action) {
		return "defer"
	}

	if cf.info[i] {
		p.log.Info("content rule matched", "rule", r.id, "action", "info")
	}

	switch {
	case cf.action[i] != "":
		return cf.action[i]
	case cf.incomplete[r.kind]:
		p.log.Warn("content rule could not inspect the whole message", "rule", r.id)

		return "reject"
	}

	return "continue"
}

// contentChecker returns the text callback of a staging scan for the
// content rules, and the findings it fills; nil without such rules.
// Logging waits for the list, which knows whether a rule applies.
func (p *Policy) contentChecker() (func(textKind, string), *contentFindings) {
	if p == nil || !slices.ContainsFunc(p.rules, func(r rule) bool { return r.check != nil }) {
		return nil, nil
	}

	cf := &contentFindings{action: make([]string, len(p.rules)), info: make([]bool, len(p.rules))}

	return func(kind textKind, text string) {
		for i, r := range p.rules {
			if r.check == nil || r.kind != kind || cf.action[i] != "" {
				continue
			}

			cf.action[i], cf.info[i] = p.contentLookup(r, text, cf.info[i])
		}
	}, cf
}

// contentLookup searches one text in a rule's map: the action it sets
// (reject, defer or empty) and whether an INFO matched so far. A failed
// lookup or a value without a known action defers.
func (p *Policy) contentLookup(r rule, text string, info bool) (string, bool) {
	res := r.check.Lookup(context.Background(), text)

	switch res.Kind {
	case lookup.Hit:
	case lookup.Miss:
		return "", info
	default:
		p.log.Warn("content rule failed", "rule", r.id, "kind", res.Kind.String())

		return "defer", info
	}

	action, _, ok := config.MIMEHeaderAction(res.List[0])

	switch {
	case !ok:
		p.log.Warn("content rule gave an unknown action", "rule", r.id)

		return "defer", info
	case action == "REJECT":
		return "reject", info
	case action == "DEFER":
		return "defer", info
	}

	return "", info || action == "INFO"
}
