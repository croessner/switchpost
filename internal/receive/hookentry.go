package receive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/mailobj"
	"github.com/croessner/switchpost/smtp"
)

// hookReg is a compiled inbound registration of a generation.
type hookReg struct {
	*hookhost.Reg

	data bool // a subscription for the data stage
}

// hookLimits are what SwitchPost carries out for a subscription at an inbound
// stage; other actions make a patch invalid. A scanner quarantines or
// discards only where a grant names the action (M13.1): an /action grant
// without values does not. Discarding at rcpt would drop one recipient's
// reporting obligation.
func hookLimits(sub hooks.Subscription, orig any) hooks.Limits {
	l := hooks.Limits{Actions: map[string]bool{hooks.ActionAccept: true, hooks.ActionReject: true, hooks.ActionDisconnect: true}}

	for _, a := range []string{hooks.ActionQuarantine, hooks.ActionDiscard} {
		l.Actions[a] = slices.ContainsFunc(sub.Grants, func(g hooks.Grant) bool {
			return len(g.Path) == 1 && g.Path[0] == "action" && slices.Contains(g.Values, a)
		})
	}

	// An action that stands may stay.
	if a, ok := hooks.Get2(orig, "action").(string); ok {
		l.Actions[a] = true
	}

	return l
}

// openHooks builds the registrations of an instance.
func openHooks(_ string, ic config.Instance, tlsProfiles map[string]config.TLSProfile) (map[string]*hookReg, []func(), error) {
	out := map[string]*hookReg{}

	var closers []func()

	fail := func(name string, err error) (map[string]*hookReg, []func(), error) {
		for _, c := range closers {
			c()
		}

		return nil, nil, fmt.Errorf("hooks registration %s: %w", name, err)
	}

	for name, h := range ic.HookRegistrations {
		if !inbound(h) {
			continue // deliver registers the outbound stages
		}

		hr, err := hookhost.Open(ic.Hostname, name, h, tlsProfiles)
		if err != nil {
			return fail(name, err)
		}

		r := &hookReg{Reg: hr, data: hr.Subscribes(hooks.StageData)}
		out[name] = r

		closers = append(closers, r.Close)
	}

	return out, closers, nil
}

// inbound reports a registration for inbound stages; configuration keeps
// inbound and outbound stages in separate registrations.
func inbound(h config.HookRegistration) bool {
	for _, s := range h.Subscriptions {
		for _, st := range s.Stages {
			if hooks.Inbound(st) {
				return true
			}
		}
	}

	return false
}

func containsStage(stages []string, s string) bool {
	for _, x := range stages {
		if x == s {
			return true
		}
	}

	return false
}

// hookStage maps a SwitchPost stage list to its MTA Hooks stage.
func hookStage(stage string) string {
	switch stage {
	case "connect":
		return hooks.StageConnect
	case "helo":
		return hooks.StageEHLO
	case "mail_from":
		return hooks.StageMail
	case "rcpt":
		return hooks.StageRcpt
	case "end_of_message":
		return hooks.StageData
	}

	return ""
}

// hookSession is what a session keeps for its hook entries: extension
// data (§5.8) and the recipients of the transaction with their outcome
// (§5.4).
type hookSession struct {
	sessionExt map[string]any // written before MAIL
	txnExt     map[string]any // copied from sessionExt at MAIL; nil before
	traceID    string         // the message's, once a scanner set it
	rcpts      []any          // Recipient objects of the RCPT commands so far
	decider    string         // label of a hook that decided the current RCPT
	conn       hookConn
	counters   hookCounters
	cert       *hookCert
	proxy      hookProxy
	adm        *admission
	rules      *rules
	reversed   netip.Addr // the client reverse is about
	reverse    reverse
	reply      smtp.Reply        // the reply a scanner chose for the command under way
	caps       smtp.Capabilities // what the scanners left of the hello's offer; nil all of it
}

// hookConn are the connection facts a Session object carries.
type hookConn struct {
	clientPort uint16
	server     netip.AddrPort
	started    time.Time
}

// reset ends a transaction.
func (h *hookSession) reset() {
	if h != nil {
		h.txnExt, h.rcpts, h.decider, h.traceID = nil, nil, "", ""
	}
}

// ext returns the extension data a stage reads and writes.
func (h *hookSession) ext(stage string) map[string]any {
	if stage == hooks.StageConnect || stage == hooks.StageEHLO {
		if h.sessionExt == nil {
			h.sessionExt = map[string]any{}
		}

		return h.sessionExt
	}

	if h.txnExt == nil {
		h.txnExt, _ = hooks.Clone(h.sessionExt).(map[string]any)
		if h.txnExt == nil {
			h.txnExt = map[string]any{}
		}
	}

	return h.txnExt
}

func (h *hookSession) setExt(stage string, ext map[string]any) {
	if stage == hooks.StageConnect || stage == hooks.StageEHLO {
		h.sessionExt = ext

		return
	}

	h.txnExt = ext
}

// recordRcpt notes the outcome of an RCPT command for later requests: the
// reply the client got and what the recipient expands to.
func (h *hookSession) recordRcpt(to smtp.RcptTo, rp smtp.Reply, dropped bool, expansion []string) {
	if h == nil {
		return
	}

	status := "accepted"

	switch {
	case rp.Code >= 500:
		status = "failed"
	case rp.Code >= 400:
		status = "deferred"
	case dropped:
		status = "discarded"
	}

	by := "mta"
	if h.decider != "" {
		by = h.decider
	}

	h.decider = ""

	r := map[string]any{
		"address": strings.Trim(to.Path.String(), "<>"), "parameters": esmtpParameters(to.Params), "status": status, "decidedBy": by, "response": hookReply(rp), "expansion": nil,
	}

	if expansion != nil {
		list := make([]any, len(expansion))
		for i, a := range expansion {
			list[i] = a
		}

		r["expansion"] = list
	}

	h.rcpts = append(h.rcpts, r)
}

// kept is what the queue keeps with the message (queuewire.HookData).
func (h *hookSession) kept() string {
	if h == nil {
		return ""
	}

	s, _ := encodeHookData(orNull(h.traceID), h.txnExt) // checked as it was written

	return s
}

// encodeHookData checks what a result leaves against what the queue can keep.
func encodeHookData(trace, ext any) (string, error) {
	d := queuewire.HookData{Ext: map[string]json.RawMessage{}}

	if trace != nil {
		id, ok := trace.(string)
		if !ok || id == "" {
			return "", errors.New("traceId is no string")
		}

		d.TraceID = id
	}

	m, _ := ext.(map[string]any)
	for k, v := range m {
		if v == nil {
			continue
		}

		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}

		d.Ext[k] = b
	}

	return d.Encode()
}

// capabilities is the offer of the hello under way, as the scanners before left
// it: keywords with their parameters or null (draft-03 §5.10).
func (h *hookSession) capabilities(f stageFacts) map[string]any {
	caps := h.caps
	if caps == nil && f.offers != nil {
		caps = f.offers()
	}

	out := map[string]any{}

	for k, v := range caps {
		if out[k] = v; v == "" {
			out[k] = nil
		}
	}

	return out
}

// withhold keeps what a valid result left; the server neither announces nor
// serves the rest.
func (h *hookSession) withhold(caps map[string]any) {
	h.caps = smtp.Capabilities{}

	for k, v := range caps {
		h.caps[k], _ = v.(string)
	}
}

// hookEntry is an smtpd.mta_hook_ref list entry. Extension data and
// header changes are session state, so it runs inline even when
// observed; an observed entry drops its changes.
type hookEntry struct{ r *hookReg }

func (h *hookEntry) kind() string       { return "mta_hook" }
func (h *hookEntry) ref() string        { return h.r.Name }
func (h *hookEntry) needsContent() bool { return h.r.data }
func (h *hookEntry) inline() bool       { return true }

// hookExt is the entry for smtpd.mta_hook_ref, or nil.
func hookExt(ref string, lk *lookups) *extEntry {
	if ref == "" {
		return nil
	}

	return lk.sim.entry("hook", ref, true, &extEntry{ext: &hookEntry{r: lk.hooks[ref]}})
}

// errHookFailed is a scanner failure under onFailure tempfail; the entry
// maps it to defer (§7.3).
var errHookFailed = errors.New("mta hook failed")

func (h *hookEntry) call(ctx context.Context, req extRequest) (extResult, error) {
	hs := req.facts.hooks
	stage := hookStage(req.stage)

	if hs == nil || stage == "" {
		return extResult{}, errors.New("mta hook: no session")
	}

	facts := h.facts(req, hs)

	m, release, err := h.message(ctx, stage, req)
	if release != nil {
		defer release()
	}

	facts.Message = m

	idx, err := h.subscription(stage, facts, err)

	switch {
	case idx < 0:
		return extResult{action: "continue"}, nil
	case err != nil:
		return h.failed(stage, req, idx, "content", err)
	}

	state, orig, err := h.state(ctx, stage, req, hs, &h.r.Subs[idx], m)
	if errors.Is(err, errHeaderTooLarge) {
		// The client chose the size: refusing it keeps a sender from
		// skipping a continue scanner.
		return extResult{action: "reject"}, nil
	} else if err != nil {
		return h.failed(stage, req, idx, "content", err)
	}

	id := rand.Text()

	patch, sub, err := h.r.Client.Invoke(ctx, hooks.Invocation{Sub: idx, State: state, Size: messageSize(stage, req), Context: req.facts.sid, RequestID: id})
	if err != nil {
		return h.failed(stage, req, idx, "", err)
	}

	res, err := sub.Check(stage, orig, patch, hookLimits(sub, orig))
	h.r.Client.Checked(err)

	if err != nil {
		// §6.2: an invalid patch is logged with its request identifier.
		return h.failed(stage, req, idx, hooks.CauseInvalidPatch+" (request "+id+")", err)
	}

	hooks.MarkDecided(orig, res, h.r.Label)

	root, _ := res.(map[string]any)
	action, _ := root["action"].(string)

	if !req.observe {
		if err := h.apply(ctx, sub, stage, req, hs, m, orig, root); err != nil {
			return h.failed(stage, req, idx, hooks.CauseInvalidPatch, err)
		}

		h.wholeMessage(&sub, stage, orig, action, req.facts.prepend)
	}

	if own, ok := scannerReply(stage, action, root["response"]); ok && !req.observe {
		hs.reply = own
	}

	return extResult{action: hookAction(stage, action, root["response"])}, nil
}

// connections counts the client's open connections, null when SwitchPost does
// not count it.
func (h *hookSession) connections(f stageFacts) any {
	if h.adm == nil || !f.client.IsValid() {
		return nil
	}

	if n := h.adm.active(f.client.String()); n > 0 {
		return jsonInt(n)
	}

	return nil
}

func orNull(s string) any {
	if s == "" {
		return nil
	}

	return s
}

// subscription is the first one for the stage whose filter matches (§4.1), or
// -1. Confirmed subscriptions keep the stages and filters requested. unread is
// why the message could not be read: it fails a subscription that needs it, and
// one whose filter looks into it, since whether that applies is unknown. A
// message too large to look into never slips past a scanner that must see it.
func (h *hookEntry) subscription(stage string, facts hooks.Facts, unread error) (int, error) {
	for i := range h.r.Subs {
		s := &h.r.Subs[i]

		switch {
		case !containsStage(s.Stages, stage):
		case unread != nil && s.Filter.NeedsMessage():
			return i, unread
		case s.Filter.Match(facts) && s.NeedsContent():
			return i, unread
		case s.Filter.Match(facts):
			return i, nil
		}
	}

	return -1, nil
}

// wholeMessage records a quarantine or discard. At rcpt they wait for the
// command: they count only once this RCPT is accepted. A scanner that moved the
// action away from a quarantine ends the hold: a stricter action of its own
// chain, or with relax a hold of anyone (§6.3). Without relax the operator's
// own hold stays, and a message to be held and discarded is held.
func (h *hookEntry) wholeMessage(sub *hooks.Subscription, stage string, orig any, action string, p *prependSet) {
	source := "hook:" + h.r.Name

	if was := hooks.Get2(orig, "action"); was == hooks.ActionQuarantine && action != hooks.ActionQuarantine && stage != hooks.StageRcpt {
		if label, _ := p.holder(); label != "mta" || sub.Relaxes("action") {
			p.lift()
		}
	}

	switch {
	case action == hooks.ActionQuarantine && stage == hooks.StageRcpt:
		p.stage([]string{holdMark + source + "\x00" + labelMark + h.r.Label})
	case action == hooks.ActionQuarantine:
		p.holdFor(source, h.r.Label)
	case action == hooks.ActionDiscard && stage == hooks.StageRcpt:
		p.stage([]string{dropMark + source})
	case action == hooks.ActionDiscard:
		p.discardMessage(source)
	}
}

// failed applies the subscription's onFailure (§7.3) and logs a fixed
// cause, never scanner text.
func (h *hookEntry) failed(stage string, req extRequest, idx int, cause string, err error) (extResult, error) {
	var he *hooks.Error
	if errors.As(err, &he) {
		cause = he.Cause
	}

	if cause == "" {
		cause = hooks.CauseUnavailable
	}

	if h.r.Subs[idx].OnFailure == "continue" {
		return extResult{}, fmt.Errorf("%w: mta hook %s: %s", errContinue, h.r.Name, cause)
	}

	if !req.observe {
		req.facts.hooks.reply = failureReply(stage)
	}

	return extResult{}, fmt.Errorf("%w: %s: %s", errHookFailed, h.r.Name, cause)
}

// hookAction maps the resulting action and the class of its response to
// a stage result; SwitchPost sends its own reply for the result. A reject with a 4xx response defers; at connect a reject
// is always permanent (§6.4).
func hookAction(stage, action string, response any) string {
	switch action {
	case hooks.ActionReject:
		r, _ := response.(map[string]any)
		if n, ok := r["code"].(json.Number); ok && strings.HasPrefix(n.String(), "4") && stage != hooks.StageConnect {
			return "defer"
		}

		return "reject"
	case hooks.ActionDisconnect:
		return "disconnect"
	default:
		return "continue"
	}
}

// apply carries out the effects of a valid result: extension data, the
// decider of an RCPT, header changes at data, and the reply delay.
func (h *hookEntry) apply(ctx context.Context, sub hooks.Subscription, stage string, req extRequest, hs *hookSession, m *mailobj.Message, orig any, root map[string]any) error {
	// The data changes are checked first: an invalid result leaves no
	// extension data behind.
	if _, err := encodeHookData(root["traceId"], root["ext"]); err != nil {
		return err
	}

	if err := h.applyMessage(stage, req, m, orig, root, mayDiscard(sub)); err != nil {
		return err
	}

	if id, ok := root["traceId"].(string); ok {
		hs.traceID = id
	}

	if ext, ok := root["ext"].(map[string]any); ok {
		hs.setExt(stage, ext)
	}

	if caps, ok := root["capabilities"].(map[string]any); ok && !hooks.Equal(hooks.Get2(orig, "capabilities"), caps) {
		hs.withhold(caps)
	}

	if stage == hooks.StageRcpt && hooks.Get2(orig, "decidedBy") != root["decidedBy"] {
		hs.decider = h.r.Label
	}

	r, _ := root["response"].(map[string]any)
	if n, ok := r["delayMs"].(json.Number); ok {
		if ms, err := strconv.ParseUint(n.String(), 10, 32); err == nil && ms > 0 {
			t := time.NewTimer(time.Duration(ms) * time.Millisecond)
			defer t.Stop()

			select {
			case <-t.C:
			case <-ctx.Done():
			}
		}
	}

	return nil
}

// applyData stages the header and envelope changes of a valid data
// result; an envelope it cannot carry out makes the result invalid.
func (h *hookEntry) applyData(req extRequest, m *mailobj.Message, orig any, root map[string]any, discard bool) error {
	envelope, _, err := h.envelopeChange(req, orig, root, discard)
	if err != nil {
		return err
	}

	if msg, ok := root["message"].(map[string]any); m != nil {
		if err := h.editMessage(req, m, orig, root); err != nil {
			return err
		}
	} else if ok && !hooks.Equal(hooks.Get2(orig, "message"), msg) {
		if err := h.editHeaders(req, msg); err != nil {
			return err
		}
	}

	h.stageEnvelope(req, envelope)

	return nil
}

// applyMessage stages what a result changes in the transaction.
func (h *hookEntry) applyMessage(stage string, req extRequest, m *mailobj.Message, orig any, root map[string]any, discard bool) error {
	switch stage {
	case hooks.StageMail, hooks.StageRcpt:
		return h.applyCommand(req, orig, root, discard)
	case hooks.StageData:
		return h.applyData(req, m, orig, root, discard)
	}

	return nil
}

// envelopeChange reads the envelope changes of a result and checks them against
// the envelope the scanner saw.
func (h *hookEntry) envelopeChange(req extRequest, orig any, root map[string]any, discard bool) ([]luaapi.Change, string, error) {
	v := envelopeView(req.facts)

	envelope, pending, err := hookEnvelope(hooks.Get2(orig, "envelope"), root["envelope"], v, len(req.facts.hooks.rcpts), discard)
	if err != nil || len(envelope) == 0 && pending == "" {
		return nil, "", err
	}

	if req.facts.milters == nil {
		return nil, "", errors.New("no session")
	}

	_, err = v.apply(envelope)

	return envelope, pending, err
}

func (h *hookEntry) stageEnvelope(req extRequest, envelope []luaapi.Change) {
	if len(envelope) > 0 {
		req.facts.milters.edits = append(req.facts.milters.edits, milterEdits{filter: "hook " + h.r.Name, envelope: envelope, decider: h.r.Label, silent: true})
	}
}

// applyCommand stages the envelope changes of a result at mail or rcpt; like
// those at data they are resolved again at the end of the message.
func (h *hookEntry) applyCommand(req extRequest, orig any, root map[string]any, discard bool) error {
	envelope, pending, err := h.envelopeChange(req, orig, root, discard)
	if err != nil {
		return err
	}

	h.stageEnvelope(req, envelope)

	if pending != "" {
		req.facts.prepend.stage([]string{mapMark + "hook " + h.r.Name + "\x00" + h.r.Label + "\x00" + pending})
	}

	return nil
}

// facts are what the subscription filters see: the envelope with the changes of
// earlier scanners, as the state shows it.
func (h *hookEntry) facts(req extRequest, hs *hookSession) hooks.Facts {
	f := req.facts

	x := hooks.Facts{
		HaveEnvelope: f.inMail, From: f.sender, ClientIP: f.client, ServerPort: hs.conn.server.Port(),
		TLS: f.tlsVersion != "", Authenticated: f.account != "", AuthLogin: f.account,
	}

	if f.inMail {
		v := envelopeView(f)
		if v.senderChanged {
			x.From = v.sender
		}

		for _, r := range hookRecipients(hs.rcpts, v) {
			if m, _ := r.(map[string]any); m["status"] == "accepted" {
				x.To = append(x.To, fmt.Sprint(m["address"]))
			}
		}

		if _, addr, ok := f.prepend.mapped(); ok {
			x.To = append(x.To, addr)
		} else if req.rcpt != "" {
			x.To = append(x.To, req.rcpt)
		}
	}

	return x
}

// defaultResponse is the reply SwitchPost sends for an accepted command.
func defaultResponse(stage, hostname string) map[string]any {
	code, enh, msg := "250", "2.0.0", "OK"

	switch stage {
	case hooks.StageConnect:
		code, enh, msg = "220", "", hostname+" ESMTP"
	case hooks.StageEHLO:
		enh, msg = "", hostname
	case hooks.StageMail:
		enh = "2.1.0"
	case hooks.StageRcpt:
		enh = "2.1.5"
	}

	r := map[string]any{"code": json.Number(code), "message": msg, "delayMs": nil, "enhancedCode": nil}
	if enh != "" {
		r["enhancedCode"] = enh
	}

	return r
}

// state builds the hook state of a stage (§5.2): every property
// SwitchPost provides; the client sends only what the subscription
// covers. orig is a copy to validate the patch against.
func (h *hookEntry) state(ctx context.Context, stage string, req extRequest, hs *hookSession, sub *hooks.Subscription, m *mailobj.Message) (map[string]any, any, error) {
	f := req.facts

	st := map[string]any{
		"stage": stage, "action": hooks.ActionAccept, "decidedBy": "mta",
		"timestamp": time.Now().UTC().Format(time.RFC3339), "timeoutMs": json.Number("0"),
		"traceId": orNull(hs.traceID), "response": defaultResponse(stage, f.hostname),
		"session": h.session(ctx, stage, f, hs, sub), "ext": hooks.Clone(hs.ext(stage)),
	}

	if sub.Reads("senderAuth") {
		st["senderAuth"] = map[string]any{
			"iprev": orNull(hs.clientReverse(ctx, hs.rules, f.client).iprev), "spfHelo": nil, "spfMailFrom": nil, "dkim": nil, "dkim2": nil, "dmarc": nil,
		}
	}

	if f.qid != "" && stage == hooks.StageData {
		st["queue"] = map[string]any{"id": f.qid, "expiresAt": nil}
	}

	// A quarantine is kept for the later stages of the transaction (§6.4).
	if label, held := f.prepend.holder(); held && f.inMail {
		st["action"], st["decidedBy"] = hooks.ActionQuarantine, label
	}

	if stage == hooks.StageEHLO && sub.Reads("capabilities") {
		st["capabilities"] = hs.capabilities(f)
	}

	if f.inMail && stage != hooks.StageConnect && stage != hooks.StageEHLO {
		st["envelope"] = hookEnvelopeOf(stage, req, hs)
	}

	if err := h.describe(st, stage, req, sub, m); err != nil {
		return nil, nil, err
	}

	return st, hooks.Clone(st), nil
}

// describe adds the message at data: whole, or its header fields and size
// where nothing else is asked for.
func (h *hookEntry) describe(st map[string]any, stage string, req extRequest, sub *hooks.Subscription, m *mailobj.Message) error {
	if m != nil {
		sub.PutMessage(st, m)
	} else if stage == hooks.StageData && req.content != nil {
		fields, _, err := currentFields(req.content, req.size, req.facts.edits())
		if err != nil {
			return err
		}

		list := make([]any, 0, len(fields))
		for _, fl := range fields {
			list = append(list, map[string]any{"name": fl.name, "value": fl.rawValue()})
		}

		st["message"] = map[string]any{"headers": list, "size": json.Number(strconv.FormatInt(req.size, 10))}
	}

	return nil
}

// hookEnvelopeOf is the envelope a stage from mail on shows (§5.4).
func hookEnvelopeOf(stage string, req extRequest, hs *hookSession) map[string]any {
	f := req.facts

	// The changes of earlier entries show (M3.4 WP-9c).
	v := envelopeView(f)

	from := orNull(f.sender)
	if v.senderChanged {
		from = v.sender
	}

	to := hookRecipients(hs.rcpts, v)

	if stage == hooks.StageRcpt {
		pending := map[string]any{"address": req.rcpt, "parameters": esmtpParameters(f.rcptParams), "status": "pending", "decidedBy": "mta", "response": nil, "expansion": nil}
		if label, addr, ok := f.prepend.mapped(); ok {
			pending["originalRecipient"], pending["address"], pending["decidedBy"] = req.rcpt, addr, label
		}

		to = append(to, pending)
	}

	return map[string]any{"from": map[string]any{"address": from, "parameters": esmtpParameters(f.mailParams)}, "to": to}
}

func (h *hookEntry) session(ctx context.Context, stage string, f stageFacts, hs *hookSession, sub *hooks.Subscription) map[string]any {
	ptr := orNull(f.clientName)
	if ptr == nil && wantsReverse(sub) && hs.rules != nil {
		ptr = orNull(hs.clientReverse(ctx, hs.rules, f.client).name)
	}

	var helo any
	if f.helo != "" {
		helo = f.helo
	}

	s := map[string]any{
		"id": f.sid, "startedAt": hs.conn.started.UTC().Format(time.RFC3339),
		"client": map[string]any{"ip": addrString(f), "port": json.Number(strconv.Itoa(int(hs.conn.clientPort))), "ptr": ptr, "ehlo": helo,
			"asn": nil, "country": nil, "activeConnections": hs.connections(f), "proxy": hs.proxy.object(f.peer)},
		"tls": nil, "auth": nil, "counters": hs.counters.object(stage), "server": nil,
	}

	if hs.conn.server.IsValid() {
		s["server"] = map[string]any{"name": f.hostname, "ip": hs.conn.server.Addr().Unmap().String(), "port": json.Number(strconv.Itoa(int(hs.conn.server.Port())))}
	}

	if f.tlsVersion != "" {
		s["tls"] = map[string]any{"version": strings.Replace(f.tlsVersion, "TLS ", "TLSv", 1), "cipher": f.tlsCipher, "peerCertificate": hs.cert.object(), "policy": nil, "failure": nil}
	}

	if f.account != "" {
		var method any
		if f.mech != "" {
			method = f.mech
		}

		s["auth"] = map[string]any{"login": f.account, "method": method}
	}

	return s
}

// messageSize is the size of the message a stage describes, else 0.
func messageSize(stage string, req extRequest) int64 {
	if stage != hooks.StageData {
		return 0
	}

	return req.size
}

// message reads the message with the changes of earlier entries, where a
// subscription for the stage looks into its content. release frees its memory.
func (h *hookEntry) message(ctx context.Context, stage string, req extRequest) (*mailobj.Message, func(), error) {
	if stage != hooks.StageData || req.content == nil || !slices.ContainsFunc(h.r.Subs, func(s hooks.Subscription) bool {
		return containsStage(s.Stages, stage) && s.NeedsContent()
	}) {
		return nil, nil, nil
	}

	release, err := h.r.Reserve(ctx, req.size)
	if err != nil {
		return nil, nil, err
	}

	raw, err := pendingMessage(req.content, req.size, req.facts.edits())
	if err != nil {
		release()

		return nil, nil, err
	}

	return mailobj.Parse(raw), release, nil
}

// editMessage records a changed message as an edit; what the scanner left
// alone keeps its octets (§5.5).
func (h *hookEntry) editMessage(req extRequest, m *mailobj.Message, orig any, root map[string]any) error {
	raw, err := hooks.Changed(m, orig, root)
	if err != nil || bytes.Equal(raw, m.Raw()) {
		return err
	}

	d := req.facts.milters
	if d == nil {
		return errors.New("no session")
	}

	if limit := d.s.maxMessage; limit > 0 && int64(len(raw)) > limit {
		return errors.New("changed message above the size limit")
	}

	fields, bodyAt, err := parseHeader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}

	e := milterEdits{filter: "hook " + h.r.Name, header: fields, replace: true}
	if _, old, _ := parseHeader(bytes.NewReader(m.Raw()), m.Size()); !bytes.Equal(raw[bodyAt:], m.Raw()[old:]) {
		e.body = raw[bodyAt:]
	}

	d.edits = append(d.edits, e)

	return nil
}

// editHeaders records the resulting header section as an edit; the
// stage applies it with the Milter changes once it permits. Fields the
// scanner left as they were keep their octets (§5.5).
func (h *hookEntry) editHeaders(req extRequest, msg map[string]any) error {
	d := req.facts.milters
	if d == nil {
		return errors.New("no session")
	}

	before, _, err := currentFields(req.content, req.size, d.edits)
	if err != nil {
		return err
	}

	list, _ := msg["headers"].([]any)
	used := make([]bool, len(before))
	out := make([]headerField, 0, len(list))

	for _, e := range list {
		m, _ := e.(map[string]any)
		name, _ := m["name"].(string)
		value, _ := m["value"].(string)

		field := headerField{name: name, raw: []byte(name + ":" + value + "\r\n")}

		for i, b := range before {
			if !used[i] && b.name == name && b.rawValue() == value {
				used[i], field = true, b

				break
			}
		}

		out = append(out, field)
	}

	d.edits = append(d.edits, milterEdits{filter: "hook " + h.r.Name, header: out, replace: true})

	return nil
}

// rawValue is the field value as received, after the colon and before
// the last line end, folding kept (RFC 8621 §4.1.2.1 Raw).
func (h headerField) rawValue() string {
	v := h.raw[bytes.IndexByte(h.raw, ':')+1:]

	return string(bytes.TrimSuffix(v, []byte("\r\n")))
}

// edits are the session's pending content changes, or nil.
func (f stageFacts) edits() []milterEdits {
	if f.milters == nil {
		return nil
	}

	return f.milters.edits
}
