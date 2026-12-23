package receive

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
)

// luaUse is the Lua budget a message has spent, from the connection or
// the last MAIL on (lua.max_message_calls, lua.max_message_cpu). The
// per-recipient RCPT calls and the once-per-message stages have separate
// buckets, so many recipients never leave the end of the message without
// budget. Time is the workers' execution time, not
// the wait for a worker, and bounds their CPU time from above. Observed
// bindings are not charged.
type luaUse struct {
	mu    sync.Mutex
	calls [4]int64
	spent [4]time.Duration
}

// luaBucket is the budget bucket of a stage: RCPT calls, body chunk
// calls or the others. Body chunks have their own bucket, so a long
// message cannot spend the end-of-message budget (M4.4 WP-3c).
func luaBucket(stage string) int {
	switch stage {
	case "inbound.rcpt", "inbound.relay":
		return 1
	case "inbound.body_chunk":
		return 2
	default:
		return 0
	}
}

// errLuaBudget is a message whose Lua budget is spent; the error policy
// applies.
var errLuaBudget = errors.New("lua: message budget spent")

// admit charges one call, or refuses it once the bucket is spent.
func (u *luaUse) admit(bucket int, maxCalls int64, maxTime time.Duration) error {
	if u == nil {
		return nil
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	if u.calls[bucket] >= maxCalls || u.spent[bucket] >= maxTime {
		return errLuaBudget
	}

	u.calls[bucket]++

	return nil
}

func (u *luaUse) charge(bucket int, d time.Duration) {
	if u == nil {
		return
	}

	u.mu.Lock()
	u.spent[bucket] += d
	u.mu.Unlock()
}

type luaEntry struct {
	rt *luahost.Runtime
	b  luaapi.Binding
}

func (e *luaEntry) kind() string       { return "lua" }
func (e *luaEntry) ref() string        { return e.b.ID }
func (e *luaEntry) needsContent() bool { return e.b.Stage == "inbound.end_of_message" }
func (e *luaEntry) inline() bool {
	// Content never goes to the observation queue.
	return e.needsContent() || e.b.Stage == "inbound.body_chunk"
}

// luaExt is the entry for smtpd.lua_ref, or nil. The binding's mode and
// error policy decide, not the rule's.
func luaExt(ref string, lk *lookups) (*extEntry, string) {
	if ref != "" && lk.sim != nil {
		return lk.sim.luaEntry(ref)
	}

	if ref == "" || lk.lua == nil {
		return nil, ""
	}

	b := lk.lua.Bindings[ref]
	onError := "defer"

	if b.OnError == "continue" {
		onError = "continue"
	}

	return &extEntry{ext: &luaEntry{rt: lk.lua, b: b}, onError: onError}, b.Mode
}

// errLuaRequired is a required field the stage cannot provide; the
// error policy applies (ARCHITECTURE "Common fields and types").
var errLuaRequired = errors.New("lua: required field unavailable")

func (e *luaEntry) call(ctx context.Context, req extRequest) (extResult, error) {
	in, headers, err := e.input(ctx, req)
	if err != nil {
		return extResult{}, err
	}

	use, bucket := req.facts.lua, luaBucket(e.b.Stage)

	switch {
	case e.b.Mode == "observe" && bucket == 2:
		// Observed body chunks spend a bucket of their own, so a long
		// message cannot make unbounded calls on the session and observation never spends what an enforced
		// scanner needs.
		bucket = 3
	case e.b.Mode == "observe":
		use = nil
	}

	if err := use.admit(bucket, e.rt.MaxCalls, e.rt.MaxTime); err != nil {
		return extResult{}, err
	}

	raw, spent, err := e.rt.Call(ctx, e.b, in)

	use.charge(bucket, spent)

	if err != nil {
		return extResult{}, err
	}

	res, err := luaapi.Check(e.b, raw)
	if err != nil {
		return extResult{}, err
	}

	if row, _ := luareg.Lookup(e.b.Stage); row.Native {
		return extResult{action: res.Action}, nil // without a reply key
	}

	switch res.Action {
	case "reject", "defer":
		action, _ := luareg.ReplyAction(e.b.Stage, res.Action, res.ReplyKey)

		return extResult{action: action}, nil
	case "edit":
		if req.observe {
			return extResult{action: "continue"}, nil
		}

		if err := e.edit(req, headers, res.Changes); err != nil {
			return extResult{}, err
		}

		return extResult{action: "continue"}, nil
	case "restrict":
		return extResult{action: "restrict", mechanisms: res.Mechanisms}, nil
	default:
		return extResult{action: res.Action}, nil
	}
}

// input builds ctx with the granted fields only; a field the stage does
// not know is absent, and a required absent field fails the call.
func (e *luaEntry) input(ctx context.Context, req extRequest) (map[string]any, []headerField, error) {
	f := req.facts
	in := map[string]any{}

	var headers []headerField

	for _, k := range e.b.Read {
		v, fields, err := luaField(k, req)
		if err != nil {
			return nil, nil, err
		}

		if fields != nil {
			headers = fields
		}

		if v != nil {
			in[k] = luahost.Granted(e.b, k, v)
		}
	}

	for _, k := range e.b.Required {
		if _, ok := in[k]; !ok {
			return nil, nil, fmt.Errorf("%w: %s", errLuaRequired, k)
		}
	}

	in["meta"] = e.rt.Meta(ctx, e.b, f.sid, req.observe)

	return in, headers, nil
}

// luaField is one ctx field (ARCHITECTURE "Common fields and types"), or
// nil when unknown; headers also returns the fields it was built from.
func luaField(k string, req extRequest) (any, []headerField, error) {
	switch k {
	case "recipient", "recipient_domain", "recipients", "message_bytes", "headers", "sender", "accepted_count", "auth",
		"destination", "mail_options", "rcpt_options", "header_bytes", "header_count", "mechanisms", "reset_reason", "close_reason", "chunk", "offset", "service_id", "message_kind":
		return luaTransactionField(k, req)
	default:
		return luaSessionField(k, req.facts), nil, nil
	}
}

// luaSessionField is a field of the connection or its limits and findings
// (M10.6); an unknown one is absent, so a required one fails.
func luaSessionField(k string, f stageFacts) any {
	switch k {
	case "listener":
		return f.listener
	case "peer":
		if p := f.peerAddr(); p.IsValid() {
			return map[string]any{"ip": p.String(), "source": "socket"}
		}

		return nil
	case "client":
		return luaClient(f)
	case "tls":
		if f.tlsVersion == "" {
			return nil
		}

		out := map[string]any{"version": f.tlsVersion, "cipher": f.tlsCipher, "encrypted": true, "client_cert_verified": f.certVerified}
		if f.partner != "" {
			out["partner_id"] = f.partner
		}

		return out
	case "helo_name":
		return luahost.UTF8(f.helo)
	case "helo_kind":
		return heloKind(f.helo)
	case "ingress":
		return nonEmpty(f.ingress)
	case "origin":
		// Only a core-generated report is system; every message receive
		// takes is external, also through an internal hub
		// (ARCHITECTURE "Origin of reports").
		return "external"
	case "findings":
		return cleanupwire.FindingList(f.findings())
	case "limits":
		return luaLimitMap(f.limits)
	default:
		return nil
	}
}

// luaClient is the client's address and who vouches for it.
func luaClient(f stageFacts) any {
	if !f.client.IsValid() {
		return nil
	}

	prov := "socket"

	switch {
	case f.delegated:
		prov = "xclient"
	case f.proxied:
		prov = "proxy"
	}

	out := map[string]any{"ip": f.client.String(), "source": prov}
	if f.hooks != nil && f.hooks.conn.clientPort != 0 {
		out["port"] = int64(f.hooks.conn.clientPort)
	}

	return out
}

func luaLimitMap(in map[string]int64) map[string]any {
	out := make(map[string]any, len(in))
	for name, v := range in {
		out[name] = v
	}

	return out
}

// luaTransactionField is a field of the transaction.
func luaTransactionField(k string, req extRequest) (any, []headerField, error) {
	f := req.facts

	switch k {
	case "sender":
		if !f.inMail {
			return nil, nil, nil
		}

		if req.stage == "end_of_message" {
			// With the changes of earlier entries (M3.4 WP-9b).
			return luahost.UTF8(envelopeView(f).sender), nil, nil
		}

		return luahost.UTF8(cmp.Or(f.effSender, f.sender)), nil, nil
	case "recipient":
		return nonEmpty(luahost.UTF8(cmp.Or(req.target, req.rcpt))), nil, nil
	case "recipient_domain":
		return nonEmpty(luahost.UTF8(domainOf(cmp.Or(req.target, req.rcpt)))), nil, nil
	case "auth":
		return map[string]any{"authenticated": f.account != "", "mechanism": f.mech, "account_id": f.account}, nil, nil
	case "accepted_count":
		return int64(f.rcpts), nil, nil
	case "recipients", "mail_options", "rcpt_options":
		return luaList(k, req), nil, nil
	case "message_bytes":
		if req.stage == "jmap" {
			return f.size, nil, nil // as the service announced it
		}

		if req.content == nil {
			return nil, nil, nil
		}

		return req.size, nil, nil
	case "headers":
		return luaHeaders(req)
	case "destination":
		return nonEmpty(req.destination), nil, nil
	case "header_bytes", "header_count":
		return luaHeaderSize(k, req)
	default:
		return luaCallField(k, req), nil, nil
	}
}

// luaCallField is a field of a callback without a rule list.
func luaCallField(k string, req extRequest) any {
	switch {
	case k == "mechanisms" && req.stage == "auth_capabilities":
		return luaStrings(req.mechanisms)
	case k == "reset_reason":
		return luaReason(req, "reset")
	case k == "close_reason":
		return luaReason(req, "disconnect")
	case k == "chunk" && req.stage == "body_chunk":
		return luahost.UTF8(string(req.chunk))
	case k == "offset" && req.stage == "body_chunk":
		return req.offset
	case k == "service_id" && req.native != nil:
		return req.native.service
	case k == "message_kind" && req.native != nil:
		return req.native.kind
	default:
		return nil
	}
}

// luaStrings is a list of strings for ctx.
func luaStrings(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}

	return out
}

// luaReason is the reset or close reason at its own stage only.
func luaReason(req extRequest, stage string) any {
	if req.stage != stage {
		return nil
	}

	return nonEmpty(req.reason)
}

// luaList is a list field: the accepted recipients, or the MAIL
// parameter names at mail_from.
func luaList(k string, req extRequest) any {
	if k == "rcpt_options" {
		if req.stage != "rcpt" {
			return nil
		}

		return luaStrings(req.facts.rcptOptions)
	}

	if k == "mail_options" {
		if req.stage != "mail_from" {
			return nil
		}

		list := make([]any, len(req.options))
		for i, o := range req.options {
			list[i] = o
		}

		return list
	}

	// At the end of the message the list shows the envelope with the
	// changes of earlier entries (M3.4 WP-9b).
	// The ID is the position, which a removal does not shift (M13.2).
	addrs := req.facts.recipients

	var v envView

	if req.stage == "end_of_message" {
		v = envelopeView(req.facts)
		addrs = append(slices.Clip(v.accepted), v.added...)
	}

	list := []any{}

	for i, r := range addrs {
		if _, ok := v.gone[i]; !ok {
			list = append(list, map[string]any{"id": "r" + strconv.Itoa(i+1), "address": luahost.UTF8(r)})
		}
	}

	return list
}

// luaHeaderSize is the size of the header section at end_of_headers:
// its octets or its number of fields.
func luaHeaderSize(k string, req extRequest) (any, []headerField, error) {
	if req.content == nil || req.stage != "end_of_headers" {
		return nil, nil, nil
	}

	if k == "header_bytes" {
		return req.size, nil, nil
	}

	fields, _, err := currentFields(req.content, req.size, nil)
	if err != nil {
		return nil, nil, err
	}

	return int64(len(fields)), nil, nil
}

func nonEmpty(s string) any {
	if s == "" {
		return nil
	}

	return s
}

// utf8String keeps a value a Lua string may carry; 8-bit octets that are
// not UTF-8 become U+FFFD in the snapshot only.
// luaHeaders is the current header section with the changes staged so
// far: each field with a stable ID (its position), name and unfolded
// value.
func luaHeaders(req extRequest) (any, []headerField, error) {
	if req.content == nil {
		return nil, nil, nil
	}

	fields, _, err := currentFields(req.content, req.size, req.facts.edits())
	if err != nil {
		return nil, nil, err
	}

	return luahost.Snapshot(hostFields(fields)), fields, nil
}

// edit applies the changes to the current header section atomically and
// stages the result like a Milter's changes (ARCHITECTURE "Return types").
func (e *luaEntry) edit(req extRequest, fields []headerField, changes []luaapi.Change) error {
	d := req.facts.milters
	if d == nil || req.content == nil {
		return errors.New("lua: no message to edit")
	}

	changes, envelope := envelopeChanges(changes)
	if len(envelope) > 0 {
		// Checked against the envelope this entry saw; the role
		// resolves the result again after the stage (M3.4 WP-9b).
		if _, err := envelopeView(req.facts).apply(envelope); err != nil {
			return err
		}

		if len(changes) == 0 {
			d.edits = append(d.edits, milterEdits{filter: "lua " + e.b.ID, envelope: envelope})

			return nil
		}
	}

	// A binding without the headers grant can still add fields.
	if fields == nil {
		var err error

		if fields, _, err = currentFields(req.content, req.size, d.edits); err != nil {
			return err
		}
	}

	out, err := luahost.Apply(e.b.HeaderNames, hostFields(fields), changes)
	if err != nil {
		return err
	}

	kept := make([]headerField, len(out))
	for i, h := range out {
		kept[i] = headerField{name: h.Name, raw: h.Raw}
	}

	d.edits = append(d.edits, milterEdits{filter: "lua " + e.b.ID, header: kept, replace: true, envelope: envelope})

	return nil
}

// hostFields converts header fields for luahost.
func hostFields(fields []headerField) []luahost.Field {
	out := make([]luahost.Field, len(fields))
	for i, h := range fields {
		out[i] = luahost.Field{Name: h.name, Raw: h.raw}
	}

	return out
}
