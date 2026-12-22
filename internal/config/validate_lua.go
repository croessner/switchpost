package config

import (
	"encoding/hex"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/luareg"
)

// luaListStages maps the rule lists that take smtpd.lua_ref to their
// registry stage.
var luaListStages = map[string]string{
	"connect": "inbound.connect", "helo": "inbound.helo", "mail_from": "inbound.mail_from", "relay": "inbound.relay", "rcpt": "inbound.rcpt",
	"before_data": "inbound.before_data", "end_of_headers": "inbound.end_of_headers", "end_of_message": "inbound.end_of_message",
	"before_queue": "cleanup.before_queue",
}

// luaOperations is the complete v1 change set; v1 carries out the header
// operations.
var (
	luaOperations     = []string{"add_header", "replace_header", "remove_header", "set_sender", "add_recipient", "remove_recipient"}
	luaHeaderOps      = []string{"add_header", "replace_header", "remove_header"}
	luaKeyRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	luaParamRE        = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	luaAdvisoryGrants = map[string]string{
		"lua.route_allowlist_ref": "outbound.route", "lua.class_allowlist_ref": "queue.classify",
		"lua.retry_profile_allowlist_ref": "queue.retry", "lua.categories": "queue.retry",
		"lua.findings": "config.check", "lua.explanations": "ops.explain",
	}
)

// validateLua checks an instance's Lua settings, every binding against
// its registry row and every call site (ARCHITECTURE "Binding and
// grants"). Bindings at stages this build does not run are refused.
func validateLua(c *Config, in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if len(in.LuaBindings) > 0 && in.LuaRoot == "" {
		fail(CodeRequired, ip.Child("lua.root"), "the administrator-controlled script root of the instance")
	}

	if in.LuaPlatform.JIT {
		fail(CodeValueNotImplemented, ip.Child("lua.platform").Child("lua.jit"), "false: native execution needs an approved platform profile")
	}

	for name, b := range in.LuaBindings {
		validateLuaBinding(c, in, b, ip.Child("lua.bindings").Child(name), fail)
	}

	for i, call := range in.LuaCalls {
		p := ip.Child("lua.calls").Index(i)

		b, ok := in.LuaBindings[call.BindingRef]

		switch {
		case !ok:
			fail(CodeUnknownReference, p.Child("lua.binding_ref"), "the name of a lua.bindings entry of this instance")
		case b.Stage != call.Stage:
			fail(CodeConflict, p.Child("lua.stage"), "the stage of the binding")
		case slices.Contains(mapsValues(luaListStages), call.Stage):
			fail(CodeConflict, p.Child("lua.stage"), "a stage without a rule list; this one takes smtpd.lua_ref in its list")
		case call.Stage == "outbound.route":
			fail(CodeConflict, p.Child("lua.stage"), "a stage without a rule list; outbound.route takes smtp.lua_ref in smtp.route_selection")
		default:
			// The binding's own check refuses a stage this build does not
			// run; an executed stage without a list takes lua.calls.
		}
	}

	validateLuaUse(in, ip, fail)
	validateEnvelopeOrder(in, ip, fail)
}

// validateEnvelopeOrder refuses, in smtpd.end_of_message_rules, an
// enforced policy service, Nauthilus or Milter entry after an enforced
// entry that may change the envelope on an overlapping listener scope:
// those entries decide on the envelope as
// received, and a Milter's MAIL and RCPT events are past. Lua and MTA
// hook entries see the changed envelope and may follow.
func validateEnvelopeOrder(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	type changer struct {
		name      string
		listeners []string
	}

	var changers []changer

	for i, r := range in.EndOfMessageRules {
		p := ip.Child("smtpd.end_of_message_rules").Index(i)

		if r.Mode != "observe" {
			for _, c := range changers {
				if !scopesOverlap(c.listeners, r.When.Listeners) {
					continue
				}

				for _, ref := range []struct {
					set bool
					key string
				}{
					{r.PolicyServiceRef != "", "smtpd.policy_service_ref"}, {r.NauthilusRef != "", "smtpd.nauthilus_ref"}, {r.MilterRef != "", "smtpd.milter_ref"},
				} {
					if ref.set {
						fail(CodeConflict, p.Child(ref.key), "this entry before "+c.name+", which may change the envelope on the same listeners; it would decide on the envelope as received")
					}
				}

				break
			}
		}

		if name := envelopeChanger(in, r); name != "" {
			changers = append(changers, changer{name, r.When.Listeners})
		}
	}
}

// scopesOverlap reports whether two smtpd.listener_in_ref lists share a
// listener; an empty list matches every listener.
func scopesOverlap(a, b []string) bool {
	return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(l string) bool { return slices.Contains(b, l) })
}

// envelopeChanger names an entry that may change the envelope, or "".
// An observed entry stages no change: a Lua binding takes its own mode.
func envelopeChanger(in Instance, r StageRule) string {
	if b, ok := in.LuaBindings[r.LuaRef]; ok {
		if b.Mode != "observe" && slices.ContainsFunc(b.Operations, func(op string) bool { return !slices.Contains(luaHeaderOps, op) }) {
			return "the Lua binding " + r.LuaRef
		}

		return ""
	}

	if r.Mode == "observe" {
		return ""
	}

	if m, ok := in.MilterFilters[r.MilterRef]; ok && (m.Permissions.ChangeSender || m.Permissions.ChangeRecipients) {
		return "the Milter filter " + r.MilterRef
	}

	if h, ok := in.HookRegistrations[r.HookRef]; ok {
		for _, sub := range h.Subscriptions {
			if slices.ContainsFunc(sub.Grants, func(g HookGrant) bool { return strings.HasPrefix(g.Path, "/envelope") }) {
				return "the MTA hook " + r.HookRef
			}
		}
	}

	return ""
}

func mapsValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}

	return out
}

// validateLuaEntry checks an smtpd.lua_ref of a rule list.
func validateLuaEntry(in Instance, ref, list string, p Path, fail func(Code, Path, string, ...Source)) {
	if ref == "" {
		return
	}

	b, ok := in.LuaBindings[ref]

	switch {
	case !ok:
		fail(CodeUnknownReference, p.Child("smtpd.lua_ref"), "the name of a lua.bindings entry of this instance")
	case luaListStages[list] == "":
		fail(CodeConflict, p.Child("smtpd.lua_ref"), "Lua bindings in the connect, helo, MAIL FROM, relay, rcpt, before-data, end-of-headers or end-of-message rules")
	case b.Stage != luaListStages[list]:
		fail(CodeConflict, p.Child("smtpd.lua_ref"), "a binding whose lua.stage is "+luaListStages[list])
	}
}

// validateLuaUse refuses a binding named at two call sites.
func validateLuaUse(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]bool{}

	note := func(ref string, p Path) {
		if ref == "" {
			return
		}

		if seen[ref] {
			fail(CodeConflict, p, "each binding at one call site")
		}

		seen[ref] = true
	}

	for list, rules := range map[string][]StageRule{"smtpd.connect_rules": in.ConnectRules, "smtpd.helo_rules": in.HeloRules, "smtpd.before_data_rules": in.BeforeDataRules, "smtpd.end_of_message_rules": in.EndOfMessageRules} {
		for i, r := range rules {
			note(r.LuaRef, ip.Child(list).Index(i).Child("smtpd.lua_ref"))
		}
	}

	for i, r := range in.RcptRules {
		note(r.LuaRef, ip.Child("smtpd.rcpt_rules").Index(i).Child("smtpd.lua_ref"))
	}

	for i, r := range in.MailFromRules {
		note(r.LuaRef, ip.Child("smtpd.mail_from_rules").Index(i).Child("smtpd.lua_ref"))
	}

	for i, r := range in.RelayRules {
		note(r.LuaRef, ip.Child("smtpd.relay_rules").Index(i).Child("smtpd.lua_ref"))
	}

	for i, r := range in.EndOfHeadersRules {
		note(r.LuaRef, ip.Child("smtpd.end_of_headers_rules").Index(i).Child("smtpd.lua_ref"))
	}

	for i, r := range in.BeforeQueueRules {
		note(r.LuaRef, ip.Child("cleanup.before_queue_rules").Index(i).Child("cleanup.lua_ref"))
	}

	for i, call := range in.LuaCalls {
		note(call.BindingRef, ip.Child("lua.calls").Index(i).Child("lua.binding_ref"))
	}

	for i, e := range in.RouteSelection {
		note(e.LuaRef, ip.Child("smtp.route_selection").Index(i).Child("smtp.lua_ref"))
	}
}

func validateLuaBinding(c *Config, in Instance, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	row, ok := luareg.Lookup(b.Stage)
	if !ok {
		fail(CodeInvalidValue, p.Child("lua.stage"), "a registry stage such as inbound.rcpt")

		return
	}

	if !row.Executed {
		fail(CodeValueNotImplemented, p.Child("lua.stage"), "a stage this build runs (docs/developers/lua-v1.md)")
	}

	if f := b.File; filepath.IsAbs(f) || filepath.Clean(f) != f || f == "." || strings.HasPrefix(f, "..") {
		fail(CodeInvalidValue, p.Child("lua.file"), "a clean path relative to lua.root, without ..")
	}

	if s := b.SHA256; s != "" {
		if d, err := hex.DecodeString(s); err != nil || len(d) != 32 || strings.ToLower(s) != s {
			fail(CodeInvalidValue, p.Child("lua.sha256"), "64 lowercase hexadecimal digits")
		}
	}

	if !slices.Contains(row.ErrorPolicies(b.Mode), b.OnError) {
		fail(CodeConflict, p.Child("lua.on_error"), strings.Join(row.ErrorPolicies(b.Mode), " or ")+" for this stage and mode")
	}

	subset(b.Read, row.Read, p.Child("lua.read"), "a field this stage provides", fail)
	subset(b.Required, b.Read, p.Child("lua.required"), "a field listed in lua.read", fail)
	validateLuaRequired(b.Stage, b.Required, p.Child("lua.required"), fail)
	subset(b.Actions, slices.DeleteFunc(row.Actions(), func(a string) bool { return a == "continue" }), p.Child("lua.actions"), "an action of this stage's result type", fail)

	if len(b.ReasonKeys) == 0 {
		fail(CodeRequired, p.Child("lua.reason_keys"), "the registered reasons of the binding")
	}

	for i, k := range b.ReasonKeys {
		if !luaKeyRE.MatchString(k) {
			fail(CodeInvalidValue, p.Child("lua.reason_keys").Index(i), "lowercase letters, digits, ., _ and -")
		}
	}

	validateLuaReplies(row, b, p, fail)
	validateLuaOperations(row, b, p, fail)
	validateLuaGrants(c, in, row, b, p, fail)
	validateLuaParams(b, p, fail)
	validateLuaBudget(in.LuaBudget, b.Budget, p.Child("lua.budget"), fail)

	validateChunkInput(in.LuaBudget, b, p, fail)
}

// subset reports every member of list that is not in allowed, and
// duplicates.
func subset(list, allowed []string, p Path, want string, fail func(Code, Path, string, ...Source)) {
	for i, v := range list {
		switch {
		case !slices.Contains(allowed, v):
			fail(CodeInvalidValue, p.Index(i), want)
		case slices.Contains(list[:i], v):
			fail(CodeConflict, p.Index(i), "each value once")
		}
	}
}

// validateLuaReplies requires a registered key for each refusal action
// and refuses keys of other stages or classes.
func validateLuaReplies(row luareg.Row, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	keys, catalog := luareg.ReplyKeys[row.Stage]

	for i, k := range b.ReplyKeys {
		switch {
		case !catalog && row.Executed, row.Native:
			fail(CodeConflict, p.Child("lua.reply_keys").Index(i), "no reply keys at this stage")
		case catalog && keys[k] == "":
			fail(CodeInvalidValue, p.Child("lua.reply_keys").Index(i), "a reply key registered for "+row.Stage+" (docs/status.md)")
		}
	}

	if !catalog {
		return
	}

	for _, a := range []string{"reject", "defer"} {
		if slices.Contains(b.Actions, a) && !slices.ContainsFunc(b.ReplyKeys, func(k string) bool { _, ok := luareg.ReplyAction(row.Stage, a, k); return ok }) {
			fail(CodeRequired, p.Child("lua.reply_keys"), "a reply key for "+a+" at "+row.Stage)
		}
	}
}

func validateLuaOperations(row luareg.Row, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	edits := slices.Contains(b.Actions, "edit")

	switch {
	case edits && len(b.Operations) == 0:
		fail(CodeRequired, p.Child("lua.operations"), "the change operations the binding may use")
	case !edits && len(b.Operations) > 0:
		fail(CodeConflict, p.Child("lua.operations"), "operations only with the edit action")
	}

	subset(b.Operations, luaOperations, p.Child("lua.operations"), strings.Join(luaOperations, ", "), fail)

	headers := false

	for i, op := range b.Operations {
		switch {
		case slices.Contains(luaHeaderOps, op):
			headers = true
		case slices.Contains(luaOperations, op) && (row.Stage != "inbound.end_of_message" || op == "remove_recipient"):
			fail(CodeValueNotImplemented, p.Child("lua.operations").Index(i), "a header operation, set_sender or add_recipient; envelope changes are carried out at inbound.end_of_message only, and remove_recipient not at all (M3.4 WP-9b)")
		}

		if row.Stage == "outbound.transmit" && !slices.Contains(luaHeaderOps, op) {
			fail(CodeConflict, p.Child("lua.operations").Index(i), "header operations only at outbound.transmit")
		}
	}

	if headers && len(b.HeaderNames) == 0 {
		fail(CodeRequired, p.Child("lua.header_names"), "the header field names the binding may add or change")
	}

	validateLuaHeaderNames(row, b, p, fail)
}

// validateLuaHeaderNames checks the header fields a binding may add or
// change.
func validateLuaHeaderNames(row luareg.Row, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	for i, n := range b.HeaderNames {
		switch {
		case !headerFieldName(n):
			fail(CodeInvalidValue, p.Child("lua.header_names").Index(i), "a header field name (RFC 5322 §3.6.8)")
		case slices.Contains(luareg.Protected, strings.ToLower(n)):
			fail(CodeConflict, p.Child("lua.header_names").Index(i), "a field SwitchPost lets no script change: no trace or authentication field")
		case row.Stage == "cleanup.before_queue" && slices.Contains(senderHeaders, strings.ToLower(n)):
			// Cleanup cannot repeat the visible sender check that
			// receive ran (ARCHITECTURE "Confirmed visible sender
			// check"; PR 4 review).
			fail(CodeConflict, p.Child("lua.header_names").Index(i), "no sender field at cleanup.before_queue: the visible sender check is not repeated there")
		}
	}
}

// senderHeaders are the fields the visible sender check reads.
var senderHeaders = []string{"from", "sender", "resent-from", "resent-sender"}

func headerFieldName(s string) bool {
	if s == "" || len(s) > 76 {
		return false
	}

	for i := range len(s) {
		if c := s[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}

	return true
}

// validateLuaGrants checks the map allowlist and the grants that belong
// to one advisory or delivery stage.
func validateLuaGrants(c *Config, in Instance, row luareg.Row, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	for i, m := range b.Maps {
		mp, ok := in.Maps[m]

		switch {
		case !ok:
			fail(CodeUnknownReference, p.Child("lua.map_allowlist_ref").Index(i), "the name of a lookup.maps entry of this instance")
		case mp.List():
			fail(CodeValueNotImplemented, p.Child("lua.map_allowlist_ref").Index(i), "a single map; list maps are not implemented for Lua")
		case mp.ConnectionRef != "":
			fail(CodeConflict, p.Child("lua.map_allowlist_ref").Index(i), "an immutable local (static, regexp or lmdb) map: lookup.get makes no network lookup")
		}
	}

	grants := map[string][]string{
		"lua.route_allowlist_ref": b.Routes, "lua.class_allowlist_ref": b.Classes, "lua.retry_profile_allowlist_ref": b.RetryProfile,
		"lua.categories": b.Categories, "lua.findings": b.Findings, "lua.explanations": b.Explanations,
	}

	for key, list := range grants {
		if len(list) > 0 && luaAdvisoryGrants[key] != row.Stage {
			fail(CodeConflict, p.Child(key), "a grant of "+luaAdvisoryGrants[key]+" only")
		}
	}

	if slices.Contains(b.Actions, "select") && len(b.Routes) == 0 {
		fail(CodeRequired, p.Child("lua.route_allowlist_ref"), "the routes a select may name")
	}

	validateAdviceGrants(in, row, b, p, fail)

	archive := ArchiveRoutes(*c)

	for i, r := range b.Routes {
		if _, ok := c.Routes[r]; !ok {
			fail(CodeUnknownReference, p.Child("lua.route_allowlist_ref").Index(i), "the name of a routing.routes entry")
		} else if archive[r] {
			// Only archive copies take an archive route.
			fail(CodeConflict, p.Child("lua.route_allowlist_ref").Index(i), "a route that does not serve archive copies")
		}
	}
}

// validateAdviceGrants checks the classes, profiles and categories a
// queue advice may name: each must exist, and a binding that may suggest
// needs at least one (M7.1).
func validateAdviceGrants(in Instance, row luareg.Row, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	for i, n := range b.Classes {
		if _, ok := in.Classes[n]; !ok {
			fail(CodeUnknownReference, p.Child("lua.class_allowlist_ref").Index(i), "the name of a queue.classes entry of this instance")
		}
	}

	for i, n := range b.RetryProfile {
		if _, ok := in.RetryProfiles[n]; !ok {
			fail(CodeUnknownReference, p.Child("lua.retry_profile_allowlist_ref").Index(i), "the name of a queue.retry_profiles entry of this instance")
		}
	}

	for i, n := range b.Categories {
		if !luaKeyRE.MatchString(n) {
			fail(CodeInvalidValue, p.Child("lua.categories").Index(i), "lowercase letters, digits, ., _ and -")
		}
	}

	if !slices.Contains(b.Actions, "suggest") {
		return
	}

	need := func(key string, list []string, what string) {
		if len(list) == 0 {
			fail(CodeRequired, p.Child(key), what)
		}
	}

	switch row.Stage {
	case "queue.classify":
		need("lua.class_allowlist_ref", b.Classes, "the classes a suggestion may name")
	case "queue.retry":
		need("lua.retry_profile_allowlist_ref", b.RetryProfile, "the profiles a suggestion may name")
		need("lua.categories", b.Categories, "the categories a suggestion may name")
	}
}

// validateLuaParams checks lua.params against lua.param_schema.
func validateLuaParams(b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	for name, s := range b.ParamSchema {
		sp := p.Child("lua.param_schema").Child(name)

		if !luaParamRE.MatchString(name) {
			fail(CodeInvalidValue, sp, "a parameter name of lowercase letters, digits and _")
		}

		if s.Min > s.Max && s.Max != 0 {
			fail(CodeConflict, sp.Child("lua.min"), "at most lua.max")
		}

		vals, set := b.Params[name]
		if !set {
			if s.Required {
				fail(CodeRequired, p.Child("lua.params").Child(name), "a value for the required parameter")
			}

			continue
		}

		if msg := checkLuaParam(s, vals); msg != "" {
			fail(CodeInvalidValue, p.Child("lua.params").Child(name), msg)
		}
	}

	for name := range b.Params {
		if _, ok := b.ParamSchema[name]; !ok {
			fail(CodeUnknownField, p.Child("lua.params").Child(name), "a parameter declared in lua.param_schema")
		}
	}
}

// checkLuaParam returns why a value does not match its schema, or "".
func checkLuaParam(s LuaParam, vals []string) string {
	list := strings.HasSuffix(s.Type, "s")
	if !list && len(vals) != 1 {
		return "exactly one value"
	}

	bounded := s.Max != 0 || s.Min != 0
	if list && bounded && (int64(len(vals)) < s.Min || (s.Max != 0 && int64(len(vals)) > s.Max)) {
		return "a list length within lua.min and lua.max"
	}

	for _, v := range vals {
		if msg := checkLuaScalar(s, v, !list && bounded); msg != "" {
			return msg
		}
	}

	return ""
}

// checkLuaScalar checks one value; bounded applies lua.min and lua.max
// to a scalar's length or value.
func checkLuaScalar(s LuaParam, v string, bounded bool) string {
	within := func(n int64) bool { return n >= s.Min && (s.Max == 0 || n <= s.Max) }

	if len(s.Allowed) > 0 && !slices.Contains(s.Allowed, v) {
		return "one of lua.allowed"
	}

	switch strings.TrimSuffix(s.Type, "s") {
	case "string":
		if bounded && !within(int64(len(v))) {
			return "a length within lua.min and lua.max"
		}
	case "integer":
		return checkLuaInteger(v, bounded, within)
	case "boolean":
		if v != "true" && v != "false" {
			return "true or false"
		}
	}

	return ""
}

func checkLuaInteger(v string, bounded bool, within func(int64) bool) string {
	n, err := strconv.ParseInt(v, 10, 64)

	switch {
	case err != nil || n > 1<<53-1 || n < -(1<<53-1):
		return "an integer within ±(2^53−1)"
	case bounded && !within(n):
		return "an integer within lua.min and lua.max"
	default:
		return ""
	}
}

// validateChunkInput refuses an inbound.body_chunk binding whose input
// cannot hold the smallest piece even when JSON encodes every octet in
// six.
func validateChunkInput(inst LuaBudget, b LuaBinding, p Path, fail func(Code, Path, string, ...Source)) {
	if b.Stage != "inbound.body_chunk" {
		return
	}

	limit := inst.MaxInputBytes
	if b.Budget.MaxInputBytes > 0 {
		limit = min(limit, b.Budget.MaxInputBytes)
	}

	if limit < luareg.BodyChunkOverhead+6*luareg.BodyChunkMin {
		fail(CodeConflict, p.Child("lua.budget").Child("lua.max_input_bytes"), "at least 8192 at inbound.body_chunk, so the smallest piece fits")
	}
}

// validateLuaBudget lets a binding only lower the instance budget.
func validateLuaBudget(inst LuaBudget, b LuaBindingBudget, p Path, fail func(Code, Path, string, ...Source)) {
	check := func(set bool, lower bool, key string) {
		if set && !lower {
			fail(CodeConflict, p.Child(key), "at most the instance's lua.budget")
		}
	}

	check(b.Timeout > 0, b.Timeout <= inst.Timeout, "lua.timeout")
	check(b.MaxInputBytes > 0, b.MaxInputBytes <= inst.MaxInputBytes, "lua.max_input_bytes")
	check(b.MaxOutputBytes > 0, b.MaxOutputBytes <= inst.MaxOutputBytes, "lua.max_output_bytes")
	check(b.MaxDepth > 0, b.MaxDepth <= inst.MaxDepth, "lua.max_depth")
	check(b.MaxLookups >= 0, b.MaxLookups <= inst.MaxLookups, "lua.max_lookups")
}

// validateLuaRequired refuses a required field this build never fills:
// every call would take the error policy.
func validateLuaRequired(stage string, required []string, p Path, fail func(Code, Path, string, ...Source)) {
	for i, k := range required {
		if luareg.Unprovided(stage, k) {
			fail(CodeValueNotImplemented, p.Index(i), "a field this build provides; "+k+" is always absent")
		}
	}
}
