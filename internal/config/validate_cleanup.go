package config

import (
	"slices"
	"strings"
)

// validateCleanupRules checks cleanup.before_queue_rules: each entry has
// exactly one of an action, a Lua binding at cleanup.before_queue and a
// hook adapter (not implemented), and an observed entry names an
// observed binding (ARCHITECTURE "Pre-queue cleanup", step 4).
func validateCleanupRules(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	lp := ip.Child("cleanup.before_queue_rules")

	// A staged message must fit the staging area, or it is refused for
	// now on every retry until it expires at the sender.
	staged := len(in.BeforeQueueRules) > 0 || slices.ContainsFunc(in.LuaCalls, func(c LuaCall) bool { return c.Stage == "cleanup.committed" })
	if staged && in.Staging.MaxBytes > 0 && in.Staging.MaxBytes < in.Limits.MaxMessageBytes {
		fail(CodeConflict, ip.Child("cleanup.staging").Child("cleanup.max_bytes"),
			"at least smtpd.max_message_bytes while cleanup stages messages (a before_queue list or a cleanup.committed call)")
	}

	for i, r := range in.BeforeQueueRules {
		p := lp.Index(i)

		set := 0

		for _, v := range []string{r.Action, r.LuaRef, r.HookRef, r.MIMEHeaderMapRef, r.HeaderMapRef, r.BodyMapRef} {
			if v != "" {
				set++
			}
		}

		if set != 1 {
			fail(CodeConflict, p, "exactly one of cleanup.action, cleanup.lua_ref, cleanup.header_map_ref, cleanup.mime_header_map_ref, cleanup.body_map_ref and cleanup.hook_ref")

			continue
		}

		switch {
		case r.HookRef != "":
			fail(CodeValueNotImplemented, p.Child("cleanup.hook_ref"), "cleanup.lua_ref or cleanup.action: no hook adapter supports the before_queue stage in this build")
		case r.LuaRef != "":
			validateCleanupLua(in, r, p, fail)
		case r.MIMEHeaderMapRef != "":
			validateContentMap(in, r.MIMEHeaderMapRef, p.Child("cleanup.mime_header_map_ref"), ip, fail)
		case r.HeaderMapRef != "":
			validateContentMap(in, r.HeaderMapRef, p.Child("cleanup.header_map_ref"), ip, fail)
		case r.BodyMapRef != "":
			validateContentMap(in, r.BodyMapRef, p.Child("cleanup.body_map_ref"), ip, fail)
		case r.Mode == "observe":
			fail(CodeConflict, p.Child("cleanup.mode"), "an observed entry with cleanup.lua_ref; a static action has nothing to observe")
		}
	}
}

func validateCleanupLua(in Instance, r CleanupRule, p Path, fail func(Code, Path, string, ...Source)) {
	b, ok := in.LuaBindings[r.LuaRef]

	switch {
	case !ok:
		fail(CodeUnknownReference, p.Child("cleanup.lua_ref"), "the name of a lua.bindings entry of this instance")
	case b.Stage != "cleanup.before_queue":
		fail(CodeConflict, p.Child("cleanup.lua_ref"), "a binding whose lua.stage is cleanup.before_queue")
	case r.Mode == "observe" && b.Mode != "observe":
		fail(CodeConflict, p.Child("cleanup.mode"), "an observed rule needs an observed binding")
	}
}

// mimeHeaderActions are the actions of a content map value; the
// rest of a REJECT, DEFER or INFO value is text for the log.
var mimeHeaderActions = []string{"REJECT", "DEFER", "INFO", "OK", "DUNNO"}

// MIMEHeaderAction splits a content map value into its upper-cased
// action and the text after it; ok is false for an unknown action.
func MIMEHeaderAction(v string) (action, text string, ok bool) {
	action, text, _ = strings.Cut(strings.TrimSpace(v), " ")
	action = strings.ToUpper(action)

	return action, strings.TrimSpace(text), slices.Contains(mimeHeaderActions, action)
}

// validateContentMap checks the map of a header, MIME header or body
// rule: a regexp map of this instance whose patterns each give one
// known action.
func validateContentMap(in Instance, ref string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[ref]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a lookup.maps entry of this instance")

		return
	case !m.Regexp():
		fail(CodeConflict, p, "a regexp map (lookup.type: regexp)")

		return
	}

	// The action word is fixed; only the text may name submatches.
	for i, pt := range m.Patterns {
		vp := ip.Child("lookup.maps").Child(ref).Child("lookup.patterns").Index(i).Child("lookup.values")

		if len(pt.Values) != 1 {
			fail(CodeInvalidValue, vp, "exactly one value")

			continue
		}

		if _, _, ok := MIMEHeaderAction(pt.Values[0]); !ok {
			fail(CodeInvalidValue, vp.Index(0), "REJECT, DEFER, INFO, OK or DUNNO, optionally followed by text")
		}
	}
}
