package config

import "slices"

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

		for _, v := range []string{r.Action, r.LuaRef, r.HookRef} {
			if v != "" {
				set++
			}
		}

		if set != 1 {
			fail(CodeConflict, p, "exactly one of cleanup.action, cleanup.lua_ref and cleanup.hook_ref")

			continue
		}

		switch {
		case r.HookRef != "":
			fail(CodeValueNotImplemented, p.Child("cleanup.hook_ref"), "cleanup.lua_ref or cleanup.action: no hook adapter supports the before_queue stage in this build")
		case r.LuaRef != "":
			validateCleanupLua(in, r, p, fail)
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
