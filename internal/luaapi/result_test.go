package luaapi

import (
	"slices"
	"testing"
)

// TestCheckRestrict: a Narrow result lists mechanism names, possibly
// none; anything else is invalid (ARCHITECTURE "Return types").
func TestCheckRestrict(t *testing.T) {
	b := Binding{Stage: "inbound.auth_capabilities", Actions: []string{"restrict"}, ReasonKeys: []string{"ok"}}

	res, err := Check(b, map[string]any{"action": "restrict", "reason": "ok", "mechanisms": []any{"PLAIN"}})
	if err != nil || !slices.Equal(res.Mechanisms, []string{"PLAIN"}) {
		t.Fatalf("restrict: %+v %v", res, err)
	}

	if res, err := Check(b, map[string]any{"action": "restrict", "reason": "ok", "mechanisms": map[string]any{}}); err != nil || len(res.Mechanisms) != 0 || res.Mechanisms == nil {
		t.Fatalf("empty restrict: %+v %v", res, err)
	}

	for name, raw := range map[string]map[string]any{
		"absent":      {"action": "restrict", "reason": "ok"},
		"not a list":  {"action": "restrict", "reason": "ok", "mechanisms": "PLAIN"},
		"lower case":  {"action": "restrict", "reason": "ok", "mechanisms": []any{"plain"}},
		"number":      {"action": "restrict", "reason": "ok", "mechanisms": []any{1.0}},
		"on continue": {"action": "continue", "reason": "ok", "mechanisms": []any{"PLAIN"}},
		"reject":      {"action": "reject", "reason": "ok"},
	} {
		if _, err := Check(b, raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestCheckSelectResolve (M4.4 WP-3b): a select names a granted route;
// a resolve restrict lists one to 64 short candidate IDs.
func TestCheckSelectResolve(t *testing.T) {
	sel := Binding{Stage: "outbound.route", Actions: []string{"select"}, Routes: []string{"hub"}, ReasonKeys: []string{"ok"}}

	if res, err := Check(sel, map[string]any{"action": "select", "reason": "ok", "route_ref": "hub"}); err != nil || res.RouteRef != "hub" {
		t.Fatalf("select: %+v %v", res, err)
	}

	res := Binding{Stage: "outbound.resolve", Actions: []string{"restrict"}, ReasonKeys: []string{"ok"}}

	if r, err := Check(res, map[string]any{"action": "restrict", "reason": "ok", "candidate_ids": []any{"c1", "c3"}}); err != nil || !slices.Equal(r.Candidates, []string{"c1", "c3"}) {
		t.Fatalf("restrict: %+v %v", r, err)
	}

	many := make([]any, 65)
	for i := range many {
		many[i] = "c"
	}

	for name, tc := range map[string]struct {
		b   Binding
		raw map[string]any
	}{
		"ungranted route": {sel, map[string]any{"action": "select", "reason": "ok", "route_ref": "base"}},
		"no route":        {sel, map[string]any{"action": "select", "reason": "ok"}},
		"empty ids":       {res, map[string]any{"action": "restrict", "reason": "ok", "candidate_ids": []any{}}},
		"empty table":     {res, map[string]any{"action": "restrict", "reason": "ok", "candidate_ids": map[string]any{}}},
		"too many":        {res, map[string]any{"action": "restrict", "reason": "ok", "candidate_ids": many}},
		"long id":         {res, map[string]any{"action": "restrict", "reason": "ok", "candidate_ids": []any{"c12345678901234567"}}},
		"mechanisms":      {res, map[string]any{"action": "restrict", "reason": "ok", "mechanisms": []any{"PLAIN"}}},
	} {
		if _, err := Check(tc.b, tc.raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestCheckEnvelope (M3.4 WP-9b): envelope items carry an address of
// printable ASCII, spaces allowed for a quoted local part; the role
// checks the grammar. remove_recipient names an ID (M13.2).
func TestCheckEnvelope(t *testing.T) {
	b := Binding{Stage: "inbound.end_of_message", Actions: []string{"edit"}, ReasonKeys: []string{"ok"},
		Operations: []string{"set_sender", "add_recipient", "remove_recipient"}}
	edit := func(items ...map[string]any) map[string]any {
		list := make([]any, len(items))
		for i, it := range items {
			list[i] = it
		}

		return map[string]any{"action": "edit", "reason": "ok", "changes": list}
	}

	res, err := Check(b, edit(map[string]any{"op": "add_recipient", "address": `"x y"@b.test`}, map[string]any{"op": "set_sender", "address": "s@b.test"}, map[string]any{"op": "remove_recipient", "id": "r1"}))
	if err != nil || len(res.Changes) != 3 || res.Changes[2].ID != "r1" || res.Changes[0].Address != `"x y"@b.test` {
		t.Fatalf("envelope: %+v %v", res, err)
	}

	for name, item := range map[string]map[string]any{
		"empty":   {"op": "add_recipient", "address": ""},
		"control": {"op": "add_recipient", "address": "a\n@b.test"},
		"8bit":    {"op": "set_sender", "address": "ä@b.test"},
		"removal": {"op": "remove_recipient", "address": "a@b.test"},
		"no addr": {"op": "add_recipient"},
	} {
		if _, err := Check(b, edit(item)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestCheckSuggest (M4.5 WP-3): config.check suggests a granted finding
// at a path; ops.explain a granted explanation with 1 to 32 distinct
// evidence IDs. Any other field or key is refused.
func TestCheckSuggest(t *testing.T) {
	cc := Binding{Stage: "config.check", Actions: []string{"suggest"}, Findings: []string{"shadowed_choice"}, ReasonKeys: []string{"r"}}

	if res, err := Check(cc, map[string]any{"action": "suggest", "reason": "r", "finding": "shadowed_choice", "path": "routing.routes"}); err != nil || res.Finding != "shadowed_choice" || res.Path != "routing.routes" {
		t.Fatalf("config.check suggest: %+v %v", res, err)
	}

	ex := Binding{Stage: "ops.explain", Actions: []string{"suggest"}, Explanations: []string{"rate_wait"}, ReasonKeys: []string{"r"}}

	if res, err := Check(ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": []any{"A1R0", "A2R0"}}); err != nil || res.Explanation != "rate_wait" || !slices.Equal(res.EvidenceIDs, []string{"A1R0", "A2R0"}) {
		t.Fatalf("ops.explain suggest: %+v %v", res, err)
	}

	many := make([]any, MaxEvidence+1)
	for i := range many {
		many[i] = "E" + string(rune('A'+i%26)) + string(rune('a'+i/26))
	}

	for name, c := range map[string]struct {
		b   Binding
		raw map[string]any
	}{
		"ungranted finding":   {cc, map[string]any{"action": "suggest", "reason": "r", "finding": "other", "path": "x"}},
		"no path":             {cc, map[string]any{"action": "suggest", "reason": "r", "finding": "shadowed_choice"}},
		"extra field":         {cc, map[string]any{"action": "suggest", "reason": "r", "finding": "shadowed_choice", "path": "x", "explanation": "rate_wait"}},
		"ungranted key":       {ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "other", "evidence_ids": []any{"A1R0"}}},
		"no evidence":         {ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": []any{}}},
		"evidence not a list": {ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": "A1R0"}},
		"repeated evidence":   {ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": []any{"A1R0", "A1R0"}}},
		"too much evidence":   {ex, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": many}},
		"suggest not granted": {Binding{Stage: "ops.explain", Explanations: []string{"rate_wait"}, ReasonKeys: []string{"r"}}, map[string]any{"action": "suggest", "reason": "r", "explanation": "rate_wait", "evidence_ids": []any{"A1R0"}}},
		"other advice stage":  {Binding{Stage: "queue.retry", Actions: []string{"suggest"}, ReasonKeys: []string{"r"}}, map[string]any{"action": "suggest", "reason": "r"}},
	} {
		if _, err := Check(c.b, c.raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
