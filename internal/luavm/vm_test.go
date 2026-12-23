package luavm

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var lim = Limits{MaxDepth: 8, MaxOutput: 8192, MaxLookups: 2, CallStack: 64, Registry: 4096, MaxStrBytes: 4096}

const policy = `
local policy = { inbound = {} }

function policy.inbound.rcpt(ctx, params)
  if ctx.recipient_domain == params.domain then
    local entry = lookup.get("directory_health", params.domain)
    if entry.status == "hit" and entry.value == "unavailable" then
      return { action = "defer", reply_key = "rcpt.lookup_unavailable", reason = "directory_unavailable" }
    end
  end
  return { action = "continue", reason = "no_match" }
end

return policy
`

// run calls the script by the interpreter and, where the platform is qualified,
// with native code as well: both must say the same.
func run(t *testing.T, src, stage string, in map[string]any, lk Lookup) (any, error) {
	t.Helper()

	p, err := Prepare("test.lua", []byte(src))
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}

	call := func(jit bool) (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		l := lim
		l.JIT = jit

		return Call(ctx, p, stage, in, map[string]any{"domain": "partner.example"}, lk, l)
	}

	got, err := call(false)

	if JITReady() == nil {
		if native, nerr := call(true); !reflect.DeepEqual(native, got) || fmt.Sprint(nerr) != fmt.Sprint(err) {
			t.Errorf("native code gives %v %v, the interpreter %v %v", native, nerr, got, err)
		}
	}

	return got, err
}

func TestCallExample(t *testing.T) {
	health := func(m, k string) (string, string, string) {
		if m == "directory_health" && k == "partner.example" {
			return "hit", "unavailable", ""
		}

		return "miss", "", ""
	}

	got, err := run(t, policy, "inbound.rcpt", map[string]any{"recipient_domain": "partner.example"}, health)

	m, _ := got.(map[string]any)
	if err != nil || m["action"] != "defer" || m["reply_key"] != "rcpt.lookup_unavailable" {
		t.Fatalf("hit: %v %v", got, err)
	}

	got, err = run(t, policy, "inbound.rcpt", map[string]any{"recipient_domain": "other.example"}, health)
	if m, _ := got.(map[string]any); err != nil || m["action"] != "continue" {
		t.Fatalf("miss: %v %v", got, err)
	}
}

func TestCallRefusals(t *testing.T) {
	ret := func(body string) string {
		return "local p = { inbound = {} }\nfunction p.inbound.rcpt(ctx, params)\n" + body + "\nend\nreturn p"
	}

	for name, tc := range map[string]struct {
		src string
		lk  Lookup
	}{
		"endless loop":   {src: ret("while true do end")},
		"two results":    {src: ret(`return {action="continue"}, 1`)},
		"no result":      {src: ret(`return`)},
		"sparse list":    {src: ret(`return {action="edit", changes={[1]={}, [3]={}}}`)},
		"mixed table":    {src: ret(`return {1, action="x"}`)},
		"cyclic":         {src: ret(`local t = {} t.self = t return t`)},
		"function value": {src: ret(`return {action=function() end}`)},
		"huge number":    {src: ret(`return {n=2^60}`)},
		"nan":            {src: ret(`return {n=0/0}`)},
		"deep":           {src: ret(`local t = {} local c = t for i=1,20 do c.x = {} c = c.x end return t`)},
		"no os":          {src: ret(`return {action=os.time()}`)},
		"no load":        {src: ret(`return load("return 1")()`)},
		"no setmeta":     {src: ret(`return setmetatable({}, {})`)},
		"runtime error":  {src: ret(`error("x")`)},
		"lookup error":   {src: ret(`local e = lookup.get("m", "k") return {action="continue", reason="ignored"}`), lk: func(string, string) (string, string, string) { return "error", "", "timeout" }},
		"lookup budget":  {src: ret(`for i=1,5 do lookup.get("m", "k") end return {action="continue"}`), lk: func(string, string) (string, string, string) { return "miss", "", "" }},
		"no export":      {src: "return { inbound = {} }"},
		"load-time host": {src: `local x = lookup.get("m", "k") return { inbound = { rcpt = function() return {} end } }`, lk: func(string, string) (string, string, string) { return "miss", "", "" }},
	} {
		if got, err := run(t, tc.src, "inbound.rcpt", nil, tc.lk); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
}

func TestPrepareRefusals(t *testing.T) {
	for name, src := range map[string]string{
		"bytecode": "\x1bLuaQ\x00",
		"syntax":   "return {",
		"not utf8": "return '\xff'",
	} {
		if _, err := Prepare("x.lua", []byte(src)); err == nil {
			t.Errorf("%s: prepared", name)
		}
	}
}

func TestHelpers(t *testing.T) {
	src := `local p = { inbound = {} }
function p.inbound.rcpt(ctx, params)
  local n = 0
  for _, v in ipairs(ctx.list) do n = n + tonumber(v) end
  return { action = "continue", reason = string.sub(ctx.s, 2, 3) .. type(n) .. string.len(ctx.s), n = n }
end
return p`

	got, err := run(t, src, "inbound.rcpt", map[string]any{"list": []any{"1", "2"}, "s": "abcd"}, nil)
	m, _ := got.(map[string]any)

	if err != nil || m["reason"] != "bcnumber4" || m["n"] != float64(3) {
		t.Fatalf("helpers: %v %v", got, err)
	}

	if !strings.Contains(policy, "lookup.get") {
		t.Fatal("fixture")
	}
}

// TestLookupFailureConservative: after a failed lookup a script may still
// defer or reject, but a continue or permit is invalid.
func TestLookupFailureConservative(t *testing.T) {
	fail := func(string, string) (string, string, string) { return "error", "", "timeout" }
	src := "local p = { inbound = {} }\nfunction p.inbound.rcpt(ctx, params)\n" + `local e = lookup.get("m", "k") if e.status == "error" and e.code == "timeout" then return {action="defer", reply_key="rcpt.lookup_unavailable", reason="r"} end return {action="continue", reason="r"}` + "\nend\nreturn p"

	got, err := run(t, src, "inbound.rcpt", map[string]any{}, fail)
	if m, _ := got.(map[string]any); err != nil || m["action"] != "defer" {
		t.Fatalf("handled failure: %v %v", got, err)
	}
}

func TestParseNumber(t *testing.T) {
	for in, want := range map[string]float64{"10": 10, " 1.5e2 ": 150, "0x10": 16, "-0X1f": -31, "-3": -3} {
		if got, err := parseNumber(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}

	for _, in := range []string{"1_0", "inf", "nan", "0x1p2", "", "12abc", "0x_1"} {
		if _, err := parseNumber(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// TestLoadDeadline: a deadline that ends the module's own statements is one, no broken
// module.
func TestLoadDeadline(t *testing.T) {
	p, err := Prepare("load.lua", []byte("while true do end\nreturn {}"))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()

	if _, err := Call(ctx, p, "inbound.rcpt", nil, nil, nil, lim); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
}
