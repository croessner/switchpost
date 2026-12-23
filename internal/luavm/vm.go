// Package luavm runs SwitchPost Lua policy scripts with the Gopher Lua
// JIT fork in its Lua 5.1 profile, by its interpreter unless Limits.JIT asks for
// native code (ARCHITECTURE "Isolation and failure contract"). Only cmd/switchpost-lua imports it: a mail
// role never runs a script in its own process.
package luavm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/gopher-lua-jit/parse"
)

// Limits bound one invocation; the process limits of the worker bound
// memory and CPU on top.
type Limits struct {
	MaxDepth    int // nesting of input and result tables
	MaxOutput   int // octets of the serialized result, checked by the caller too
	MaxLookups  int
	CallStack   int
	Registry    int
	MaxStrBytes int // a string the helpers accept or return
	// JIT compiles hot loops to native code (JITReady).
	JIT bool
}

// Prepare parses and compiles a source in the Lua 5.1 profile. Supplied
// bytecode is refused: the parser reads only source text.
func Prepare(name string, src []byte) (*lua.FunctionProto, error) {
	if bytes.HasPrefix(src, []byte("\x1bLua")) {
		return nil, errors.New("bytecode is not accepted")
	}

	if !utf8.Valid(src) {
		return nil, errors.New("source is not UTF-8")
	}

	chunk, err := parse.ParseWithOptions(bytes.NewReader(src), name, parse.Options{})
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	return lua.CompileWithOptions(chunk, name, lua.CompileOptions{})
}

// CodeBytes is the compiled size of a chunk: four octets per instruction
// and the octets of its string constants, over all nested functions
// (lua.max_code_bytes).
func CodeBytes(p *lua.FunctionProto) int {
	n := 4 * len(p.Code)

	for _, c := range p.Constants {
		if s, ok := c.(lua.LString); ok {
			n += len(s)
		}
	}

	for _, f := range p.FunctionPrototypes {
		n += CodeBytes(f)
	}

	return n
}

// Lookup answers lookup.get(map, key): status hit, miss or error.
type Lookup func(mapName, key string) (status, value, code string)

// Exports loads the module in a fresh state and reports whether it
// exports the function of a stage (namespace.function).
func Exports(ctx context.Context, proto *lua.FunctionProto, stage string, lim Limits) error {
	L := newState(ctx, lim)
	defer L.Close()

	_, err := export(L, proto, stage)

	return err
}

// Call runs the stage's export with copies of ctx and params in a fresh
// state and returns its single result converted to plain Go values:
// map[string]any, []any, string, float64 or bool.
func Call(ctx context.Context, proto *lua.FunctionProto, stage string, in, params map[string]any, lk Lookup, lim Limits) (any, error) {
	L := newState(ctx, lim)
	defer L.Close()

	fn, err := export(L, proto, stage)
	if err != nil {
		return nil, err
	}

	// Host helpers become visible only after the module has loaded, so
	// loading cannot perform host operations.
	var lookupErr error

	// A failed lookup leaves only a conservative result: absent
	// information never counts as a passed check.
	lookupFailed := false

	if lk != nil {
		lookups := 0
		tbl := L.NewTable()
		L.SetField(tbl, "get", L.NewFunction(func(L *lua.LState) int {
			m, k := L.CheckString(1), L.CheckString(2)

			lookups++
			if lookups > lim.MaxLookups {
				lookupErr = errors.New("lookup budget exhausted")

				L.RaiseError("lookup budget exhausted")
			}

			status, value, code := lk(m, k)

			r := L.NewTable()
			L.SetField(r, "status", lua.LString(status))

			switch status {
			case "hit":
				L.SetField(r, "value", lua.LString(value))
			case "error":
				lookupFailed = true

				L.SetField(r, "code", lua.LString(code))
			}

			L.Push(r)

			return 1
		}))
		L.SetGlobal("lookup", tbl)
	}

	ctxV, err := toLua(L, in, lim.MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("ctx: %w", err)
	}

	paramsV, err := toLua(L, params, lim.MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}

	top := L.GetTop()
	if err := L.CallByParam(lua.P{Fn: fn, NRet: lua.MultRet, Protect: true}, ctxV, paramsV); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errors.New("script error")
	}

	if lookupErr != nil {
		return nil, lookupErr
	}

	if L.GetTop()-top != 1 {
		return nil, errors.New("exactly one result expected")
	}

	res, err := fromLua(L.Get(-1), lim.MaxDepth, map[*lua.LTable]bool{})
	if err == nil && lookupFailed && !conservative(res) {
		return nil, errors.New("lookup failed")
	}

	return res, err
}

// conservative reports a result that refuses or defers.
func conservative(res any) bool {
	m, _ := res.(map[string]any)
	a, _ := m["action"].(string)

	return a == "defer" || a == "reject"
}

func newState(ctx context.Context, lim Limits) *lua.LState {
	L := lua.NewState(lua.Options{
		SkipOpenLibs: true, CallStackSize: lim.CallStack, RegistrySize: lim.Registry, RegistryMaxSize: lim.Registry, JIT: jitOptions(lim.JIT),
	})
	L.SetContext(ctx)
	openBase(L, lim.MaxStrBytes)

	return L
}

// openBase exposes only type, ipairs, tonumber and bounded string length
// and substring operations.
func openBase(L *lua.LState, maxStr int) {
	L.SetGlobal("type", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(L.CheckAny(1).Type().String()))

		return 1
	}))
	L.SetGlobal("tonumber", L.NewFunction(func(L *lua.LState) int {
		switch v := L.CheckAny(1).(type) {
		case lua.LNumber:
			L.Push(v)
		case lua.LString:
			if n, err := parseNumber(string(v)); err == nil {
				L.Push(lua.LNumber(n))
			} else {
				L.Push(lua.LNil)
			}
		default:
			L.Push(lua.LNil)
		}

		return 1
	}))

	next := L.NewFunction(func(L *lua.LState) int {
		t := L.CheckTable(1)
		i := L.CheckInt(2) + 1

		v := t.RawGetInt(i)
		if v == lua.LNil {
			return 0
		}

		L.Push(lua.LNumber(i))
		L.Push(v)

		return 2
	})
	L.SetGlobal("ipairs", L.NewFunction(func(L *lua.LState) int {
		L.Push(next)
		L.Push(L.CheckTable(1))
		L.Push(lua.LNumber(0))

		return 3
	}))

	str := L.NewTable()
	L.SetField(str, "len", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LNumber(len(L.CheckString(1))))

		return 1
	}))
	L.SetField(str, "sub", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		if len(s) > maxStr {
			L.RaiseError("string too long")
		}

		i, j := L.CheckInt(2), L.OptInt(3, -1)
		L.Push(lua.LString(substring(s, i, j)))

		return 1
	}))
	L.SetGlobal("string", str)
}

// substring follows Lua's string.sub index rules.
func substring(s string, i, j int) string {
	n := len(s)
	if i < 0 {
		i = max(n+i+1, 1)
	} else if i == 0 {
		i = 1
	}

	if j < 0 {
		j = n + j + 1
	} else if j > n {
		j = n
	}

	if i > j {
		return ""
	}

	return s[i-1 : j]
}

// parseNumber reads a decimal number or a 0x hexadecimal integer as Lua
// 5.1 does; Go's digit separators, inf and nan are not numbers.
func parseNumber(s string) (float64, error) {
	s = strings.TrimSpace(s)
	bad := errors.New("not a number")

	neg := strings.HasPrefix(s, "-")
	if h, ok := strings.CutPrefix(strings.TrimPrefix(s, "-"), "0x"); ok || strings.HasPrefix(strings.TrimPrefix(s, "-"), "0X") {
		if !ok {
			h = strings.TrimPrefix(s, "-")[2:]
		}

		n, err := strconv.ParseUint(h, 16, 64)
		if err != nil || strings.ContainsAny(h, "_+-") {
			return 0, bad
		}

		if neg {
			return -float64(n), nil
		}

		return float64(n), nil
	}

	if s == "" || strings.Trim(s, "0123456789.eE+-") != "" {
		return 0, bad
	}

	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, bad
	}

	return f, nil
}

// export loads the module and returns policy[namespace][function].
func export(L *lua.LState, proto *lua.FunctionProto, stage string) (*lua.LFunction, error) {
	ns, name, ok := strings.Cut(stage, ".")
	if !ok {
		return nil, errors.New("stage is not namespace.function")
	}

	L.Push(L.NewFunctionFromProto(proto))

	if err := L.PCall(0, 1, nil); err != nil {
		// A deadline may end the module's own statements too.
		if ctx := L.Context(); ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errors.New("module failed to load")
	}

	mod, ok := L.Get(-1).(*lua.LTable)
	L.Pop(1)

	if !ok {
		return nil, errors.New("module does not return a table")
	}

	nsT, ok := mod.RawGetString(ns).(*lua.LTable)
	if !ok {
		return nil, fmt.Errorf("module has no %s table", ns)
	}

	fn, ok := nsT.RawGetString(name).(*lua.LFunction)
	if !ok {
		return nil, fmt.Errorf("module exports no %s", stage)
	}

	return fn, nil
}
