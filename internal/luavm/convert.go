package luavm

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"unicode/utf8"

	lua "github.com/croessner/gopher-lua-jit"
)

// maxExact is the largest integer a result may carry (2^53−1).
const maxExact = 1<<53 - 1

// toLua copies a plain Go value into fresh Lua values; lists become
// one-based dense tables.
func toLua(L *lua.LState, v any, depth int) (lua.LValue, error) {
	if depth < 0 {
		return nil, errors.New("nesting too deep")
	}

	switch x := v.(type) {
	case nil:
		return lua.LNil, nil
	case string:
		if !utf8.ValidString(x) {
			return nil, errors.New("invalid UTF-8")
		}

		return lua.LString(x), nil
	case bool:
		return lua.LBool(x), nil
	case float64:
		return number(x)
	case int64:
		return number(float64(x))
	case int:
		return number(float64(x))
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return nil, err
		}

		return number(f)
	case []any:
		return listToLua(L, x, depth)
	case []string:
		list := make([]any, len(x))
		for i, e := range x {
			list[i] = e
		}

		return listToLua(L, list, depth)
	case map[string]any:
		return mapToLua(L, x, depth)
	default:
		return nil, errors.New("unsupported input type")
	}
}

func listToLua(L *lua.LState, x []any, depth int) (lua.LValue, error) {
	t := L.CreateTable(len(x), 0)

	for _, e := range x {
		lv, err := toLua(L, e, depth-1)
		if err != nil {
			return nil, err
		}

		t.Append(lv)
	}

	return t, nil
}

// mapToLua fills the table in key order, so a snapshot is deterministic.
func mapToLua(L *lua.LState, x map[string]any, depth int) (lua.LValue, error) {
	t := L.CreateTable(0, len(x))

	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	for _, k := range keys {
		if !utf8.ValidString(k) {
			return nil, errors.New("invalid UTF-8")
		}

		lv, err := toLua(L, x[k], depth-1)
		if err != nil {
			return nil, err
		}

		t.RawSetString(k, lv)
	}

	return t, nil
}

func number(f float64) (lua.LValue, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > maxExact {
		return nil, errors.New("number out of range")
	}

	return lua.LNumber(f), nil
}

// fromLua converts a result: strings must be UTF-8, numbers finite and
// within ±(2^53−1), tables without metatables, either a dense one-based
// list or string keys only, not cyclic and within the depth.
func fromLua(v lua.LValue, depth int, seen map[*lua.LTable]bool) (any, error) {
	if depth < 0 {
		return nil, errors.New("result nested too deep")
	}

	switch x := v.(type) {
	case lua.LString:
		if !utf8.ValidString(string(x)) {
			return nil, errors.New("result string is not UTF-8")
		}

		return string(x), nil
	case lua.LBool:
		return bool(x), nil
	case lua.LNumber:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > maxExact {
			return nil, errors.New("result number out of range")
		}

		return f, nil
	case *lua.LTable:
		return fromTable(x, depth, seen)
	default:
		return nil, errors.New("unsupported result type")
	}
}

func fromTable(t *lua.LTable, depth int, seen map[*lua.LTable]bool) (any, error) {
	if seen[t] {
		return nil, errors.New("cyclic result")
	}

	seen[t] = true
	defer delete(seen, t)

	if t.Metatable != lua.LNil {
		return nil, errors.New("result table has a metatable")
	}

	var (
		obj    = map[string]any{}
		ints   = map[int]lua.LValue{}
		bad    error
		maxIdx int
	)

	t.ForEach(func(k, v lua.LValue) {
		if bad != nil {
			return
		}

		switch kk := k.(type) {
		case lua.LString:
			cv, err := fromLua(v, depth-1, seen)
			if err != nil {
				bad = err

				return
			}

			obj[string(kk)] = cv
		case lua.LNumber:
			i := int(kk)
			if float64(i) != float64(kk) || i < 1 {
				bad = errors.New("result has a non-index number key")

				return
			}

			ints[i] = v
			maxIdx = max(maxIdx, i)
		default:
			bad = errors.New("result has an unsupported key")
		}
	})

	if bad != nil {
		return nil, bad
	}

	switch {
	case len(ints) == 0:
		return obj, nil
	case len(obj) > 0:
		return nil, errors.New("result table mixes list and fields")
	case maxIdx != len(ints):
		return nil, errors.New("sparse result list")
	}

	list := make([]any, maxIdx)

	for i := 1; i <= maxIdx; i++ {
		cv, err := fromLua(ints[i], depth-1, seen)
		if err != nil {
			return nil, err
		}

		list[i-1] = cv
	}

	return list, nil
}
