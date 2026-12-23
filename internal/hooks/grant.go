package hooks

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// Grant is one permitted change (§4.1.2).
type Grant struct {
	// Path may contain "*" tokens, which match any one token.
	Path Pointer
	// Values, when not nil, limits every changed string at or below the
	// path; each may contain "*" for zero or more characters.
	Values []string
	// Max, when not nil, caps a number at the path, or the serialized
	// size in octets of any other value there.
	Max *uint64
	// Relax lets the scanner move ordered properties in the permissive
	// direction (§6.3).
	Relax bool
}

// matches reports whether the grant's path matches loc or an ancestor of
// it, so the grant covers loc.
func (g *Grant) matches(loc Pointer) bool {
	if len(g.Path) > len(loc) {
		return false
	}

	for i, t := range g.Path {
		if t != "*" && t != loc[i] {
			return false
		}
	}

	return true
}

// moreSpecific reports whether g applies before h to a location both
// cover: more tokens, then a literal token where the other has "*".
func (g *Grant) moreSpecific(h *Grant) bool {
	if len(g.Path) != len(h.Path) {
		return len(g.Path) > len(h.Path)
	}

	for i := range g.Path {
		gw, hw := g.Path[i] == "*", h.Path[i] == "*"
		if gw != hw {
			return hw
		}
	}

	return false
}

// applying returns the most specific grant that covers loc, or nil.
func applying(grants []Grant, loc Pointer) *Grant {
	var best *Grant

	for i := range grants {
		g := &grants[i]
		if g.matches(loc) && (best == nil || g.moreSpecific(best)) {
			best = g
		}
	}

	return best
}

// covered reports whether a property path list covers loc (§4.1: a path
// includes everything below it). Property paths have no wildcards.
func covered(props []Pointer, loc Pointer) bool {
	return slices.ContainsFunc(props, func(p Pointer) bool { return loc.hasPrefix(p) })
}

// wildcard matches s against a pattern in which "*" matches zero or more
// characters (§4.1.1).
func wildcard(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}

	if !strings.HasPrefix(s, parts[0]) {
		return false
	}

	s = s[len(parts[0]):]

	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}

		s = s[i+len(mid):]
	}

	return strings.HasSuffix(s, parts[len(parts)-1])
}

// stringsIn returns every string at or below v.
func stringsIn(v any) []string {
	switch c := v.(type) {
	case string:
		return []string{c}
	case map[string]any:
		var out []string
		for _, x := range c {
			out = append(out, stringsIn(x)...)
		}

		return out
	case []any:
		var out []string
		for _, x := range c {
			out = append(out, stringsIn(x)...)
		}

		return out
	default:
		return nil
	}
}

// withinMax checks a value at a grant's path against its max.
func withinMax(v any, max uint64, cbor bool) bool {
	if n, ok := v.(json.Number); ok {
		f, err := n.Float64()

		return err == nil && f >= 0 && f <= float64(max)
	}

	marshal := json.Marshal
	if cbor {
		marshal = MarshalCBOR
	}

	b, err := marshal(v)

	return err == nil && uint64(len(b)) <= max
}

// changes returns the deepest locations whose value differs between a
// and b: a member or element present in only one of them, or a value of
// another type or another scalar value. Validation compares states, so
// it does not depend on which operations produced the result (§6.2).
func changes(a, b any, at Pointer, out *[]Pointer) {
	switch x := a.(type) {
	case map[string]any:
		if y, ok := b.(map[string]any); ok {
			changedMembers(x, y, at, out)
		} else {
			replaced(a, b, at, out)
		}
	case []any:
		if y, ok := b.([]any); ok {
			changedElements(x, y, at, out)
		} else {
			replaced(a, b, at, out)
		}
	default:
		switch b.(type) {
		case map[string]any, []any:
			replaced(a, b, at, out)
		default:
			if !Equal(a, b) {
				*out = append(*out, at)
			}
		}
	}
}

func changedMembers(x, y map[string]any, at Pointer, out *[]Pointer) {
	keys := make([]string, 0, len(x)+len(y))
	for k := range x {
		keys = append(keys, k)
	}

	for k := range y {
		if _, ok := x[k]; !ok {
			keys = append(keys, k)
		}
	}

	slices.Sort(keys)

	for _, k := range keys {
		xv, xok := x[k]
		yv, yok := y[k]

		if xok != yok {
			// An omitted property equals null (§1.3), except in the maps where
			// a name alone says something.
			if xv != nil || yv != nil || named(at) {
				replaced(xv, yv, at.child(k), out)
			}

			continue
		}

		changes(xv, yv, at.child(k), out)
	}
}

// named reports a map whose members may be null and present: capabilities and
// ESMTP parameters (§§5.4, 5.10).
func named(at Pointer) bool {
	return len(at) > 0 && (at[len(at)-1] == "capabilities" || at[len(at)-1] == "parameters")
}

func changedElements(x, y []any, at Pointer, out *[]Pointer) {
	for i := range max(len(x), len(y)) {
		var xv, yv any
		if i < len(x) {
			xv = x[i]
		}

		if i < len(y) {
			yv = y[i]
		}

		if i >= len(x) || i >= len(y) {
			replaced(xv, yv, at.child(strconv.Itoa(i)), out)

			continue
		}

		changes(xv, yv, at.child(strconv.Itoa(i)), out)
	}
}

// replaced records a location that was added, removed or retyped, and
// every location below it in the old and the new value, so a narrower
// grant below the location still applies to what changed there (§4.1.2).
func replaced(a, b any, at Pointer, out *[]Pointer) {
	*out = append(*out, at)
	below(a, at, out)
	below(b, at, out)
}

func below(v any, at Pointer, out *[]Pointer) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			*out = append(*out, at.child(k))
			below(e, at.child(k), out)
		}
	case []any:
		for i, e := range x {
			*out = append(*out, at.child(strconv.Itoa(i)))
			below(e, at.child(strconv.Itoa(i)), out)
		}
	}
}
