package config

import (
	"regexp"
	"strings"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Condition sets (M10.2, ARCHITECTURE "Shared condition sets for connection
// rules"): a selector list of a rule may name a shared list instead of
// giving its values, "@network.NAME" for IP prefixes and "@string.NAME" for
// names. The decoder puts the set's values in the reference's place, so
// everything after it sees a direct list.

// ConditionSets are the shared lists of the whole file or of an instance.
type ConditionSets struct {
	Networks map[string][]string `cfg:"core.networks,format=cidr,max=1000,reload=next_session"`
	Strings  map[string][]string `cfg:"core.strings,max=1000,reload=next_session"`
}

// setKeys are the keys of core.condition_sets by reference type.
var setKeys = map[string]string{"network": "core.networks", "string": "core.strings"}

// sets are the effective sets of one scope by reference, "network.NAME":
// an instance's set replaces the global one of the same type and name.
type sets map[string]setValues

type setValues struct {
	list *cnode
	path Path
}

// setsOf reads the condition sets below n and adds them to a copy of
// outer.
func setsOf(n *cnode, path Path, outer sets) sets {
	out := sets{}
	for k, v := range outer {
		out[k] = v
	}

	group := n.child("core.condition_sets")

	for typ, key := range setKeys {
		m := group.child(key)
		if m == nil {
			continue
		}

		for i, k := range m.Keys {
			out[typ+"."+k.Value] = setValues{m.Values[i], path.Child("core.condition_sets").Child(key).Child(k.Value)}
		}
	}

	return out
}

// child is the value of a mapping's key, nil without one.
func (n *cnode) child(key string) *cnode {
	if n == nil || n.Kind != yamlsrc.Mapping {
		return nil
	}

	for i, k := range n.Keys {
		if k.Value == key {
			return n.Values[i]
		}
	}

	return nil
}

// loadSets prepares the sets of every instance before the model is decoded.
func (d *decoder) loadSets(root *cnode) {
	d.global = setsOf(root, nil, nil)
	d.local = map[string]sets{}

	in := root.child("core.instances")
	if in == nil {
		return
	}

	for i, k := range in.Keys {
		d.local[k.Value] = setsOf(in.Values[i], Path{"core.instances", k.Value}, d.global)
	}
}

var setRef = regexp.MustCompile(`^@(network|string)\.(.{1,255})$`)

// isSetRef reports a set reference in the place of a selector list.
func isSetRef(sp *spec, n *cnode) bool {
	return sp.set != "" && n.Kind == yamlsrc.Scalar && strings.HasPrefix(n.Value, "@")
}

// expandSet returns the list a set reference stands for, or nil after a
// diagnostic. Before merging only its form is known.
func (d *decoder) expandSet(sp *spec, n *cnode, path Path) *cnode {
	m := setRef.FindStringSubmatch(n.Value)
	if m == nil || m[1] != sp.set {
		d.report(CodeInvalidValue, path, n, `a list, or the reference "@`+sp.set+`.NAME" of a set in core.condition_sets`)

		return nil
	}

	if d.partial {
		return nil
	}

	scope, where := d.global, "global"
	if len(path) > 1 && path[0] == "core.instances" {
		scope = d.local[path[1]]
	}

	s, ok := scope[m[1]+"."+m[2]]
	if !ok {
		d.report(CodeUnknownReference, path, n, "the name of a set in core.condition_sets/"+setKeys[m[1]])

		return nil
	}

	if s.list == nil || s.list.Kind != yamlsrc.Sequence || len(s.list.Items) == 0 {
		d.report(CodeEmptyList, s.path, s.list, "at least one value")

		return nil
	}

	if s.path[0] == "core.instances" {
		where = "local"
	}

	return &cnode{
		Kind: yamlsrc.Sequence, Src: n.Src, Items: s.list.Items, Displaced: n.Displaced,
		Origin: "file, " + where + " set " + s.path.String() + " at " + s.list.Src.String(),
	}
}
