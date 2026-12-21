package config

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Patch operations (architecture "Loading the configuration", step 4).
const (
	opAdd     = "add"
	opReplace = "replace"
	opRemove  = "remove"
)

// MaxPatches bounds the operations of the whole file set.
const MaxPatches = 1024

// removal records a value a patch removed, so the effective default or
// inherited value can name it.
type removal struct {
	note      string // ", removed by patch core.patch/<n> at <position>"
	displaced []Source
}

// patch is one checked operation of a core.patch list.
type patch struct {
	op     string
	target Path   // canonical segments; list indexes as decimal text
	value  *cnode // canonicalized against the target; nil for remove
	at     Path   // core.patch/<i>, for diagnostics
	src    Source // position of the operation
}

// patchFields maps the accepted keys of one operation, dotted or nested
// under core:, to their short names.
var patchFields = map[string]string{"core.op": "op", "core.path": "path", "core.value": "value"}

// patches checks the core.patch list of one file. Each operation's path is
// resolved against the schema and its value checked like a value of that
// field, so an invalid operation is reported with the file's positions
// before anything is merged.
func (l *loader) patches(f *loadedFile) []patch {
	raw, ok := f.loader["core.patch"]
	if !ok {
		return nil
	}

	at := Path{"core.patch"}

	if raw == nil || raw.Kind != yamlsrc.Sequence {
		f.c.report(CodeWrongType, at, raw, "a list of patch operations")

		return nil
	}

	var out []patch

	for i, item := range raw.Items {
		if l.nops++; l.nops > MaxPatches {
			f.c.report(CodeTooManyPatches, at.Index(i), item, "at most 1024 patch operations in all files")

			return out
		}

		if p, ok := l.patchOp(f, item, at.Index(i)); ok {
			out = append(out, p)
		}
	}

	return out
}

func (l *loader) patchOp(f *loadedFile, item *yamlsrc.Node, at Path) (patch, bool) {
	c := f.c
	p := patch{at: at, src: c.src(item)}

	if item == nil || item.Kind != yamlsrc.Mapping {
		c.report(CodeWrongType, at, item, "a mapping with core.op, core.path and core.value")

		return p, false
	}

	fields, keys := patchEntries(c, item, at)

	opNode, ok := patchOpName(c, fields["op"], keys["op"], item, at)
	if !ok {
		return p, false
	}

	p.op = opNode.Value

	sp, target, ok := l.patchPath(c, fields["path"], at.Child("core.path"), item)
	if !ok {
		return p, false
	}

	p.target = target
	hasValue := keys["value"] != nil

	if p.op == opAdd && l.parentKind(target) == kList {
		c.report(CodeInvalidValue, at.Child("core.op"), opNode, "replace or remove for a list element; replace the whole list to add one")

		return p, false
	}

	switch {
	case p.op == opRemove && hasValue:
		c.report(CodeInvalidValue, at.Child("core.value"), keys["value"], "no value for remove")

		return p, false
	case p.op != opRemove && !hasValue:
		c.report(CodeRequired, at.Child("core.value"), item, "")

		return p, false
	case p.op == opRemove:
		return p, true
	}

	p.value, ok = l.patchValue(f, sp, fields["value"], keys["value"], target)
	setOrigin(p.value, "patch "+at.String()+" "+p.op)

	return p, ok
}

// patchEntries collects core.op, core.path and core.value of one
// operation, dotted or nested under core:.
func patchEntries(c *canonicalizer, item *yamlsrc.Node, at Path) (fields, keys map[string]*yamlsrc.Node) {
	fields, keys = map[string]*yamlsrc.Node{}, map[string]*yamlsrc.Node{}

	var dotted, nested *yamlsrc.Node

	add := func(key string, k, v *yamlsrc.Node) {
		name, known := patchFields[key]

		switch {
		case !known:
			c.report(CodeUnknownField, at.Child(shownKey(key)), k, "core.op, core.path or core.value")
		case keys[name] != nil:
			c.report(CodeDuplicateField, at.Child(key), k, "", c.src(keys[name]))
		default:
			keys[name], fields[name] = k, v
		}
	}

	for i, k := range item.Keys {
		if k.Value == "core" && item.Values[i] != nil && item.Values[i].Kind == yamlsrc.Mapping {
			nested = k

			c.eachNested("core", item.Values[i], add)

			continue
		}

		if strings.HasPrefix(k.Value, "core.") && dotted == nil {
			dotted = k
		}

		add(k.Value, k, item.Values[i])
	}

	if dotted != nil && nested != nil {
		c.report(CodeMixedSpelling, at.Child("core"), nested, "one spelling per module", c.src(dotted))
	}

	return fields, keys
}

// patchValue canonicalizes and checks a value as the target field, with
// the target's path but the patch's positions.
func (l *loader) patchValue(f *loadedFile, sp *spec, value, key *yamlsrc.Node, target Path) (*cnode, bool) {
	before := len(l.d.diags)

	n := f.c.node(sp, value, target, false)
	if n == nil {
		n = &cnode{Kind: yamlsrc.Null, Src: f.c.src(key)}
	}

	sub := &decoder{file: f.name, implemented: l.d.implemented, partial: true}
	sub.decodeValue(sp, n, reflect.New(sp.goType).Elem(), target)
	l.d.diags = append(l.d.diags, sub.diags...)

	return n, !l.d.diags[before:].HasErrors()
}

// patchOpName checks core.op of one operation.
func patchOpName(c *canonicalizer, op, key, item *yamlsrc.Node, at Path) (*yamlsrc.Node, bool) {
	if key == nil {
		c.report(CodeRequired, at.Child("core.op"), item, "")

		return nil, false
	}

	if op == nil || op.Kind != yamlsrc.Scalar || (op.Value != opAdd && op.Value != opReplace && op.Value != opRemove) {
		c.report(CodeInvalidValue, at.Child("core.op"), orNode(op, item), "add, replace or remove")

		return nil, false
	}

	return op, true
}

func orNode(n, fallback *yamlsrc.Node) *yamlsrc.Node {
	if n != nil {
		return n
	}

	return fallback
}

// patchPath resolves core.path against the schema. Segments are complete:
// a canonical field key, a free name or a list index.
func (l *loader) patchPath(c *canonicalizer, n *yamlsrc.Node, at Path, item *yamlsrc.Node) (*spec, Path, bool) {
	if n == nil || n.Kind != yamlsrc.Sequence || len(n.Items) == 0 {
		c.report(CodeWrongType, at, orNode(n, item), "a non-empty list of path segments")

		return nil, nil, false
	}

	sp := l.sp

	var target Path

	for i, seg := range n.Items {
		if seg == nil || seg.Kind != yamlsrc.Scalar {
			c.report(CodeWrongType, at.Index(i), orNode(seg, n), "a path segment")

			return nil, nil, false
		}

		next, ok := step(sp, seg.Value)
		if !ok {
			expected := "a field of this mapping"

			switch sp.kind {
			case kList:
				expected = "a list index"
			case kMap:
				expected = "an entry name"
			case kStruct:
			default:
				expected = "no further segment"
			}

			c.report(CodeUnknownReference, at.Index(i), seg, expected)

			return nil, nil, false
		}

		sp = next
		target = target.Child(seg.Value)
	}

	return sp, target, true
}

// parentKind returns the schema kind that holds the last segment.
func (l *loader) parentKind(target Path) kind {
	sp := l.sp

	for _, seg := range target[:len(target)-1] {
		sp, _ = step(sp, seg)
	}

	return sp.kind
}

// step descends one path segment in the schema.
func step(sp *spec, seg string) (*spec, bool) {
	switch sp.kind {
	case kStruct:
		f, ok := sp.byKey[seg]

		return f, ok
	case kMap:
		return sp.elem, seg != "" && len(seg) <= 255 && !hasControl(seg)
	case kList:
		if _, ok := listIndex(seg); ok {
			return sp.elem, true
		}
	}

	return nil, false
}

func listIndex(seg string) (int, bool) {
	if !decimal.MatchString(seg) || seg[0] == '-' {
		return 0, false
	}

	i, err := strconv.Atoi(seg)

	return i, err == nil
}

func setOrigin(n *cnode, origin string) {
	if n == nil {
		return
	}

	n.Origin = origin

	for _, k := range n.Keys {
		setOrigin(k, origin)
	}

	for _, v := range n.Values {
		setOrigin(v, origin)
	}

	for _, it := range n.Items {
		setOrigin(it, origin)
	}
}

// apply runs the operations in order on the merged tree. Any failing
// operation discards the candidate.
func (l *loader) apply(root *cnode, ops []patch) *cnode {
	if root == nil {
		root = &cnode{Kind: yamlsrc.Mapping}
	}

	for _, p := range ops {
		if code, expected := l.applyOne(root, p); code != "" {
			l.d.diags = append(l.d.diags, Diagnostic{Level: LevelError, Code: code, Path: p.target, Expected: expected, Source: p.src})
			l.fatal = true
		}
	}

	return root
}

// applyOne changes the tree for one operation, or returns why its
// precondition does not hold.
func (l *loader) applyOne(root *cnode, p patch) (Code, string) {
	parent := root

	for _, seg := range p.target[:len(p.target)-1] {
		parent = descend(parent, seg)
		if parent == nil {
			return CodePatchTargetMissing, "an existing parent of the target"
		}
	}

	last := p.target[len(p.target)-1]

	switch parent.Kind {
	case yamlsrc.Mapping:
		return l.applyMapping(parent, last, p)
	case yamlsrc.Sequence:
		return applySequence(parent, last, p)
	default:
		return CodePatchTargetMissing, "an existing parent of the target"
	}
}

func descend(n *cnode, seg string) *cnode {
	switch n.Kind {
	case yamlsrc.Mapping:
		return child(n, seg)
	case yamlsrc.Sequence:
		if i, ok := listIndex(seg); ok && i < len(n.Items) {
			return n.Items[i]
		}
	}

	return nil
}

func (l *loader) applyMapping(parent *cnode, key string, p patch) (Code, string) {
	idx := -1

	for i, k := range parent.Keys {
		if k.Value == key {
			idx = i
		}
	}

	switch {
	case p.op == opAdd && idx < 0:
		parent.Keys = append(parent.Keys, &cnode{Kind: yamlsrc.Scalar, Value: key, Src: p.src, Origin: p.value.Origin})
		parent.Values = append(parent.Values, p.value)
	case p.op == opReplace && idx >= 0:
		parent.Values[idx] = replaced(parent.Values[idx], p.value)
	case p.op == opRemove && idx >= 0:
		old := parent.Values[idx]
		prev := l.removed[p.target.String()].displaced
		l.removed[p.target.String()] = removal{
			note:      ", removed by patch " + p.at.String() + " at " + p.src.String(),
			displaced: append(append(append([]Source(nil), prev...), old.Displaced...), old.Src),
		}
		parent.Keys = append(parent.Keys[:idx:idx], parent.Keys[idx+1:]...)
		parent.Values = append(parent.Values[:idx:idx], parent.Values[idx+1:]...)
	case p.op == opAdd:
		return CodePatchTargetExists, "a target that does not exist yet; use replace"
	default:
		return CodePatchTargetMissing, "an existing target; use add"
	}

	return "", ""
}

// applySequence replaces or removes an existing element. Adding to a list
// is not an operation; replace the whole list instead.
func applySequence(parent *cnode, seg string, p patch) (Code, string) {
	if p.op == opAdd {
		return CodeInvalidValue, "replace or remove for a list element; replace the whole list to add one"
	}

	i, ok := listIndex(seg)
	if !ok || i >= len(parent.Items) {
		return CodePatchTargetMissing, "an existing list element"
	}

	// The list is one value in the output: record the change on it.
	parent.Displaced = append(parent.Displaced, parent.Src)
	parent.Origin = p.value.originOr("patch " + p.at.String() + " " + p.op)
	parent.Src = p.src

	if p.op == opReplace {
		parent.Items[i] = replaced(parent.Items[i], p.value)
	} else {
		parent.Items = append(parent.Items[:i:i], parent.Items[i+1:]...)
	}

	return "", ""
}

// replaced returns value in place of old. A replaced mapping passes its
// positions down to the new mapping's values, so each patched value names
// what it replaced.
func replaced(old, value *cnode) *cnode {
	out := *value
	if old == nil {
		return &out
	}

	out.Displaced = append(append([]Source(nil), old.Displaced...), old.Src)

	if out.Kind == yamlsrc.Mapping {
		out.Values = append([]*cnode(nil), out.Values...)
		for i, v := range out.Values {
			if v != nil {
				out.Values[i] = replaced(child(old, out.Keys[i].Value), v)
			}
		}
	}

	return &out
}

func (n *cnode) originOr(fallback string) string {
	if n != nil && n.Origin != "" {
		return n.Origin
	}

	return fallback
}
