package config

import (
	"regexp"
	"strings"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// cnode is a node of the canonical tree: module keys are canonical
// ("smtpd.port"), free names are literal, and every node knows the file
// and position it came from. Layers of several files are merged on this
// tree before the typed model is decoded from it.
type cnode struct {
	Kind  yamlsrc.Kind
	Value string
	Plain bool
	Tag   string
	Src   Source
	// Keys and Values hold a mapping in order; Keys are scalar nodes whose
	// Value is the canonical key or the literal free name.
	Keys   []*cnode
	Values []*cnode
	Items  []*cnode
	// Displaced lists the sources of earlier layers this node replaced.
	Displaced []Source
	// Origin is set for values a patch supplied, e.g. "patch core.patch/0 replace".
	Origin string
}

// loaderKeys are top-level keys that steer loading rather than configure
// a role. They are taken out of each file's tree before merging.
var loaderKeys = map[string]bool{"core.env_ref": true, "core.includes": true, "core.patch": true}

// canonicalizer turns one parsed file into a canonical tree and reports
// key errors with the file's positions.
type canonicalizer struct {
	d      *decoder
	file   string // relative to the main file's directory
	via    string // include chain, outermost first
	loader map[string]*yamlsrc.Node
	keys   map[string]*yamlsrc.Node // key node of each loader key
}

func (c *canonicalizer) src(n *yamlsrc.Node) Source {
	if n == nil {
		return Source{File: c.file, Via: c.via}
	}

	return Source{File: c.file, Line: n.Pos.Line, Column: n.Pos.Column, Via: c.via}
}

func (c *canonicalizer) report(code Code, path Path, n *yamlsrc.Node, expected string, related ...Source) {
	c.d.diags = append(c.d.diags, Diagnostic{
		Level: LevelError, Code: code, Path: path, Expected: expected, Source: c.src(n), Related: related,
	})
}

// raw converts a node without canonicalizing keys; used where the shape
// does not match the schema, so the decoder reports the type error.
func (c *canonicalizer) raw(n *yamlsrc.Node) *cnode {
	if n == nil {
		return nil
	}

	out := &cnode{Kind: n.Kind, Value: n.Value, Plain: n.Plain, Tag: n.Tag, Src: c.src(n)}

	for i, k := range n.Keys {
		out.Keys = append(out.Keys, c.raw(k))
		out.Values = append(out.Values, c.raw(n.Values[i]))
	}

	for _, it := range n.Items {
		out.Items = append(out.Items, c.raw(it))
	}

	return out
}

// node canonicalizes n against sp.
func (c *canonicalizer) node(sp *spec, n *yamlsrc.Node, path Path, root bool) *cnode {
	if n == nil {
		return nil
	}

	switch {
	case sp.kind == kStruct && n.Kind == yamlsrc.Mapping:
		return c.structNode(sp, n, path, root)
	case sp.kind == kMap && n.Kind == yamlsrc.Mapping:
		out := &cnode{Kind: yamlsrc.Mapping, Src: c.src(n)}

		for i, k := range n.Keys {
			out.Keys = append(out.Keys, c.raw(k))
			out.Values = append(out.Values, c.node(sp.elem, n.Values[i], path.Child(shownKey(k.Value)), false))
		}

		return out
	case sp.kind == kList && n.Kind == yamlsrc.Sequence:
		out := &cnode{Kind: yamlsrc.Sequence, Src: c.src(n)}

		for i, it := range n.Items {
			out.Items = append(out.Items, c.node(sp.elem, it, path.Index(i), false))
		}

		return out
	default:
		return c.raw(n)
	}
}

// field is one canonical entry found in a mapping.
type field struct {
	key   *yamlsrc.Node
	value *yamlsrc.Node
	sp    *spec
}

// structNode canonicalizes the keys of a mapping against a struct spec:
// dotted keys are used as they are, nested module mappings are expanded,
// and mixing both spellings of one module in one mapping is refused.
func (c *canonicalizer) structNode(sp *spec, n *yamlsrc.Node, path Path, root bool) *cnode {
	var fields []field

	seen := map[string]*yamlsrc.Node{}
	dotted := map[string]*yamlsrc.Node{}
	nested := map[string]*yamlsrc.Node{}

	add := func(key string, k, v *yamlsrc.Node) {
		if root && loaderKeys[key] {
			c.loaderKey(key, k, v)

			return
		}

		key, valid := c.setKey(sp, path, key, k, v)
		if !valid {
			return
		}

		fs, ok := sp.byKey[key]
		if !ok {
			c.unknownKey(path, key, k)

			return
		}

		if prev, dup := seen[key]; dup {
			c.report(CodeDuplicateField, path.Child(key), k, "", c.src(prev))

			return
		}

		seen[key] = k
		fields = append(fields, field{k, v, fs})
	}

	for i, k := range n.Keys {
		v, key := n.Values[i], k.Value
		mod, _, _ := strings.Cut(key, ".")

		switch {
		case strings.Contains(key, "."):
			if dotted[mod] == nil {
				dotted[mod] = k
			}

			add(key, k, v)
		case sp.modules[key]:
			if v == nil || v.Kind != yamlsrc.Mapping {
				c.report(CodeWrongType, path.Child(key), k, "a mapping of "+key+" fields")

				continue
			}

			if nested[key] == nil {
				nested[key] = k
			}

			c.eachNested(key, v, add)
		default:
			c.unknownKey(path, key, k)
		}
	}

	c.mixed(path, nested, dotted)

	out := &cnode{Kind: yamlsrc.Mapping, Src: c.src(n)}

	for _, f := range fields {
		out.Keys = append(out.Keys, &cnode{Kind: yamlsrc.Scalar, Value: f.sp.key, Src: c.src(f.key)})
		out.Values = append(out.Values, c.node(f.sp, f.value, path.Child(f.sp.key), false))
	}

	return out
}

// mixed refuses a module that one mapping spells both ways.
func (c *canonicalizer) mixed(path Path, nested, dotted map[string]*yamlsrc.Node) {
	for mod, nk := range nested {
		if dk := dotted[mod]; dk != nil {
			c.report(CodeMixedSpelling, path.Child(mod), nk, "one spelling per module", c.src(dk))
		}
	}
}

// setKey is the key of the selector list a "_ref" key stands for, or key
// itself; false after a diagnostic for a value that is no set reference.
func (c *canonicalizer) setKey(sp *spec, path Path, key string, k, v *yamlsrc.Node) (string, bool) {
	rs := sp.refKey[key]
	if rs == nil {
		return key, true
	}

	if v == nil || v.Kind != yamlsrc.Scalar || !strings.HasPrefix(v.Value, "@") {
		c.report(CodeInvalidValue, path.Child(key), k, `the reference "@`+rs.set+`.NAME" of a set in core.condition_sets; `+rs.key+" takes a list")

		return "", false
	}

	return rs.key, true
}

// eachNested passes the fields of a nested module mapping "mod: {f: v}"
// to add under their canonical keys.
func (c *canonicalizer) eachNested(mod string, v *yamlsrc.Node, add func(key string, k, v *yamlsrc.Node)) {
	for j, sk := range v.Keys {
		add(mod+"."+sk.Value, sk, v.Values[j])
	}
}

func (c *canonicalizer) loaderKey(key string, k, v *yamlsrc.Node) {
	if prev, dup := c.keys[key]; dup {
		c.report(CodeDuplicateField, Path{key}, k, "", c.src(prev))

		return
	}

	c.keys[key] = k
	c.loader[key] = v
}

// unknownKey classifies a key that is not a field of this mapping.
func (c *canonicalizer) unknownKey(path Path, key string, k *yamlsrc.Node) {
	mod, _, _ := strings.Cut(key, ".")
	p := path.Child(shownKey(key))

	switch {
	case !knownModules[mod]:
		c.report(CodeUnknownModule, p, k, "")
	case !c.d.implemented[mod]:
		c.report(CodeModuleNotImplemented, p, k, "")
	default:
		c.report(CodeUnknownField, p, k, "unknown or not implemented in this build")
	}
}

var nameLike = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// placeholderKey stands for a key that does not look like a name. Such a
// key may be a value typed in the wrong place ("a:secret" without a space
// is one key), so it is never echoed; its position identifies it.
const placeholderKey = "<key>"

func shownKey(key string) string {
	if nameLike.MatchString(key) {
		return key
	}

	return placeholderKey
}

// merge applies overlay on top of base: mappings merge key by key, any
// other node replaces the earlier one and records it as displaced.
func merge(base, overlay *cnode) *cnode {
	if base == nil {
		return overlay
	}

	if overlay == nil {
		return base
	}

	if base.Kind != yamlsrc.Mapping || overlay.Kind != yamlsrc.Mapping {
		out := *overlay
		out.Displaced = append(append(append([]Source(nil), base.Displaced...), base.Src), overlay.Displaced...)

		return &out
	}

	// A merged mapping keeps the earlier positions, so a field missing
	// from it can be located in every layer that defined it.
	out := &cnode{Kind: yamlsrc.Mapping, Src: overlay.Src, Displaced: append(append([]Source(nil), base.Displaced...), base.Src)}
	index := map[string]int{}

	for i, k := range base.Keys {
		index[k.Value] = i
		out.Keys = append(out.Keys, k)
		out.Values = append(out.Values, base.Values[i])
	}

	for i, k := range overlay.Keys {
		if j, ok := index[k.Value]; ok {
			out.Values[j] = merge(out.Values[j], overlay.Values[i])

			continue
		}

		index[k.Value] = len(out.Keys)
		out.Keys = append(out.Keys, k)
		out.Values = append(out.Values, overlay.Values[i])
	}

	return out
}
