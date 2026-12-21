package config

import (
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Override is one field that an environment variable or a command-line
// option may set (architecture "Loading the configuration", step 5).
type Override struct {
	Key  string // canonical key, a top-level field
	Env  string // variable name, or empty
	Flag string // option name without dashes, or empty
}

// Overrides lists the permitted overrides in key order.
func Overrides() []Override {
	sp, _ := rootSpec()

	var out []Override

	for _, f := range sp.fields {
		o := Override{Key: f.key, Flag: f.flag}
		if f.env {
			o.Env = EnvName(f.key)
		}

		if o.Env != "" || o.Flag != "" {
			out = append(out, o)
		}
	}

	slices.SortFunc(out, func(a, b Override) int { return strings.Compare(a.Key, b.Key) })

	return out
}

// EnvName returns the variable for a key: SWITCHPOST_ and the key in upper
// case with dots as underscores.
func EnvName(key string) string {
	return "SWITCHPOST_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// overrideNode builds the input node for a text value: the text is the
// value, so it is a string unless the field reads integers or booleans.
func overrideNode(sp *spec, text, origin string) *cnode {
	n := &cnode{Kind: yamlsrc.Scalar, Value: text, Tag: "!!str", Origin: origin, Src: Source{Label: origin}}

	switch {
	case sp.kind == kInt && decimal.MatchString(text):
		n.Plain, n.Tag = true, "!!int"
	case sp.kind == kBool && (text == "true" || text == "false"):
		n.Plain, n.Tag = true, "!!bool"
	}

	return n
}

// applyOverrides sets permitted fields from the environment, then from the
// explicitly set options. An empty variable counts as unset. Each value is
// checked as a value of its field; a diagnostic names the variable or
// option, never the value.
func (l *loader) applyOverrides(root *cnode) *cnode {
	getenv := l.opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	type change struct {
		sp     *spec
		text   string
		origin string
	}

	var changes []change

	for _, f := range l.sp.fields {
		if f.env {
			if v := getenv(EnvName(f.key)); v != "" {
				changes = append(changes, change{f, v, "environment " + EnvName(f.key)})
			}
		}
	}

	for _, key := range sortedKeys(l.opts.Set) {
		f, ok := l.sp.byKey[key]
		if !ok || f.flag == "" {
			panic("config: option for " + key + " is not permitted")
		}

		changes = append(changes, change{f, l.opts.Set[key], "option --" + f.flag})
	}

	if len(changes) == 0 {
		return root
	}

	if root == nil {
		root = &cnode{Kind: yamlsrc.Mapping}
	}

	for _, c := range changes {
		n := overrideNode(c.sp, c.text, c.origin)

		sub := &decoder{implemented: l.d.implemented, partial: true}
		sub.decodeValue(c.sp, n, reflect.New(c.sp.goType).Elem(), Path{c.sp.key})

		if sub.diags.HasErrors() {
			for _, d := range sub.diags {
				d.Source = Source{Label: c.origin}
				l.d.diags = append(l.d.diags, d)
			}

			l.fatal = true

			continue
		}

		if i := slices.IndexFunc(root.Keys, func(k *cnode) bool { return k.Value == c.sp.key }); i >= 0 {
			root.Values[i] = replaced(root.Values[i], n)
		} else {
			if r, ok := l.removed[c.sp.key]; ok {
				n.Displaced = append([]Source(nil), r.displaced...)
			}

			root.Keys = append(root.Keys, &cnode{Kind: yamlsrc.Scalar, Value: c.sp.key, Origin: c.origin})
			root.Values = append(root.Values, n)
		}
	}

	return root
}
