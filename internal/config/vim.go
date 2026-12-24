package config

import (
	"io"
	"maps"
	"slices"
	"strings"
)

// WriteVim writes the names the Vim syntax in contrib/vim colors: the fields of every
// module and the values with a fixed meaning.
// Like WriteReference it knows them from the compiler's own schema.
func WriteVim(w io.Writer) error {
	v := &vimNames{fields: map[string]map[string]bool{}, words: map[string]bool{}}

	for module := range knownModules {
		v.fields[module] = map[string]bool{}
	}

	// The loader takes these out of the file before the schema sees it.
	for key := range loaderKeys {
		v.add(key)
	}

	for _, key := range []string{"core.required", "core.optional", "core.env", "core.op", "core.path", "core.value"} {
		v.add(key)
	}

	v.collect(rootSpec())

	var b strings.Builder

	b.WriteString("\" Names of the SwitchPost configuration format.\n" +
		"\" Written by `make generate-config-reference` from the configuration schema. Do not edit.\n\n" +
		"let switchpost#schema#fields = {\n")

	for _, module := range slices.Sorted(maps.Keys(v.fields)) {
		vimList(&b, "      \\ '"+module+"': [", v.fields[module], "],\n")
	}

	b.WriteString("      \\ }\n\n\" Values with a fixed meaning.\n")
	vimList(&b, "let switchpost#schema#words = [", v.words, "]\n")

	_, err := io.WriteString(w, b.String())

	return err
}

type vimNames struct {
	fields map[string]map[string]bool // by module, without its prefix
	words  map[string]bool
}

func (v *vimNames) add(key string) {
	module, field, _ := strings.Cut(key, ".")
	v.fields[module][field] = true
}

func (v *vimNames) collect(sp *spec) {
	for _, f := range sp.fields {
		v.add(f.key)

		if sp.refKey[f.key+"_ref"] != nil {
			v.add(f.key + "_ref")
		}

		inner := f

		for {
			for _, word := range slices.Concat(inner.enum, inner.later) {
				v.words[word] = true
			}

			if inner.elem == nil {
				break
			}

			inner = inner.elem
		}

		v.collect(inner)
	}
}

// vimList writes the sorted names between open and end, wrapped with Vim's line continuation.
func vimList(b *strings.Builder, open string, names map[string]bool, end string) {
	b.WriteString(open)

	width := len(open)

	for i, name := range slices.Sorted(maps.Keys(names)) {
		item := "'" + name + "'"

		switch {
		case i == 0:
		case width+len(item) > 96:
			b.WriteString(",\n      \\ ")

			width = 8
		default:
			b.WriteString(", ")

			width += 2
		}

		b.WriteString(item)
		width += len(item)
	}

	b.WriteString(end)
}
