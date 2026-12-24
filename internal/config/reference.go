package config

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// fieldText holds what each field does; the file explains its form.
//
//go:embed fields.txt
var fieldText string

var (
	fieldOnce sync.Once
	fieldMap  map[string]string
)

// fieldTexts reads fields.txt once. It is a function and no initialized variable, so
// that programs that write no reference do not carry the texts.
func fieldTexts() map[string]string {
	fieldOnce.Do(func() {
		fieldMap = map[string]string{}

		for line := range strings.Lines(fieldText) {
			if key, text, ok := strings.Cut(strings.TrimSpace(line), ": "); ok && !strings.HasPrefix(key, "#") {
				fieldMap[key] = text
			}
		}
	})

	return fieldMap
}

// describe returns the text of a field below the mapping path and the entry of
// fields.txt it stands in.
func describe(path []string, key string) (text, entry string) {
	for _, p := range slices.Backward(path) {
		if p != "<name>" {
			entry = strings.TrimRight(p, "[]") + "/" + key

			break
		}
	}

	if text, ok := fieldTexts()[entry]; ok {
		return text, entry
	}

	return fieldTexts()[key], key
}

// WriteReference writes the field reference of the configuration format as Markdown:
// every field the loader takes with its meaning, type, bounds, default, reload class and the
// roles that see it. The compiler's own schema and
// fields.txt are its only sources.
func WriteReference(w io.Writer) error {
	r := &reference{w: w}

	r.printf("# Configuration reference\n\nEvery field the loader takes, written by `make generate-config-reference` from the schema the programs use. " +
		"[Configuration](configuration.md) explains the fields, and the [master example](switchpost.full.yaml) shows them together.\n\n" +
		"`<name>` stands for a name the operator chooses and `[]` for an entry of a list. A change takes effect at the next message, attempt or session, " +
		"or needs a restart, as the column *Change* says. *Seen by* names the roles whose view holds the field; the others neither read nor log it.\n")
	walkReference(rootSpec(), nil, r.section)

	return r.err
}

type reference struct {
	w   io.Writer
	err error
}

func (r *reference) printf(format string, a ...any) {
	if r.err == nil {
		_, r.err = fmt.Fprintf(r.w, format, a...)
	}
}

// section writes one mapping as a table.
func (r *reference) section(path []string, fields []referenceField) {
	title := "Top level"
	if len(path) > 0 {
		title = "`" + strings.Join(path, " → ") + "`"
	}

	r.printf("\n## %s\n\n| Field | Meaning | Value | Default | Change | Seen by |\n|---|---|---|---|---|---|\n", title)

	for _, f := range fields {
		def := f.def
		switch {
		case f.required:
			def = "**required**"
		case def != "":
			def = "`" + def + "`"
		}

		r.printf("| `%s` | %s | %s | %s | %s | %s |\n", f.key, strings.ReplaceAll(f.text, "|", "\\|"), strings.ReplaceAll(f.value, "|", "\\|"), def, f.change, f.roles)
	}
}

// referenceField is what the references say about one field.
type referenceField struct {
	key, text, value, def, change, roles string
	required                             bool
}

// walkReference visits a mapping with its plain fields and then each nested mapping
// as a section of its own.
func walkReference(sp *spec, path []string, visit func(path []string, fields []referenceField)) {
	type nested struct {
		sp   *spec
		path []string
	}

	var (
		below  []nested
		fields []referenceField
	)

	for _, f := range sp.fields {
		inner, at := f, f.key

		for inner.kind == kMap || inner.kind == kList {
			if inner.elem.kind != kStruct && inner.elem.kind != kMap && inner.elem.kind != kList {
				break
			}

			at += map[kind]string{kMap: " → <name>", kList: "[]"}[inner.kind]
			inner = inner.elem
		}

		value := referenceValue(f)
		if inner.kind == kStruct {
			value = map[kind]string{kStruct: "a mapping", kMap: "a mapping from names to mappings", kList: "a list of mappings"}[f.kind] + ", below"

			below = append(below, nested{inner, append(slices.Clone(path), strings.Split(at, " → ")...)})
		}

		text, _ := describe(path, f.key)

		out := referenceField{key: f.key, text: text, value: value, change: strings.ReplaceAll(f.reload, "_", " "), roles: referenceRoles(f), required: f.required}
		if f.def != nil {
			out.def = *f.def
		}

		fields = append(fields, out)
	}

	visit(path, fields)

	for _, n := range below {
		walkReference(n.sp, n.path, visit)
	}
}

// referenceValue says what a field without nested mappings takes.
func referenceValue(sp *spec) string {
	var v string

	switch sp.kind {
	case kList:
		v = "a list: " + referenceValue(sp.elem)
	case kMap:
		v = "a mapping from names to: " + referenceValue(sp.elem)
	case kInt:
		v = rangeText(sp)
	case kDuration:
		v = "a duration"
		if sp.min != nil || sp.max != nil {
			v += ", " + shortDurations(durationRange(sp))
		}
	case kSecret:
		v = "a protected file, `${file:/path}`"
	default:
		v = expectedText(sp)
	}

	if sp.kind == kRef || sp.ref != "" {
		v = "a name in `" + cmp.Or(referencedKeys[sp.ref], sp.ref) + "`"
	}

	if notes := referenceNotes(sp); len(notes) > 0 {
		v += " (" + strings.Join(notes, "; ") + ")"
	}

	return v
}

func referenceNotes(sp *spec) []string {
	var notes []string

	if sp.kind == kString && sp.maxLen > 0 && sp.maxLen != defaultMaxLen && len(sp.enum) == 0 {
		notes = append(notes, "at most "+strconv.Itoa(sp.maxLen)+" octets")
	}

	if (sp.kind == kList || sp.kind == kMap) && sp.max != nil {
		notes = append(notes, "at most "+strconv.FormatInt(*sp.max, 10)+" entries")
	}

	if sp.set != "" {
		notes = append(notes, "or a condition set")
	}

	if sp.nullable {
		notes = append(notes, "`null` clears an inherited value")
	}

	return notes
}

// shortDurations leaves out the empty minutes and seconds of 1h0m0s.
func shortDurations(s string) string {
	return regexp.MustCompile(`(\dh)0m0s|(\dm)0s`).ReplaceAllString(s, "$1$2")
}

// referencedKeys are the keys behind the short names of a reference's target.
var referencedKeys = map[string]string{
	"tls_profiles": "tls.profiles", "routes": "routing.routes", "rate_limits": "smtp.rate_limits", "postgresql_profiles": "postgresql.profiles",
	"dns_profiles": "dns.profiles", "dsn_templates": "dsn.templates", "tlsrpt_organizations": "tlsrpt.organizations",
}

func referenceRoles(sp *spec) string {
	if len(sp.views) == 0 {
		return "as its parent"
	}

	return strings.Join(sp.views, ", ")
}
