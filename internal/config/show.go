package config

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// CandidateNotice labels output of config check and config show: they
// describe a locally compiled candidate, never the state a running process
// has activated.
const CandidateNotice = "locally checked candidate, not the active state"

// ShowOptions select what config show prints.
type ShowOptions struct {
	// Role limits output to the role's view; empty shows every role.
	Role string
	// Prefix limits output to values below this path.
	Prefix Path
	// Provenance adds the source and origin of every value.
	Provenance bool
}

func (g *Generation) selected(o ShowOptions) []Leaf {
	var out []Leaf

	for _, l := range g.Leaves(o.Role) {
		if l.Path.HasPrefix(o.Prefix) {
			out = append(out, l)
		}
	}

	return out
}

// WriteText prints one line per value: path, value and reload class, with
// source and origin when requested.
func (g *Generation) WriteText(w io.Writer, o ShowOptions) error {
	role := o.Role
	if role == "" {
		role = "all roles"
	}

	if _, err := fmt.Fprintf(w, "# SwitchPost configuration: %s\n# schema %s, revision %s, view: %s\n", CandidateNotice, SchemaVersion, g.Revision(), role); err != nil {
		return err
	}

	for _, l := range g.selected(o) {
		notes := []string{"reload " + l.ReloadClass()}
		if l.Draft() {
			notes = append(notes, "draft")
		}

		if o.Provenance {
			if l.Source.Label != "" {
				notes = append(notes, l.Origin) // environment or option
			} else {
				notes = append(notes, l.Origin+" "+l.Source.String())
			}

			for _, s := range l.Displaced {
				notes = append(notes, "replaces "+s.String())
			}
		}

		if _, err := fmt.Fprintf(w, "%s = %s  # %s\n", l.Path, l.Value, strings.Join(notes, ", ")); err != nil {
			return err
		}
	}

	return nil
}

// JSONValue is one value in the JSON output. Value is a JSON string,
// number, boolean or array; it is null for a protected or cleared value.
// Durations are strings in canonical form such as "1h30m0s".
type JSONValue struct {
	Path      Path     `json:"path"`
	Value     any      `json:"value"`
	Reload    string   `json:"reload"`
	Draft     bool     `json:"draft,omitempty"`
	Protected bool     `json:"protected,omitempty"`
	Origin    string   `json:"origin,omitempty"`
	Source    Source   `json:"source,omitzero"`
	Displaced []Source `json:"displaced,omitempty"`
}

// JSONOutput is the tool contract of config check and config show --json.
// Fields are only added in a compatible change; SchemaVersion names the
// configuration schema, Format the output layout.
type JSONOutput struct {
	Format        string      `json:"format"`
	SchemaVersion string      `json:"schema_version"`
	Revision      string      `json:"revision,omitempty"`
	Status        string      `json:"status"`
	Valid         bool        `json:"valid"`
	Role          string      `json:"role,omitempty"`
	Values        []JSONValue `json:"values,omitempty"`
	Diagnostics   Diagnostics `json:"diagnostics"`
}

// JSONFormat versions the layout of JSONOutput.
const JSONFormat = "switchpost.config/v1"

// WriteJSON writes the JSON form. g may be nil for an invalid candidate.
func WriteJSON(w io.Writer, g *Generation, diags Diagnostics, o ShowOptions, values bool) error {
	out := JSONOutput{
		Format: JSONFormat, SchemaVersion: SchemaVersion, Status: CandidateNotice,
		Valid: g != nil && !diags.HasErrors(), Role: o.Role, Diagnostics: diags,
	}

	if g != nil {
		out.Revision = g.Revision()
	}

	if g != nil && values {
		for _, l := range g.selected(o) {
			v := JSONValue{Path: l.Path, Value: l.typed, Reload: l.ReloadClass(), Draft: l.Draft(), Protected: l.Protected()}
			if o.Provenance {
				v.Origin, v.Source, v.Displaced = l.Origin, l.Source, l.Displaced
			}

			out.Values = append(out.Values, v)
		}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	return enc.Encode(out)
}

// MarshalJSON renders an empty path as [] rather than null.
func (p Path) MarshalJSON() ([]byte, error) {
	if p == nil {
		return []byte("[]"), nil
	}

	return json.Marshal([]string(p))
}
