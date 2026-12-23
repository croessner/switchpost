package config

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Level is the severity of a diagnostic.
type Level uint8

// Levels. Errors make the candidate invalid; warnings do not.
const (
	LevelError Level = iota
	LevelWarning
)

func (l Level) String() string {
	if l == LevelWarning {
		return "warning"
	}

	return "error"
}

// MarshalText renders the level for JSON output.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// UnmarshalText reads a level written by MarshalText.
func (l *Level) UnmarshalText(b []byte) error {
	switch string(b) {
	case "error":
		*l = LevelError
	case "warning":
		*l = LevelWarning
	default:
		return fmt.Errorf("config: unknown level %q", b)
	}

	return nil
}

// Code identifies a diagnostic. Codes are stable and part of the tool
// contract of the JSON output.
type Code string

// Diagnostic codes of the configuration compiler. Codes from the YAML
// parser are reused unchanged.
const (
	CodeFileUnreadable        Code = "file_unreadable"
	CodeRootNotMapping        Code = "root_not_mapping"
	CodeUnknownModule         Code = "unknown_module"
	CodeUnknownField          Code = "unknown_field"
	CodeFeatureNotImplemented Code = "feature_not_implemented"
	CodeMixedSpelling         Code = "mixed_spelling"
	CodeDuplicateField        Code = "duplicate_field"
	CodeWrongType             Code = "wrong_type"
	CodeQuoteValue            Code = "quote_value"
	CodeNullNotAllowed        Code = "null_not_allowed"
	CodeRequired              Code = "required"
	CodeOutOfRange            Code = "out_of_range"
	CodeInvalidValue          Code = "invalid_value"
	CodeValueNotImplemented   Code = "value_not_implemented"
	CodeEmptyList             Code = "empty_list"
	CodeEmptyName             Code = "empty_name"
	CodeUnknownReference      Code = "unknown_reference"
	CodeConflict              Code = "conflict"
	CodeProtectedInline       Code = "protected_value_inline"
	CodeFileRefNotAllowed     Code = "file_ref_not_allowed"
	CodeUnsupportedSubst      Code = "unsupported_substitution"
	CodeFileRefMissing        Code = "file_ref_missing"
	CodeFileRefNotRegular     Code = "file_ref_not_regular"
	CodeFileRefTooLarge       Code = "file_ref_too_large"
	CodeFileRefNotVerified    Code = "file_ref_not_verified"
	CodeManifest              Code = "manifest"
	CodeTooManyDiagnostics    Code = "too_many_diagnostics"
	CodeListenerNotRestricted Code = "listener_not_restricted"
	CodePolicyGap             Code = "policy_gap"
	CodeSigningLimit          Code = "signing_limit"
	CodeRouteShadowed         Code = "route_choice_shadowed"
	CodeUnknownEnvironment    Code = "unknown_environment"
	CodeSelectorNotInMain     Code = "selector_not_in_main_file"
	CodeIncludeMissing        Code = "include_missing"
	CodeIncludeCycle          Code = "include_cycle"
	CodeIncludeRepeated       Code = "include_repeated"
	CodeIncludeDepth          Code = "include_too_deep"
	CodeIncludeCount          Code = "too_many_files"
	CodeIncludeSize           Code = "configuration_too_large"
	CodePatchTargetMissing    Code = "patch_target_missing"
	CodePatchTargetExists     Code = "patch_target_exists"
	CodeTooManyPatches        Code = "too_many_patches"
)

// Source locates a value. File is relative to the main file's directory;
// Via names the include chain that reached it, outermost file first,
// joined by " > ".
type Source struct {
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	Via    string `json:"via,omitempty"`
	// Label names a source without a file: an environment variable or a
	// command-line option.
	Label string `json:"label,omitempty"`
}

func (s Source) String() string {
	var out string

	switch {
	case s.File == "" && s.Label != "":
		return s.Label
	case s.File == "":
		return "(built-in)"
	case s.Line == 0:
		out = s.File
	default:
		out = fmt.Sprintf("%s:%d:%d", s.File, s.Line, s.Column)
	}

	if s.Via != "" {
		out += " (via " + s.Via + ")"
	}

	return out
}

// Diagnostic is one finding. It never contains a configuration value or
// source text: a value may be a credential, so only its path, the expected
// form and positions are reported.
type Diagnostic struct {
	Level    Level    `json:"level"`
	Code     Code     `json:"code"`
	Path     Path     `json:"path"`
	Expected string   `json:"expected,omitempty"`
	Source   Source   `json:"source"`
	Related  []Source `json:"related,omitempty"`
}

func (d Diagnostic) String() string {
	var b strings.Builder

	if d.Source == (Source{}) {
		fmt.Fprintf(&b, "%s: %s", d.Level, d.Code)
	} else {
		fmt.Fprintf(&b, "%s: %s: %s", d.Level, d.Source, d.Code)
	}

	if len(d.Path) > 0 {
		fmt.Fprintf(&b, " at %s", d.Path)
	}

	if d.Expected != "" {
		fmt.Fprintf(&b, " (expected %s)", d.Expected)
	}

	for _, r := range d.Related {
		fmt.Fprintf(&b, "; see %s", r)
	}

	return b.String()
}

// Diagnostics is an ordered list of findings.
type Diagnostics []Diagnostic

// MaxDiagnostics caps the reported findings; one further entry with
// CodeTooManyDiagnostics says that more exist.
const MaxDiagnostics = 100

// HasErrors reports whether any finding is an error.
func (ds Diagnostics) HasErrors() bool {
	for _, d := range ds {
		if d.Level == LevelError {
			return true
		}
	}

	return false
}

// sorted orders findings by file, position, path and code, then applies
// the cap unless uncapped. The result is deterministic for equal input.
func (ds Diagnostics) sorted(uncapped bool) Diagnostics {
	out := append(Diagnostics(nil), ds...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Source.File != b.Source.File {
			return a.Source.File < b.Source.File
		}

		if a.Source.Line != b.Source.Line {
			return a.Source.Line < b.Source.Line
		}

		if a.Source.Column != b.Source.Column {
			return a.Source.Column < b.Source.Column
		}

		if !a.Path.Equal(b.Path) {
			return lessPath(a.Path, b.Path)
		}

		if a.Code != b.Code {
			return a.Code < b.Code
		}

		return fmt.Sprint(a.Related) < fmt.Sprint(b.Related)
	})

	if len(out) > MaxDiagnostics && !uncapped {
		more := len(out) - MaxDiagnostics

		// It is an error only when one is among what it stands for.
		level := LevelWarning
		if out[MaxDiagnostics:].HasErrors() {
			level = LevelError
		}

		out = append(out[:MaxDiagnostics:MaxDiagnostics], Diagnostic{
			Level:    level,
			Code:     CodeTooManyDiagnostics,
			Expected: fmt.Sprintf("%d more not shown", more),
		})
	}

	return out
}

// WriteText writes one line per finding.
func (ds Diagnostics) WriteText(w io.Writer) error {
	for _, d := range ds {
		if _, err := fmt.Fprintln(w, d.String()); err != nil {
			return err
		}
	}

	return nil
}

// MarshalJSON renders an empty list as [] rather than null.
func (ds Diagnostics) MarshalJSON() ([]byte, error) {
	if ds == nil {
		return []byte("[]"), nil
	}

	return json.Marshal([]Diagnostic(ds))
}
