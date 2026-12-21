package config

import (
	"fmt"
	"regexp"
	"time"
)

// Duration is a positive span written as one or more <integer><unit>
// groups with the units ms, s, m and h, such as "30s" or "1h30m".
type Duration time.Duration

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

var durationGrammar = regexp.MustCompile(`^([0-9]{1,9}(ms|s|m|h))+$`)

func parseDuration(s string) (Duration, bool) {
	if !durationGrammar.MatchString(s) {
		return 0, false
	}

	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false
	}

	return Duration(d), true
}

// Ref names a block elsewhere in the configuration, such as a route.
type Ref string

// Secret is a protected value. The configuration holds only a reference
// "${file:/absolute/path}"; the content is read at activation by the role
// that needs it. Every rendering is redacted, including the path, which
// may itself reveal deployment details.
//
// The path sits behind a pointer: fmt does not call Secret's redacting
// methods when it reaches a Secret through an unexported field, but below
// the top level it prints a pointer as an address, never its target.
type Secret struct {
	ref *secretRef
}

type secretRef struct{ path string }

func newSecret(path string) Secret { return Secret{ref: &secretRef{path: path}} }

// SecretFile references a protected file, as "${file:path}" does, for a
// model built in code (tests and tools). path must be absolute.
func SecretFile(path string) Secret { return newSecret(path) }

// IsSet reports whether a reference was configured.
func (s Secret) IsSet() bool { return s.ref != nil }

// FilePath returns the referenced file for the role that activates it. It
// must never be logged or rendered.
func (s Secret) FilePath() string {
	if s.ref == nil {
		return ""
	}

	return s.ref.path
}

const redacted = "<protected>"

func (s Secret) String() string { return redacted }

// GoString redacts %#v.
func (s Secret) GoString() string { return redacted }

// Format redacts every verb.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalText redacts text and JSON encodings.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON redacts JSON encodings.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
