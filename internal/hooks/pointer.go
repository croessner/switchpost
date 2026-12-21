// Package hooks is the MTA side of MTA Hooks, draft-degennaro-mta-hooks-03:
// the hook state as generic JSON values, JSON Pointer (RFC 6901) and JSON
// Patch (RFC 6902) on it, grant matching (§4.1.2), patch validation
// (§§6.2–6.5) and the HTTP client with its registration lifecycle
// (§§3–5, 7). It knows nothing about SMTP sessions; receive builds the
// state and acts on the validated result.
package hooks

import (
	"errors"
	"strconv"
	"strings"
)

// Pointer is a parsed JSON Pointer: its reference tokens, unescaped.
type Pointer []string

var errPointer = errors.New("hooks: invalid JSON pointer")

// ParsePointer parses an RFC 6901 pointer; "" is the whole document.
func ParsePointer(s string) (Pointer, error) {
	if s == "" {
		return Pointer{}, nil
	}

	if s[0] != '/' {
		return nil, errPointer
	}

	parts := strings.Split(s[1:], "/")
	p := make(Pointer, len(parts))

	for i, t := range parts {
		// RFC 6901 §4: "~1" before "~0", and no other escape.
		for j := 0; j < len(t); j++ {
			if t[j] == '~' && (j+1 == len(t) || (t[j+1] != '0' && t[j+1] != '1')) {
				return nil, errPointer
			}
		}

		p[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
	}

	return p, nil
}

// String encodes the pointer.
func (p Pointer) String() string {
	var b strings.Builder

	for _, t := range p {
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1"))
	}

	return b.String()
}

// child returns p with one more token.
func (p Pointer) child(t string) Pointer {
	c := make(Pointer, len(p)+1)
	copy(c, p)
	c[len(p)] = t

	return c
}

// hasPrefix reports whether q is p or below it.
func (p Pointer) hasPrefix(q Pointer) bool {
	if len(q) > len(p) {
		return false
	}

	for i := range q {
		if p[i] != q[i] {
			return false
		}
	}

	return true
}

// index parses an array index token (RFC 6901 §4: no leading zeros).
func index(t string, n int, appendOK bool) (int, bool) {
	if t == "-" && appendOK {
		return n, true
	}

	if t == "" || (len(t) > 1 && t[0] == '0') {
		return 0, false
	}

	for _, c := range t {
		if c < '0' || c > '9' {
			return 0, false
		}
	}

	i, err := strconv.Atoi(t)
	if err != nil || i > n || (i == n && !appendOK) {
		return 0, false
	}

	return i, true
}
