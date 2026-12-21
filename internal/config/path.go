package config

import (
	"strconv"
	"strings"
)

// Path addresses one value as a list of complete segments. A segment is a
// canonical module key such as "smtpd.port", a literal free name such as
// "mx.kunde.example" or "2001:db8::25", or the decimal index of a list
// element. Segments are never split on dots, so free names keep their
// literal form through loading, diagnostics and output.
type Path []string

// Child returns a new path with seg appended.
func (p Path) Child(seg string) Path {
	out := make(Path, len(p), len(p)+1)
	copy(out, p)

	return append(out, seg)
}

// Index returns a new path with list index i appended.
func (p Path) Index(i int) Path {
	return p.Child(strconv.Itoa(i))
}

// String renders the path for people. Segments are joined with "/"; a
// segment that is empty or contains '/', '"', '\', a space or a control
// character is double-quoted with Go escapes, so every rendering maps back
// to exactly one segment list.
func (p Path) String() string {
	if len(p) == 0 {
		return "/"
	}

	var b strings.Builder

	for i, s := range p {
		if i > 0 {
			b.WriteByte('/')
		}

		if needsQuote(s) {
			b.WriteString(strconv.Quote(s))
		} else {
			b.WriteString(s)
		}
	}

	return b.String()
}

func needsQuote(s string) bool {
	if s == "" {
		return true
	}

	for _, r := range s {
		if r == '/' || r == '"' || r == '\\' || r <= ' ' || r == 0x7f {
			return true
		}
	}

	return false
}

// Equal reports whether two paths have the same segments.
func (p Path) Equal(q Path) bool {
	if len(p) != len(q) {
		return false
	}

	for i := range p {
		if p[i] != q[i] {
			return false
		}
	}

	return true
}

// HasPrefix reports whether q is a prefix of p.
func (p Path) HasPrefix(q Path) bool {
	return len(q) <= len(p) && p[:len(q)].Equal(q)
}
