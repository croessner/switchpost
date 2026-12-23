// Package authres reads and writes the value of an Authentication-Results
// field (RFC 8601 §2.2). It decides nothing about trust: whoever calls it
// knows who wrote the field.
package authres

import (
	"errors"
	"slices"
	"strings"
)

// Result is one method's result.
type Result struct {
	Method, Value string
	Props         []Prop
}

// Prop is a property of a result, such as header.d=example.org.
type Prop struct{ Type, Name, Value string }

// Prop returns the value of a property, empty without one.
func (r Result) Prop(kind, name string) string {
	i := slices.IndexFunc(r.Props, func(p Prop) bool { return p.Type == kind && p.Name == name })
	if i < 0 {
		return ""
	}

	return r.Props[i].Value
}

// ErrSyntax is a value outside the grammar.
var ErrSyntax = errors.New("authres: malformed Authentication-Results")

// maxResults bounds the results of one field.
const maxResults = 64

// AuthservID is the authserv-id a value starts with, empty when it has none.
func AuthservID(v string) string {
	s := &scanner{v: v}

	id, _ := s.value(";")

	return id
}

// SameAuthserv compares authserv-ids without regard to case or one trailing
// dot; an empty one equals nothing.
func SameAuthserv(a, b string) bool {
	return a != "" && strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// Parse reads a value: the authserv-id and the results, whose methods, values
// and property names come back in lower case. Comments and reasons are left
// out. "none" gives no result.
func Parse(v string) (string, []Result, error) {
	s := &scanner{v: v}

	id, ok := s.value(";")
	if !ok || id == "" {
		return "", nil, ErrSyntax
	}

	// An optional version, of which only 1 exists.
	if s.skip(); !s.done() && s.v[0] != ';' {
		if version, ok := s.value(";"); !ok || version != "1" {
			return "", nil, ErrSyntax
		}
	}

	out, ok := s.results()
	if !ok {
		return "", nil, ErrSyntax
	}

	return id, out, nil
}

// results reads the results behind the authserv-id.
func (s *scanner) results() ([]Result, bool) {
	var (
		out  []Result
		none bool
	)

	for s.skip(); !s.done(); s.skip() {
		if s.v[0] != ';' {
			return nil, false
		}

		s.v = s.v[1:]

		if s.skip(); s.done() {
			break // a trailing semicolon, which many write
		}

		r, ok := s.result()
		if !ok || none || len(out) == maxResults || r.Method == "" && len(out) > 0 {
			return nil, false // "none" stands alone
		}

		if none = r.Method == ""; !none {
			out = append(out, r)
		}
	}

	return out, true
}

// String writes a result without comments: a value that is no token is quoted.
func (r Result) String() string {
	var b strings.Builder

	b.WriteString(r.Method + "=" + r.Value)

	for _, p := range r.Props {
		b.WriteString(" " + p.Type + "." + p.Name + "=" + quoted(p.Value))
	}

	return b.String()
}

// scanner reads tokens between white space and comments (CFWS).
type scanner struct{ v string }

func (s *scanner) done() bool { return s.v == "" }

// skip passes white space and comments. An unterminated comment stays, which no
// caller takes for a token.
func (s *scanner) skip() {
	for {
		s.v = strings.TrimLeft(s.v, " \t\r\n")

		n := comment(s.v)
		if n == 0 {
			return
		}

		s.v = s.v[n:]
	}
}

// comment is the length of the comment v starts with, 0 without a whole one.
func comment(v string) int {
	if !strings.HasPrefix(v, "(") {
		return 0
	}

	depth := 0

	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}

	return 0
}

// value reads a token or a quoted string up to white space, a comment or one of
// stop.
func (s *scanner) value(stop string) (string, bool) {
	s.skip()

	if strings.HasPrefix(s.v, `"`) {
		return s.quoted()
	}

	i := strings.IndexAny(s.v, stop+" \t\r\n()\"")
	if i < 0 {
		i = len(s.v)
	}

	v := s.v[:i]
	s.v = s.v[i:]

	return v, v != ""
}

func (s *scanner) quoted() (string, bool) {
	var b strings.Builder

	for i := 1; i < len(s.v); i++ {
		switch s.v[i] {
		case '"':
			s.v = s.v[i+1:]

			return b.String(), true
		case '\\':
			if i++; i == len(s.v) {
				return "", false
			}
		}

		b.WriteByte(s.v[i])
	}

	return "", false
}

// equals passes "=" between white space and comments.
func (s *scanner) equals() bool {
	s.skip()

	if !strings.HasPrefix(s.v, "=") {
		return false
	}

	s.v = s.v[1:]

	return true
}

// result reads one methodspec with its reason and properties; "none" is a
// result without a method.
func (s *scanner) result() (Result, bool) {
	var r Result

	name, ok := s.value("=;/")
	if !ok {
		return r, false
	}

	if s.skip(); s.done() || s.v[0] == ';' {
		return r, strings.EqualFold(name, "none")
	}

	// The method's version.
	if s.v[0] == '/' {
		s.v = s.v[1:]

		if version, ok := s.value("=;"); !ok || version != "1" {
			return r, false
		}
	}

	if !s.equals() {
		return r, false
	}

	value, ok := s.value("=;")
	if !ok || !keyword(name) || !keyword(value) {
		return r, false
	}

	r.Method, r.Value = strings.ToLower(name), strings.ToLower(value)

	for s.skip(); !s.done() && s.v[0] != ';'; s.skip() {
		p, ok := s.property()
		if !ok {
			return r, false
		}

		if p.Type != "" {
			r.Props = append(r.Props, p)
		}
	}

	return r, true
}

// property reads ptype.property=value, or a reason, which comes back empty.
func (s *scanner) property() (Prop, bool) {
	kind, ok := s.value(".=;")
	if !ok {
		return Prop{}, false
	}

	p := Prop{Type: strings.ToLower(kind)}

	// White space and comments may stand around the dot.
	s.skip()

	dotted := strings.HasPrefix(s.v, ".")
	if dotted {
		s.v = s.v[1:]

		name, ok := s.value(".=;")
		if !ok || !keyword(kind) || !keyword(name) {
			return Prop{}, false
		}

		p.Name = strings.ToLower(name)
	}

	if !s.equals() {
		return Prop{}, false
	}

	if p.Value, ok = s.value(";"); !ok || !printable(p.Value) {
		return Prop{}, false
	}

	if !dotted {
		return Prop{}, p.Type == "reason" || p.Type == "action"
	}

	return p, true
}

func keyword(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}

func printable(s string) bool {
	return len(s) <= 512 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// quoted is v as a token, or as a quoted string where it is none. An address
// stays bare, as RFC 8601 writes it.
func quoted(v string) string {
	if v != "" && !strings.ContainsAny(v, " \t()<>,;:\\\"/[]?=") {
		return v
	}

	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}
