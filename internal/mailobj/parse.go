// Package mailobj describes a message as the Email object of RFC 8621 §4, as
// MTA Hooks scanners see it (draft-degennaro-mta-hooks-03 §5.5), and builds
// the message a scanner's changes ask for. Parsing never fails: what a
// message does not say clearly is described as its text.
package mailobj

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
)

// Structure beyond these bounds is one opaque part: a scanner still gets its
// octets.
const (
	maxDepth = 100
	maxParts = 10000
)

// Field is a header field: its name and the raw value after the colon,
// without the last line end (RFC 8621 §4.1.2.1).
type Field struct {
	Name, Value string
	raw         string // its octets with the line end; empty for a new field
}

// Message is a parsed message. Its parts refer to the raw octets.
type Message struct {
	raw   []byte
	root  *part
	count int
	leafs int
}

// part is a body part: raw[start:body] is its header section with the empty
// line, raw[body:end] its content.
type part struct {
	id               string // empty for a multipart
	start, body, end int
	fields           []Field
	kind             string // lower-case type/subtype
	params           map[string]string
	subs             []*part
	multi            bool
	// open and close are the ends of the delimiter lines around the parts
	// of a multipart: subs[i] is preceded by raw[open[i][0]:open[i][1]].
	open     [][2]int
	epilogue int
	decoded  *decoded // the content once asked for
}

type decoded struct {
	content []byte
	problem bool
}

// Parse reads the structure of a message.
func Parse(raw []byte) *Message {
	m := &Message{raw: raw}
	m.root = m.part(0, len(raw), "text/plain", 0)

	return m
}

// Raw is the message octet for octet.
func (m *Message) Raw() []byte { return m.raw }

// Size is the message's size in octets.
func (m *Message) Size() int64 { return int64(len(m.raw)) }

func (m *Message) part(start, end int, def string, depth int) *part {
	m.count++

	p := &part{start: start, end: end}
	p.fields, p.body = header(m.raw, start, end)
	p.kind, p.params = contentType(p.get("Content-Type"), def)

	if b := p.params["boundary"]; strings.HasPrefix(p.kind, "multipart/") && b != "" && depth < maxDepth && identity(p.cte()) {
		m.split(p, b, depth)
	}

	if !p.multi {
		m.leafs++
		p.id = strconv.Itoa(m.leafs)

		// A multipart without readable parts is text (RFC 2046 §5.1 gives it
		// no other meaning).
		if strings.HasPrefix(p.kind, "multipart/") {
			p.kind = "text/plain"
		}
	}

	return p
}

// split finds the parts of a multipart (RFC 2046 §5.1.1): the line end before
// a delimiter belongs to the delimiter.
func (m *Message) split(p *part, boundary string, depth int) {
	sub := "text/plain"
	if p.kind == "multipart/digest" {
		sub = "message/rfc822"
	}

	prev, at := -1, p.body

	closePart := func(line int) bool {
		if prev < 0 {
			return true
		}

		end := line
		if end-2 >= prev && m.raw[end-1] == '\n' && m.raw[end-2] == '\r' {
			end -= 2
		} else if end-1 >= prev && m.raw[end-1] == '\n' {
			end--
		}

		if m.count >= maxParts {
			return false
		}

		p.subs = append(p.subs, m.part(prev, max(prev, end), sub, depth+1))

		return true
	}

	for at < p.end {
		next := p.end
		if i := bytes.IndexByte(m.raw[at:p.end], '\n'); i >= 0 {
			next = at + i + 1
		}

		if rest, ok := delimiter(m.raw[at:next], boundary); ok {
			if !closePart(at) {
				break
			}

			if rest == "--" {
				p.epilogue, prev = at, -1

				break
			}

			prev = next
			p.open = append(p.open, [2]int{at, next})
		}

		at = next
	}

	if prev >= 0 {
		closePart(p.end) // never closed: the last part runs to the end
	}

	p.open = p.open[:len(p.subs)]
	p.multi = len(p.subs) > 0
}

// delimiter reports a boundary line, with "--" for the closing one.
func delimiter(line []byte, boundary string) (string, bool) {
	rest, ok := bytes.CutPrefix(line, []byte("--"+boundary))
	if !ok {
		return "", false
	}

	switch s := strings.TrimRight(string(rest), " \t\r\n"); s {
	case "", "--":
		return s, true
	default:
		return "", false
	}
}

// header reads the fields of raw[start:end] and where the content begins. A
// line that is no field ends the section, and belongs to the content.
func header(raw []byte, start, end int) ([]Field, int) {
	var out []Field

	at := start

	for at < end {
		next := end
		if i := bytes.IndexByte(raw[at:end], '\n'); i >= 0 {
			next = at + i + 1
		}

		line := string(bytes.TrimSuffix(bytes.TrimSuffix(raw[at:next], []byte("\n")), []byte("\r")))

		switch name, value, ok := strings.Cut(line, ":"); {
		case line == "":
			return out, next
		case (line[0] == ' ' || line[0] == '\t') && len(out) > 0:
			out[len(out)-1].Value += "\r\n" + line
			out[len(out)-1].raw += string(raw[at:next])
		case !ok || strings.TrimRight(name, " \t") == "" || strings.ContainsAny(strings.TrimRight(name, " \t"), " \t"):
			return out, at
		default:
			out = append(out, Field{Name: strings.TrimRight(name, " \t"), Value: value, raw: string(raw[at:next])})
		}

		at = next
	}

	return out, end
}

// get is the raw value of the last field of a name (RFC 8621 §4.1.3).
func (p *part) get(name string) string {
	for _, f := range slices.Backward(p.fields) {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}

	return ""
}

func (p *part) cte() string {
	return strings.ToLower(strings.TrimSpace(uncomment(p.get("Content-Transfer-Encoding"))))
}

func identity(cte string) bool {
	return cte == "" || cte == "7bit" || cte == "8bit" || cte == "binary"
}

// contentType reads a Content-Type or Content-Disposition value leniently.
func contentType(v, def string) (string, map[string]string) {
	if v = strings.TrimSpace(unfold(v)); v == "" {
		return def, nil
	}

	kind, params, err := mime.ParseMediaType(v)
	if err != nil || kind == "" {
		head, _, _ := strings.Cut(v, ";")
		if kind = strings.ToLower(strings.TrimSpace(uncomment(head))); !strings.Contains(def, "/") || token(kind) {
			return kind, params
		}

		return def, params
	}

	if strings.Contains(def, "/") && !strings.Contains(kind, "/") {
		return def, params
	}

	return kind, params
}

func token(kind string) bool {
	a, b, ok := strings.Cut(kind, "/")

	return ok && a != "" && b != "" && !strings.ContainsAny(kind, " \t\"(),:;<=>?@[\\]")
}

// uncomment removes parenthesized comments outside quotes.
func uncomment(v string) string {
	var b strings.Builder

	depth, quoted := 0, false

	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '\\' && i+1 < len(v):
			if depth == 0 {
				b.WriteString(v[i : i+2])
			}

			i++
		case c == '"' && depth == 0:
			quoted = !quoted

			b.WriteByte(c)
		case c == '(' && !quoted:
			depth++
		case c == ')' && !quoted && depth > 0:
			depth--
		case depth == 0:
			b.WriteByte(c)
		}
	}

	return b.String()
}

func unfold(v string) string {
	return strings.NewReplacer("\r\n", "", "\n", "").Replace(v)
}

// blob is the part's content without its transfer encoding; problem reports
// an encoding that is unknown or broken.
func (m *Message) blob(p *part) (content []byte, problem bool) {
	if p.decoded == nil {
		content, problem = m.decode(p)
		p.decoded = &decoded{content, problem}
	}

	return p.decoded.content, p.decoded.problem
}

func (m *Message) decode(p *part) (content []byte, problem bool) {
	raw := m.raw[p.body:p.end]

	switch cte := p.cte(); cte {
	case "base64":
		return unbase64(raw)
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))

		return out, err != nil
	default:
		return raw, !identity(cte)
	}
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// unbase64 decodes what it can: characters outside the alphabet are skipped
// (RFC 2045 §6.8).
func unbase64(raw []byte) ([]byte, bool) {
	clean := make([]byte, 0, len(raw))
	problem := false

	for _, c := range raw {
		switch {
		case strings.IndexByte(alphabet, c) >= 0:
			clean = append(clean, c)
		case strings.IndexByte("= \t\r\n", c) < 0:
			problem = true
		}
	}

	if len(clean)%4 == 1 {
		clean, problem = clean[:len(clean)-1], true
	}

	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(clean)))
	n, err := base64.RawStdEncoding.Decode(out, clean)

	return out[:n], problem || err != nil
}

// text is a text part's value: decoded, as UTF-8 with LF line ends (RFC 8621
// §4.1.4), and whether anything could not be decoded.
func (m *Message) text(p *part) (string, bool) {
	b, problem := m.blob(p)
	s, bad := decodeCharset(p.params["charset"], b)

	return strings.ReplaceAll(s, "\r\n", "\n"), problem || bad
}

func decodeCharset(name string, b []byte) (string, bool) {
	switch strings.ToLower(name) {
	case "", "us-ascii", "ascii", "utf-8", "utf8":
		if utf8.Valid(b) {
			return string(b), false
		}

		return strings.ToValidUTF8(string(b), "\ufffd"), true
	}

	enc, err := htmlindex.Get(name)
	if err != nil {
		return strings.ToValidUTF8(string(b), "\ufffd"), true
	}

	out, err := enc.NewDecoder().Bytes(b)
	if err != nil {
		return strings.ToValidUTF8(string(b), "\ufffd"), true
	}

	return string(out), bytes.ContainsRune(out, utf8.RuneError)
}
