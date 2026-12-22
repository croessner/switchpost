package cleanup

import (
	"bytes"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// MIME structure bounds of mimeScanner. Structure beyond them, or a
// Content-Type the scanner cannot read, counts as internationalized: the
// scanner cannot tell, and judging it so never lets a UTF-8 header field
// reach a peer without SMTPUTF8.
const (
	maxMIMEDepth = 100
	maxMIMELine  = 1000 // octets of a line kept for boundary comparison
	maxMIMEField = 4096 // octets of an unfolded Content-Type or TLS-Required field
)

// mimeBound is one open multipart: its boundary, whether it is a digest
// (whose parts default to message/rfc822, RFC 2046 §5.1.5), and the
// encapsulation depth outside it.
type mimeBound struct {
	b      string
	digest bool
	depth  int
}

// mimeScanner finds non-ASCII octets in the header fields of MIME body
// parts and of encapsulated messages. Such a message is an
// internationalized message just like one with UTF-8 in its own header
// section, and may only travel as RFC 6531 allows (RFC 6532 §3.7); the
// header section itself is judged by headerScanner. The scanner follows
// multipart boundaries (RFC 2046 §5.1.1) and message/rfc822 and
// message/global parts, and reads the message's own TLS-Required field
// (RFC 8689 §3); it never changes the content. finish must run at the
// end of the content.
type mimeScanner struct {
	line    []byte
	line8   bool // a non-ASCII octet in the current line
	cut     bool // the current line is longer than maxMIMELine
	header  bool // in a header section
	top     bool // in the message's own header section
	started bool // the current header section has a field
	field   []byte
	over    bool // the current field exceeded a bound
	inCT    bool
	ctN     int // Content-Type fields in the current header section
	inCTE   bool
	cte     string // the current header's Content-Transfer-Encoding
	inTLS   bool   // the current field is the message's own TLS-Required
	tlsN    int    // TLS-Required fields in the message's own header
	tlsNo   bool   // one of them reads No, whole
	bound   string
	digest  bool // the current header's type is multipart/digest
	message bool // the current header's type encapsulates a message
	bounds  []mimeBound
	depth   int // encapsulated messages open
	eight   bool
	// onField, when set, receives the text the content rules check:
	// every field of the message's own header section (textHeader),
	// every Content-* field of every header section (textMIME), each
	// unfolded, and every body line (textBody), each at most
	// maxMIMECheck octets; lineMax is then maxMIMECheck too.
	onField func(kind textKind, text string)
	lineMax int
	// fieldMax bounds a Content-Type, Content-Transfer-Encoding or
	// TLS-Required field the scanner reads: maxMIMEField, or
	// maxMIMECheck for the content rules, so that a long field does not
	// hide the parts behind it from them.
	fieldMax int
	// incomplete marks, per textKind, text the content rules could not
	// see whole: a field or line beyond maxMIMECheck, a structure the
	// scanner cannot follow, or the part and field budgets spent.
	incomplete [textBody + 1]bool
	parts      int    // body parts and encapsulated messages seen
	fields     int    // fields passed to onField
	inAll      bool   // the current field goes to onField
	inMIME     bool   // the current field is a Content-* field
	all        []byte // the current field for onField: name, colon, value
	// limits are smtpd.limits; beyond records content past one of them,
	// which refuses the message.
	limits cleanupwire.ParseLimits
	beyond bool
}

// Content rule bounds: the line and field octets a rule sees, and the
// body parts and fields of one message, nested ones included. Beyond
// them the inspection is incomplete and an applying rule refuses the
// message (ARCHITECTURE "Bounded parsing").
const (
	maxMIMECheck  = 16 << 10
	maxMIMEParts  = 1000
	maxMIMEFields = 10000
)

func newMIMEScanner(limits cleanupwire.ParseLimits) *mimeScanner {
	return &mimeScanner{limits: limits, header: true, top: true, line: make([]byte, 0, 128), lineMax: maxMIMELine, fieldMax: maxMIMEField}
}

// textKind is what a content rule checks: header fields, MIME header
// fields or body lines (Postfix header_checks, mime_header_checks,
// body_checks).
type textKind int

const (
	textHeader textKind = iota + 1
	textMIME
	textBody
)

// newMIMEFieldScanner is a scanner that passes the text the content
// rules check to onField.
func newMIMEFieldScanner(limits cleanupwire.ParseLimits, onField func(textKind, string)) *mimeScanner {
	m := newMIMEScanner(limits)
	m.onField, m.lineMax, m.fieldMax = onField, maxMIMECheck, maxMIMECheck

	return m
}

// scan consumes content; lines end at LF. A nil scanner reads nothing.
func (m *mimeScanner) scan(p []byte) {
	for m != nil && len(p) > 0 {
		i := bytes.IndexByte(p, '\n')

		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}

		m.add(chunk)

		if i < 0 {
			return
		}

		m.endLine()

		p = p[i+1:]
	}
}

// finish ends the content: a last line without its end and a header
// section without a separator still count (RFC 5322 §3.5 allows a
// message of header fields only).
func (m *mimeScanner) finish() {
	if m == nil {
		return
	}

	if len(m.line) > 0 || m.line8 {
		m.endLine()
	}

	if m.header {
		m.endField()
	}
}

func (m *mimeScanner) add(b []byte) {
	if !m.line8 {
		for _, c := range b {
			if c >= 0x80 {
				m.line8 = true

				break
			}
		}
	}

	room := max(m.lineMax-len(m.line), 0)
	m.line = append(m.line, b[:min(room, len(b))]...)
	m.cut = m.cut || len(b) > room
}

func (m *mimeScanner) endLine() {
	line := bytes.TrimSuffix(m.line, []byte("\r"))

	if m.header {
		m.headerLine(line)
	} else {
		m.bodyLine(line)
	}

	m.line, m.line8, m.cut = m.line[:0], false, false
}

func (m *mimeScanner) headerLine(line []byte) {
	switch {
	case len(line) == 0:
		m.endHeader()

		return
	case (line[0] == ' ' || line[0] == '\t') && m.started:
		m.keep(line)
	default:
		colon := bytes.IndexByte(line, ':')
		// Obsolete syntax allows white space before the colon (RFC 5322
		// §4.5.3); receivers trim it, so the scanner does too.
		name := bytes.TrimRight(line[:max(colon, 0)], " \t")
		if len(name) == 0 || bytes.ContainsAny(name, " \t") {
			m.notField(line)

			return
		}

		m.startField(name)
		m.keep(line[colon+1:])
	}

	if m.line8 && !m.top {
		m.eight = true
	}
}

// notField ends a header section at a line that is no field: the
// section ends without a separator and this line is body.
func (m *mimeScanner) notField(line []byte) {
	// The field before this line goes to the rules first.
	m.endField()

	if m.cut && m.onField != nil {
		// A name longer than the line limit hides its colon: what
		// follows may be fields the rules never see.
		m.incomplete[textHeader] = m.incomplete[textHeader] || m.top
		m.structureIncomplete()
	}

	m.endHeader()
	m.bodyLine(line)
}

// startField begins a field of the given name.
func (m *mimeScanner) startField(name []byte) {
	m.endField()
	m.started = true
	m.inCT = strings.EqualFold(string(name), "Content-Type")
	m.inCTE = strings.EqualFold(string(name), "Content-Transfer-Encoding")
	m.inTLS = m.top && strings.EqualFold(string(name), "TLS-Required")
	m.field, m.over = m.field[:0], false
	m.inMIME = len(name) > 8 && strings.EqualFold(string(name[:8]), "Content-")
	m.inAll = m.onField != nil && (m.top || m.inMIME)

	if m.inAll {
		m.all = append(append(m.all[:0], name...), ':')
	}
}

// keep adds a line of the current field when it is one the scanner
// reads; a line cut at maxMIMELine or a field beyond maxMIMEField marks
// the field incomplete.
func (m *mimeScanner) keep(line []byte) {
	if m.inAll {
		if m.cut || len(m.all)+len(line) > maxMIMECheck {
			m.fieldIncomplete()
		}

		m.all = append(m.all, line[:min(len(line), max(maxMIMECheck-len(m.all), 0))]...)
	}

	if !m.inCT && !m.inCTE && !m.inTLS {
		return
	}

	if m.cut || len(m.field)+len(line) > m.fieldMax {
		m.over = true

		return
	}

	m.field = append(m.field, line...)
}

// endField reads the type of a Content-Type, its transfer encoding, or
// the value of the message's TLS-Required field. An incomplete field
// never grants the TLS exception, and a type the scanner cannot read
// counts as internationalized, as does a second Content-Type in one
// header section: receivers differ in which one they honour.
func (m *mimeScanner) endField() {
	if m.inAll {
		if m.fields++; m.fields > maxMIMEFields {
			m.fieldIncomplete()
		}

		if m.top {
			m.dispatch(textHeader, string(m.all))
		}

		if m.inMIME {
			m.dispatch(textMIME, string(m.all))
		}

		m.inAll = false
	}

	switch {
	case m.inTLS:
		m.tlsN++
		m.tlsNo = m.tlsNo || (!m.over && tlsRequiredNo(m.field))
	case m.inCTE:
		m.cte = transferEncoding(string(m.field))
		m.eight = m.eight || m.over
	case m.inCT:
		m.endContentType()
	}

	m.inCT, m.inCTE, m.inTLS, m.over = false, false, false, false
}

// endContentType reads the current header section's type.
func (m *mimeScanner) endContentType() {
	known := false

	if m.ctN++; m.ctN == 1 && !m.over {
		if len(m.field) > m.limits.BoundaryBytes {
			_, params, _ := parseContentType(string(m.field))
			m.beyond = m.beyond || len(params["boundary"]) > m.limits.BoundaryBytes
		}

		m.bound, m.digest, m.message, known = contentType(string(m.field), m.limits.BoundaryBytes)
	}

	if !known {
		m.eight = true
		m.structureIncomplete()
	}
}

// transferEncoding reads the mechanism of a Content-Transfer-Encoding
// value, comments removed (RFC 2045 §§5.1, 6.1); a
// value it cannot read is returned as "?", which no identity matches.
func transferEncoding(v string) string {
	parts, ok := mimeTokens(v)
	if !ok || len(parts) != 1 {
		return "?"
	}

	return strings.ToLower(strings.TrimSpace(parts[0].text))
}

// identityCTE reports a transfer encoding that leaves the octets as
// they are (RFC 2045 §6.1); an encoded composite body hides its header
// fields from the scanner.
func identityCTE(cte string) bool {
	return cte == "" || cte == "7bit" || cte == "8bit" || cte == "binary"
}

// tlsOptional reports a message tagged "TLS-Required: No": exactly one
// such field, as RFC 8689 §3 allows no second one; a message with two
// keeps the recipient domain's TLS policy. It is final after finish.
func (m *mimeScanner) tlsOptional() bool { return m.tlsN == 1 && m.tlsNo }

// tlsRequiredNo reports a TLS-Required value of No: [FWS] "No", the
// literal case-insensitive (RFC 8689 §3, RFC 5234 §2.3).
func tlsRequiredNo(v []byte) bool {
	return strings.EqualFold(strings.Trim(string(v), " \t\r\n"), "No")
}

func (m *mimeScanner) endHeader() {
	m.endField()

	bound, digest, message, cte := m.bound, m.digest, m.message, m.cte
	m.header, m.top, m.started, m.bound, m.digest, m.message = false, false, false, "", false, false
	m.ctN, m.cte = 0, ""

	switch {
	case (bound != "" || message) && !identityCTE(cte):
		// RFC 2045 §6.4 allows only identity encodings on composite
		// types, RFC 6532 §3.7 any on message/global: either way the
		// header fields inside are encoded, so the scanner cannot read
		// them. The level and an encapsulated message count all the same.
		m.eight = true
		m.nested(len(m.bounds) + m.depth + 1)

		if message && m.part() {
			m.structureIncomplete()
		}
	case bound != "":
		// Multipart and encapsulated levels share one nesting limit.
		if m.nested(len(m.bounds) + m.depth + 1) {
			m.eight = true
			m.structureIncomplete()

			return
		}

		m.bounds = append(m.bounds, mimeBound{b: bound, digest: digest, depth: m.depth})
	case message:
		// The body is a message: its header section follows directly.
		if m.depth++; m.nested(len(m.bounds) + m.depth) {
			m.eight = true
			m.structureIncomplete()

			return
		}

		// An encapsulated message counts as a part.
		if m.part() {
			m.structureIncomplete()
		}

		m.header = true
	}
}

// nested checks a level of nesting: past smtpd.max_mime_depth the message
// is refused, past maxMIMEDepth the scanner cannot follow either.
func (m *mimeScanner) nested(level int) bool {
	m.beyond = m.beyond || level > m.limits.MIMEDepth

	return level > maxMIMEDepth
}

// part counts a body part or encapsulated message and reports whether the
// content rules have seen their share.
func (m *mimeScanner) part() bool {
	m.parts++
	m.beyond = m.beyond || m.parts > m.limits.MIMEParts

	return m.parts > maxMIMEParts
}

func (m *mimeScanner) bodyLine(line []byte) {
	if m.onField != nil {
		if m.cut {
			m.incomplete[textBody] = true
		}

		m.dispatch(textBody, string(line))
	}

	if len(m.bounds) == 0 || !bytes.HasPrefix(line, []byte("--")) {
		return
	}

	// RFC 2046 §5.1.1: a delimiter may carry trailing white space.
	line = bytes.TrimRight(line[2:], " \t")

	for i := len(m.bounds) - 1; i >= 0; i-- {
		b := m.bounds[i]

		switch {
		case string(line) == b.b:
			// A new part: messages opened inside the previous one end; a
			// digest's part is a message unless its header says otherwise.
			m.bounds, m.depth, m.header, m.message = m.bounds[:i+1], b.depth, true, b.digest

			if m.part() {
				m.structureIncomplete()
			}

			return
		case len(line) == len(b.b)+2 && string(line[:len(b.b)]) == b.b && string(line[len(b.b):]) == "--":
			// The next delimiter of an enclosing boundary restores the
			// depth; nothing opens before it.
			m.bounds = m.bounds[:i]

			return
		}
	}
}

// contentType reads a Content-Type value: the boundary of a multipart
// type and whether it is a digest, or whether the type encapsulates a
// message (RFC 2046 §§5.1, 5.2; RFC 6532 §3.7). known is false for a
// value the scanner cannot read, such as a multipart type without a
// usable boundary.
func contentType(v string, longest int) (bound string, digest, message, known bool) {
	media, params, ok := parseContentType(v)

	switch {
	case !ok:
		return "", false, false, false
	case media == "message/rfc822" || media == "message/global":
		return "", false, true, true
	case !strings.HasPrefix(media, "multipart/"):
		return "", false, false, true
	}

	// A boundary in RFC 2231 form (boundary*, boundary*0) or with a quoted
	// name is one the scanner does not decode; other parameters in those
	// forms, such as name*, do not matter here.
	for k := range params {
		if strings.HasPrefix(strings.Trim(k, `"`), "boundary*") || strings.Contains(k, `"`) {
			return "", false, false, false
		}
	}

	b := params["boundary"]
	if b == "" || len(b) > longest {
		return "", false, false, false
	}

	return b, media == "multipart/digest", false, true
}

// parseContentType splits a Content-Type value into its lower-case media
// type and parameters (RFC 2045 §5.1): comments are removed and quoted
// strings decoded with their quoted pairs. Parameter names keep an RFC
// 2231 star or a quote for contentType to judge; a value it cannot read
// makes ok false.
func parseContentType(v string) (string, map[string]string, bool) {
	parts, ok := mimeTokens(v)
	if !ok || len(parts) == 0 {
		return "", nil, false
	}

	media := strings.ToLower(strings.TrimSpace(parts[0].text))
	params := map[string]string{}

	for _, p := range parts[1:] {
		if strings.TrimSpace(p.text) == "" {
			continue
		}

		name, value, found := strings.Cut(p.text, "=")
		name = strings.ToLower(strings.TrimSpace(name))

		if !found || name == "" {
			return "", nil, false
		}

		params[name] = strings.TrimSpace(value)
	}

	return media, params, true
}

// mimeToken is one semicolon-separated piece of a field value.
type mimeToken struct{ text string }

// mimeTokens removes comments, decodes quoted strings and splits at
// semicolons outside them (RFC 2045 §5.1, RFC 5322 §3.2.4). A quote is
// recorded as a literal '"' in a name, which parseContentType refuses;
// in a value the decoded content stands alone. ok is false for an
// unterminated quoted string or comment.
func mimeTokens(v string) ([]mimeToken, bool) {
	t := &tokenizer{}

	for i := 0; i < len(v); i++ {
		switch {
		case t.quoted:
			i = t.inQuote(v, i)
		case t.comment > 0:
			i = t.inComment(v, i)
		default:
			t.plain(v[i])
		}
	}

	if t.quoted || t.comment > 0 {
		return nil, false
	}

	return append(t.out, mimeToken{t.cur.String()}), true
}

// tokenizer is the state of mimeTokens.
type tokenizer struct {
	out     []mimeToken
	cur     strings.Builder
	quoted  bool
	comment int
	inValue bool
}

// inQuote handles v[i] inside a quoted string and returns the last index
// it consumed.
func (t *tokenizer) inQuote(v string, i int) int {
	switch v[i] {
	case '\\':
		if i+1 < len(v) {
			i++
			t.cur.WriteByte(v[i])
		}
	case '"':
		t.quoted = false
	default:
		t.cur.WriteByte(v[i])
	}

	return i
}

// inComment handles v[i] inside a comment, which nests (RFC 5322 §3.2.2).
func (t *tokenizer) inComment(v string, i int) int {
	switch v[i] {
	case '\\':
		i++
	case '(':
		t.comment++
	case ')':
		t.comment--
	}

	return i
}

func (t *tokenizer) plain(c byte) {
	switch c {
	case '(':
		t.comment++
	case '"':
		t.quoted = true

		if !t.inValue {
			t.cur.WriteByte('"')
		}
	case ';':
		t.out = append(t.out, mimeToken{t.cur.String()})
		t.cur.Reset()
		t.inValue = false
	default:
		t.inValue = t.inValue || c == '='
		t.cur.WriteByte(c)
	}
}

// fieldIncomplete marks the current field as not seen whole by the
// rules of its kinds.
func (m *mimeScanner) fieldIncomplete() {
	m.incomplete[textMIME] = m.incomplete[textMIME] || m.inMIME
	m.incomplete[textHeader] = m.incomplete[textHeader] || m.top
}

// structureIncomplete marks a MIME structure the scanner cannot follow:
// the parts behind it stay unseen by the MIME header and body rules.
func (m *mimeScanner) structureIncomplete() {
	if m.onField != nil {
		m.incomplete[textMIME], m.incomplete[textBody] = true, true
	}
}

// dispatch passes text to the content rules unless their kind is
// already incomplete: such a rule refuses the message anyway, so no
// more lookups are spent on it.
func (m *mimeScanner) dispatch(kind textKind, text string) {
	if !m.incomplete[kind] {
		m.onField(kind, text)
	}
}
