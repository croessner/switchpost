package mailobj

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrInvalid marks a change that yields no well-formed message (draft-03
// §9.7).
var ErrInvalid = errors.New("mailobj: invalid change")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Equal compares two JSON values; hooks.Equal in use.
type Equal func(a, b any) bool

// builder writes the message that a changed Email object describes. What the
// change leaves alone keeps its octets, transfer encoding included (draft-03
// §5.5).
type builder struct {
	m     *Message
	equal Equal
	// values are the bodyValues whose text changed or that are new.
	values map[string]string
	fields []Field // the header section to write; nil for the original one
	parts  map[string]*part
	multis []*part // multiparts in order, for matching
	count  int
}

// Change builds the message for the object after, which a scanner made from
// before (Object with at least the changed members). headers, bodyValues and
// bodyStructure may differ; the caller refuses changes elsewhere and checks
// header fields.
func (m *Message) Change(before, after map[string]any, equal Equal) ([]byte, error) {
	if !slices.ContainsFunc([]string{"headers", "bodyValues", "bodyStructure"}, func(k string) bool { return !equal(before[k], after[k]) }) {
		return m.raw, nil
	}

	b := &builder{m: m, equal: equal, values: map[string]string{}, parts: map[string]*part{}}

	for p := range m.leaves() {
		b.parts[p.id] = p
	}

	b.collect(m.root)

	if !equal(before["headers"], after["headers"]) {
		b.fields = matchFields(m.root.fields, after["headers"])
	}

	if err := b.readValues(before["bodyValues"], after["bodyValues"]); err != nil {
		return nil, err
	}

	if s := after["bodyStructure"]; s != nil && !equal(before["bodyStructure"], s) {
		return b.restructure(s)
	}

	for id := range b.values {
		if p := b.parts[id]; p == nil || !strings.HasPrefix(p.kind, "text/") {
			return nil, invalid("a value for no text part")
		}
	}

	head, body, err := b.rebuild(m.root)
	if err != nil {
		return nil, err
	}

	return b.finish(head, body), nil
}

func (b *builder) collect(p *part) {
	if p.multi {
		b.multis = append(b.multis, p)
		for _, s := range p.subs {
			b.collect(s)
		}
	}
}

// matchFields keeps a field the change left as it was with its octets.
func matchFields(old []Field, list any) []Field {
	hs, _ := list.([]any)
	used := make([]bool, len(old))
	out := make([]Field, 0, len(hs))

	for _, h := range hs {
		m, _ := h.(map[string]any)
		name, _ := m["name"].(string)
		value, _ := m["value"].(string)
		f := Field{Name: name, Value: value}

		for i, o := range old {
			if !used[i] && o.Name == name && text(o.Value) == value {
				used[i], f = true, o

				break
			}
		}

		out = append(out, f)
	}

	return out
}

// readValues takes the changed and the new texts.
func (b *builder) readValues(before, after any) error {
	if b.equal(before, after) || after == nil {
		return nil
	}

	old, _ := before.(map[string]any)

	now, ok := after.(map[string]any)
	if !ok {
		return invalid("bodyValues is not an object")
	}

	for id, v := range now {
		if b.equal(old[id], v) {
			continue
		}

		m, _ := v.(map[string]any)

		s, ok := m["value"].(string)
		if !ok || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return invalid("body value %q", id)
		}

		o, _ := old[id].(map[string]any)
		for k, x := range m {
			if k != "value" && !b.equal(cmp.Or[any](o[k], false), cmp.Or[any](x, false)) {
				return invalid("body value %q: %s cannot be changed", id, k)
			}
		}

		b.values[id] = s
	}

	return nil
}

// finish joins a header section with its body; the root's own fields count.
func (b *builder) finish(head []Field, body []byte) []byte {
	var out bytes.Buffer

	writeFields(&out, head)

	if out.Write(body); len(body) > 0 && !bytes.HasSuffix(body, []byte("\n")) {
		out.WriteString("\r\n")
	}

	return out.Bytes()
}

func writeFields(out *bytes.Buffer, fields []Field) {
	for _, f := range fields {
		if out.WriteString(f.raw); f.raw == "" {
			out.WriteString(f.Name + ":" + f.Value + "\r\n")
		} else if !strings.HasSuffix(f.raw, "\n") {
			out.WriteString("\r\n")
		}
	}

	out.WriteString("\r\n")
}

// rootFields is the header section the message is to have.
func (b *builder) rootFields() []Field {
	if b.fields != nil {
		return b.fields
	}

	return b.m.root.fields
}

// rebuild writes a part whose texts may have changed: its fields and its
// content.
func (b *builder) rebuild(p *part) ([]Field, []byte, error) {
	fields := p.fields
	if p == b.m.root {
		fields = b.rootFields()
	}

	raw := b.m.raw

	if !p.multi {
		v, ok := b.values[p.id]
		if !ok {
			return fields, raw[p.body:p.end], nil
		}

		content, cte := encodeText(v)

		return b.describe(fields, p == b.m.root, withParam(p, "charset", "utf-8"), cte), content, nil
	}

	var out bytes.Buffer

	at := p.body

	for i, s := range p.subs {
		if out.Write(raw[at:p.open[i][1]]); b.touched(s) && raw[p.open[i][1]-1] != '\n' {
			out.WriteString("\r\n") // the message ends with this delimiter
		}

		if err := b.rebuildInto(&out, s, p); err != nil {
			return nil, nil, err
		}

		at = s.end

		// An empty part whose delimiter lines follow each other.
		if at < p.end && b.touched(s) && raw[at] != '\r' && raw[at] != '\n' {
			out.WriteString("\r\n")
		}
	}

	out.Write(raw[at:p.end])

	return fields, out.Bytes(), nil
}

// rebuildInto writes one part of a multipart, octet for octet when none of its
// texts changed.
func (b *builder) rebuildInto(out *bytes.Buffer, s, outer *part) error {
	if !b.touched(s) {
		out.Write(b.m.raw[s.start:s.end])

		return nil
	}

	head, body, err := b.rebuild(s)
	if err != nil {
		return err
	}

	if holds(body, outer.params["boundary"]) {
		return invalid("a text contains the delimiter of its multipart")
	}

	writeFields(out, head)
	out.Write(body)

	return nil
}

func (b *builder) touched(p *part) bool {
	if !p.multi {
		_, ok := b.values[p.id]

		return ok
	}

	return slices.ContainsFunc(p.subs, b.touched)
}

// holds reports a line that would end or open a part of the multipart.
func holds(body []byte, boundary string) bool {
	d := []byte("--" + boundary)

	return bytes.HasPrefix(body, d) || bytes.Contains(body, append([]byte("\n"), d...))
}

// withParam is the part's Content-Type with one parameter set.
func withParam(p *part, name, value string) string {
	params := map[string]string{name: value}

	for k, v := range p.params {
		if k != name {
			params[k] = v
		}
	}

	if v := mime.FormatMediaType(p.kind, params); v != "" {
		return v
	}

	return mime.FormatMediaType(p.kind, map[string]string{name: value})
}

// describe sets the Content-Type, unless empty, and Content-Transfer-Encoding of
// a part, in place where the fields exist. A message that gains them is a MIME message.
func (b *builder) describe(fields []Field, root bool, kind, cte string) []Field {
	if kind != "" {
		fields = set(fields, "Content-Type", kind)
	}

	if fields = set(fields, "Content-Transfer-Encoding", cte); root && !slices.ContainsFunc(fields, named("MIME-Version")) {
		fields = append(fields, Field{Name: "MIME-Version", Value: " 1.0"})
	}

	return fields
}

func named(name string) func(Field) bool {
	return func(f Field) bool { return strings.EqualFold(f.Name, name) }
}

// set replaces the last field of a name, or adds it; an empty value removes
// every one.
func set(fields []Field, name, value string) []Field {
	if value == "" {
		return slices.DeleteFunc(slices.Clone(fields), named(name))
	}

	f := Field{Name: name, Value: " " + value}
	out := slices.Clone(fields)

	for i := range slices.Backward(out) {
		if strings.EqualFold(out[i].Name, name) {
			out[i] = f

			return out
		}
	}

	return append(out, f)
}

// encodeText writes a text with CRLF line ends in the plainest encoding that
// every relay takes: 7bit, else quoted-printable.
func encodeText(s string) ([]byte, string) {
	s = lines.Replace(s)
	if plain(s) {
		return []byte(s), "7bit"
	}

	var out bytes.Buffer

	w := quotedprintable.NewWriter(&out)
	_, _ = io.WriteString(w, s)
	_ = w.Close()

	return out.Bytes(), "quoted-printable"
}

// lines takes every kind of line end.
var lines = strings.NewReplacer("\r\n", "\r\n", "\r", "\r\n", "\n", "\r\n")

func plain(s string) bool {
	for line := range strings.SplitSeq(s, "\r\n") {
		if len(line) > 998 || strings.ContainsFunc(line, func(r rune) bool { return r > 126 || r < 32 && r != '\t' }) {
			return false
		}
	}

	return true
}

func encodeBlob(b []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(b)

	var out bytes.Buffer

	for len(enc) > 76 {
		out.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}

	out.WriteString(enc)

	return out.Bytes()
}

// restructure builds the message from a changed bodyStructure.
func (b *builder) restructure(v any) ([]byte, error) {
	root, ok := v.(map[string]any)
	if !ok {
		return nil, invalid("bodyStructure is not an object")
	}

	if !b.equal(root["headers"], headerList(b.m.root.fields)) && !b.equal(root["headers"], headerList(b.rootFields())) {
		return nil, invalid("the message's header fields change through /message/headers")
	}

	head, body, err := b.node(root, true, 0)
	if err != nil {
		return nil, err
	}

	return b.finish(head, body), nil
}

// node writes one EmailBodyPart.
func (b *builder) node(n map[string]any, root bool, depth int) ([]Field, []byte, error) {
	if b.count++; b.count > maxParts || depth > maxDepth {
		return nil, nil, invalid("too many body parts")
	}

	kind, _ := n["type"].(string)
	if kind = strings.ToLower(kind); !token(kind) {
		return nil, nil, invalid("body part type")
	}

	if strings.HasPrefix(kind, "multipart/") {
		return b.multipart(n, kind, root, depth)
	}

	if n["subParts"] != nil {
		return nil, nil, invalid("parts below a part that is no multipart")
	}

	return b.leaf(n, kind, root)
}

// leaf writes a part with content: an original one by its partId, or a new one
// with a blob or with the partId of a new body value.
func (b *builder) leaf(n map[string]any, kind string, root bool) ([]Field, []byte, error) {
	id, _ := n["partId"].(string)
	blob, isBlob := n["blob"].([]byte)
	value, isText := b.values[id]
	orig := b.parts[id]

	var was map[string]any
	if orig != nil {
		was = b.m.partObject(orig, true)
	}

	fields, err := b.partFields(n, was, orig, root)
	if err != nil {
		return nil, nil, err
	}

	keep := orig != nil && (!isBlob && n["blob"] == nil || b.equal(was["blob"], n["blob"]))
	if !keep && isText && isBlob {
		return nil, nil, invalid("part %q with a blob and a changed text", id)
	}

	if err := b.sizeOf(n, was, blob, keep && !isText); err != nil {
		return nil, nil, err
	}

	described, err := b.members(fields, n, was, kind)
	if err != nil {
		return nil, nil, err
	}

	c := partContent{blob: blob, isBlob: isBlob, text: value, isText: isText, keep: keep}

	return b.content(n, was, orig, kind, root, described, len(described) != len(fields), c)
}

// partContent is where a part's content comes from.
type partContent struct {
	blob                 []byte
	text                 string
	isBlob, isText, keep bool
}

func (b *builder) content(n, was map[string]any, orig *part, kind string, root bool, described []Field, more bool, c partContent) ([]Field, []byte, error) {
	switch {
	case c.isText && strings.HasPrefix(kind, "text/"):
		content, cte := encodeText(c.text)

		return b.describe(described, root, b.typeFor(n, was, orig, kind, "utf-8"), cte), content, nil
	case c.keep:
		if root && !slices.ContainsFunc(described, named("MIME-Version")) && more {
			described = append(described, Field{Name: "MIME-Version", Value: " 1.0"})
		}

		return described, b.m.raw[orig.body:orig.end], nil
	case c.isBlob:
		charset, _ := n["charset"].(string)

		return b.describe(described, root, b.typeFor(n, was, orig, kind, charset), "base64"), encodeBlob(c.blob), nil
	}

	return nil, nil, invalid("a part without content")
}

// sizeOf accepts the size a scanner left or worked out; it is derived.
func (b *builder) sizeOf(n, was map[string]any, blob []byte, unchanged bool) error {
	size, given := n["size"]
	if !given || size == nil || was != nil && b.equal(size, was["size"]) || !unchanged && b.equal(size, number(len(blob))) {
		return nil
	}

	return invalid("a size of its own")
}

// partFields is the header section a part starts from: its own octets, the
// changed list, or none. What was the message itself keeps only the fields
// that describe content.
func (b *builder) partFields(n, was map[string]any, orig *part, root bool) ([]Field, error) {
	switch {
	case root:
		fields := b.rootFields()
		if orig != b.m.root {
			fields = slices.DeleteFunc(slices.Clone(fields), contentField)
		}

		return fields, nil
	case orig == b.m.root:
		return slices.DeleteFunc(slices.Clone(orig.fields), func(f Field) bool { return !contentField(f) }), nil
	case orig != nil && b.equal(n["headers"], was["headers"]):
		return orig.fields, nil
	}

	var old []Field
	if orig != nil {
		old = orig.fields
	}

	fields := matchFields(old, n["headers"])
	for _, f := range fields {
		if !slices.Contains(old, f) && !validField(f) {
			return nil, invalid("a header field of a body part")
		}
	}

	return fields, nil
}

func contentField(f Field) bool {
	return len(f.Name) > 8 && strings.EqualFold(f.Name[:8], "Content-")
}

func validField(f Field) bool {
	if f.Name == "" || strings.ContainsFunc(f.Name, func(r rune) bool { return r < 33 || r > 126 || r == ':' }) {
		return false
	}

	for i, line := range strings.Split(f.Value, "\r\n") {
		if len(line)+len(f.Name) > 997 || i > 0 && strings.TrimLeft(line, " \t") == "" || i > 0 && line[0] != ' ' && line[0] != '\t' {
			return false
		}

		if strings.ContainsFunc(line, func(r rune) bool { return r > 126 || r < 32 && r != '\t' }) {
			return false
		}
	}

	return true
}

// typeFor is the Content-Type for new content: the original one, parameters
// included, where only the content changed.
func (b *builder) typeFor(n, was map[string]any, orig *part, kind, charset string) string {
	if orig == nil || !b.equal(n["type"], was["type"]) || !b.equal(n["name"], was["name"]) {
		return typeOf(n, kind, charset)
	}

	if charset == "" || !strings.HasPrefix(kind, "text/") {
		return strings.TrimSpace(orig.get("Content-Type"))
	}

	return withParam(orig, "charset", charset)
}

// typeOf is the Content-Type value of a part.
func typeOf(n map[string]any, kind, charset string) string {
	params := map[string]string{}
	if charset != "" && strings.HasPrefix(kind, "text/") {
		params["charset"] = charset
	}

	if name, _ := n["name"].(string); name != "" {
		params["name"] = name
	}

	return mime.FormatMediaType(kind, params)
}

// members writes the changed members that stand for a header field: type,
// charset, name, disposition, cid, language and location. The members and the
// headers of one part cannot both change the same field.
func (b *builder) members(fields []Field, n, was map[string]any, kind string) ([]Field, error) {
	changed := func(keys ...string) bool {
		return slices.ContainsFunc(keys, func(k string) bool { return !b.equal(n[k], was[k]) })
	}

	str := func(k string) (string, error) {
		s, ok := n[k].(string)
		if !ok && n[k] != nil || strings.ContainsFunc(s, func(r rune) bool { return r < 32 || r == 127 }) {
			return "", invalid("body part %s", k)
		}

		return s, nil
	}

	vals := map[string]string{}

	for _, k := range []string{"charset", "name", "disposition", "cid", "location"} {
		v, err := str(k)
		if err != nil {
			return nil, err
		}

		vals[k] = v
	}

	if changed("type", "charset", "name") {
		v := typeOf(n, kind, vals["charset"])
		if v == "" {
			return nil, invalid("body part type")
		}

		fields = set(fields, "Content-Type", v)
	}

	if changed("disposition", "name") {
		v := ""

		if d := vals["disposition"]; d != "" {
			params := map[string]string{}
			if vals["name"] != "" {
				params["filename"] = vals["name"]
			}

			if v = mime.FormatMediaType(d, params); v == "" {
				return nil, invalid("body part disposition")
			}
		}

		fields = set(fields, "Content-Disposition", v)
	}

	return b.references(fields, n, vals, changed)
}

func (b *builder) references(fields []Field, n map[string]any, vals map[string]string, changed func(...string) bool) ([]Field, error) {
	if changed("cid") {
		v := vals["cid"]
		if strings.ContainsAny(v, " <>\t") || !ascii(v) {
			return nil, invalid("body part cid")
		}

		if v != "" {
			v = "<" + v + ">"
		}

		fields = set(fields, "Content-ID", v)
	}

	if changed("location") {
		if v := vals["location"]; strings.ContainsAny(v, " \t") || !ascii(v) || len(v) > 900 {
			return nil, invalid("body part location")
		}

		fields = set(fields, "Content-Location", vals["location"])
	}

	if changed("language") {
		v, ok := languageTags(n["language"])
		if !ok {
			return nil, invalid("body part language")
		}

		fields = set(fields, "Content-Language", v)
	}

	return fields, nil
}

// languageTags is the Content-Language value of a list, empty for null.
func languageTags(v any) (string, bool) {
	list, ok := v.([]any)
	if !ok && v != nil || len(list) > 9 {
		return "", false
	}

	tags := make([]string, len(list))

	for i, l := range list {
		tags[i], _ = l.(string)
		if len(tags[i]) > 100 || !languageTag.MatchString(tags[i]) {
			return "", false
		}
	}

	return strings.Join(tags, ", "), true
}

var languageTag = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > 126 })
}

// multipart writes a container. One whose own fields are those of an original
// keeps them, its delimiters and, with the same parts, its octets.
func (b *builder) multipart(n map[string]any, kind string, root bool, depth int) ([]Field, []byte, error) {
	list, ok := n["subParts"].([]any)
	if !ok || len(list) == 0 || n["blob"] != nil || n["partId"] != nil {
		return nil, nil, invalid("a multipart without parts, or with content")
	}

	orig := b.original(n, kind, root)

	var bodies [][]byte

	for i, e := range list {
		sub, ok := e.(map[string]any)
		if !ok {
			return nil, nil, invalid("a body part is not an object")
		}

		var out bytes.Buffer

		if o := b.same(orig, i, sub); o != nil {
			out.Write(b.m.raw[o.start:o.end])
		} else {
			head, body, err := b.node(sub, false, depth+1)
			if err != nil {
				return nil, nil, err
			}

			writeFields(&out, head)
			out.Write(body)
		}

		bodies = append(bodies, out.Bytes())
	}

	fields, boundary, err := b.container(n, kind, orig, root)
	if err != nil {
		return nil, nil, err
	}

	var out bytes.Buffer

	if orig != nil {
		out.Write(b.m.raw[orig.body:orig.open[0][0]])
	}

	for _, body := range bodies {
		if holds(body, boundary) {
			return nil, nil, invalid("a part contains the delimiter of its multipart")
		}

		out.WriteString("--" + boundary + "\r\n")
		out.Write(body)
		out.WriteString("\r\n")
	}

	out.WriteString("--" + boundary + "--\r\n")

	return fields, out.Bytes(), nil
}

// same is the original part at a place when nothing in it changed.
func (b *builder) same(orig *part, i int, sub map[string]any) *part {
	find := func(p *part) *part {
		if !b.touched(p) && b.equal(b.m.partObject(p, true), sub) {
			return p
		}

		return nil
	}

	if id, _ := sub["partId"].(string); id != "" {
		if p := b.parts[id]; p != nil && p != b.m.root {
			return find(p)
		}

		return nil
	}

	if orig != nil && i < len(orig.subs) && orig.subs[i].multi {
		return find(orig.subs[i])
	}

	return nil
}

// original finds the multipart a container was: the root for the root, else
// the first one with the same type and fields.
func (b *builder) original(n map[string]any, kind string, root bool) *part {
	if root {
		if b.m.root.multi && b.m.root.kind == kind {
			return b.m.root
		}

		return nil
	}

	for i, p := range b.multis {
		if p != nil && p != b.m.root && p.kind == kind && b.equal(headerList(p.fields), n["headers"]) {
			b.multis[i] = nil // each once

			return p
		}
	}

	return nil
}

// container is a multipart's header section and its boundary.
func (b *builder) container(n map[string]any, kind string, orig *part, root bool) ([]Field, string, error) {
	if orig != nil {
		fields := orig.fields
		if root {
			fields = b.rootFields()
		}

		// The section may have changed on its own (/message/headers).
		_, params := contentType((&part{fields: fields}).get("Content-Type"), "text/plain")
		if params["boundary"] == orig.params["boundary"] {
			return fields, orig.params["boundary"], nil
		}
	}

	var fields []Field

	if root {
		fields = slices.DeleteFunc(slices.Clone(b.rootFields()), contentField)
	} else {
		fields = slices.DeleteFunc(matchFields(nil, n["headers"]), contentField)
		if slices.ContainsFunc(fields, func(f Field) bool { return !validField(f) }) {
			return nil, "", invalid("a header field of a body part")
		}
	}

	boundary := "=_" + rand.Text()

	if fields = append(fields, Field{Name: "Content-Type", Value: " " + kind + ";\r\n\tboundary=\"" + boundary + "\""}); root && !slices.ContainsFunc(fields, named("MIME-Version")) {
		fields = append(fields, Field{Name: "MIME-Version", Value: " 1.0"})
	}

	return fields, boundary, nil
}

// CheckRaw checks a message that replaces another one as a whole. What the
// scanner left as it was is not judged again.
func CheckRaw(before, after []byte) error {
	old, now := Parse(before), Parse(after)

	for _, f := range now.root.fields {
		if !slices.Contains(old.root.fields, f) && !validField(f) {
			return invalid("a header field of the message")
		}
	}

	head := now.root.body
	if len(now.root.fields) == 0 || !bytes.HasSuffix(after[:head], []byte("\r\n\r\n")) {
		return invalid("a message without a header section")
	}

	if bytes.Equal(before[old.root.body:], after[head:]) {
		return nil
	}

	if !hasEight(before) && hasEight(after) {
		return invalid("8-bit content in a message that had none")
	}

	if err := checkLines(after); err != nil {
		return err
	}

	return now.wellFormed(now.root)
}

func hasEight(b []byte) bool { return slices.ContainsFunc(b, func(c byte) bool { return c > 127 }) }

func checkLines(raw []byte) error {
	for line := range bytes.SplitSeq(raw, []byte("\r\n")) {
		if len(line) > 998 || bytes.ContainsAny(line, "\r\n\x00") {
			return invalid("a line over 998 octets, a bare line end or a NUL")
		}
	}

	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		return invalid("a message without a last line end")
	}

	return nil
}

// wellFormed checks the MIME structure (RFC 2045, RFC 2046 §5.1).
func (m *Message) wellFormed(p *part) error {
	declared, _ := contentType(p.get("Content-Type"), "text/plain")
	if !token(declared) {
		return invalid("a Content-Type")
	}

	if !p.multi {
		if strings.HasPrefix(declared, "multipart/") {
			return invalid("a multipart without its parts")
		}

		if _, problem := m.blob(p); problem {
			return invalid("a transfer encoding")
		}

		return nil
	}

	if p.epilogue == 0 {
		return invalid("a multipart that is not closed")
	}

	for _, s := range p.subs {
		if err := m.wellFormed(s); err != nil {
			return err
		}
	}

	return nil
}
