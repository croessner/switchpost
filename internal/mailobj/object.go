package mailobj

import (
	"encoding/json"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// Derived are the properties of the Email object made from header fields and
// body parts; only headers, bodyValues and bodyStructure can be changed
// (draft-03 §5.5).
var Derived = []string{
	"size", "messageId", "inReplyTo", "references", "sender", "from", "to", "cc", "bcc", "replyTo", "subject", "sentAt",
	"textBody", "htmlBody", "attachments", "hasAttachment", "preview",
}

// Object is the Email object (RFC 8621 §4.1) with "blob" of each part as
// octets instead of blobId (draft-03 §5.5). want says which properties are
// needed; the others are left out, since a body can be large.
func (m *Message) Object(want func(property string) bool) map[string]any {
	out := map[string]any{}
	put := func(name string, value func() any) {
		if want(name) {
			out[name] = value()
		}
	}

	put("size", func() any { return number(len(m.raw)) })
	put("headers", func() any { return headerList(m.root.fields) })

	for name, field := range map[string]string{"messageId": "Message-ID", "inReplyTo": "In-Reply-To", "references": "References"} {
		put(name, func() any { return messageIDs(m.root.get(field)) })
	}

	for name, field := range map[string]string{"sender": "Sender", "from": "From", "to": "To", "cc": "Cc", "bcc": "Bcc", "replyTo": "Reply-To"} {
		put(name, func() any { return addressList(m.root.fields, field) })
	}

	put("subject", func() any { return headerText(m.root.fields, "Subject") })
	put("sentAt", func() any { return date(m.root.get("Date")) })
	put("bodyStructure", func() any { return m.partObject(m.root, true) })
	put("bodyValues", func() any { return m.bodyValues() })

	l := m.lists()

	put("textBody", func() any { return m.partList(l.text) })
	put("htmlBody", func() any { return m.partList(l.html) })
	put("attachments", func() any { return m.partList(l.attached) })
	put("hasAttachment", func() any { return l.hasAttachment() })
	put("preview", func() any { return m.preview(l) })

	return out
}

func number(n int) json.Number { return json.Number(strconv.Itoa(n)) }

func headerList(fields []Field) []any {
	out := make([]any, len(fields))
	for i, f := range fields {
		out[i] = map[string]any{"name": f.Name, "value": text(f.Value)}
	}

	return out
}

// text keeps a value a JSON string may carry.
func text(s string) string { return strings.ToValidUTF8(s, "\ufffd") }

// partObject is an EmailBodyPart (RFC 8621 §4.1.4).
func (m *Message) partObject(p *part, deep bool) map[string]any {
	content, _ := m.blob(p)

	disposition, dparams := any(nil), map[string]string(nil)

	if v := p.get("Content-Disposition"); strings.TrimSpace(v) != "" {
		var d string

		d, dparams = contentType(v, "attachment")
		disposition = d
	}

	name := any(nil)
	if n := dparams["filename"]; n != "" {
		name = decodeWords(n)
	} else if n = p.params["name"]; n != "" {
		name = decodeWords(n)
	}

	charset := any(nil)
	if strings.HasPrefix(p.kind, "text/") {
		charset = "us-ascii"
		if c := p.params["charset"]; c != "" {
			charset = c
		}
	}

	out := map[string]any{
		"partId": nil, "blob": nil, "size": number(len(content)), "headers": headerList(p.fields), "name": name, "type": p.kind,
		"charset": charset, "disposition": disposition, "cid": strip(p.get("Content-ID")), "language": languages(p.get("Content-Language")),
		"location": orNull(strings.TrimSpace(unfold(p.get("Content-Location")))), "subParts": nil,
	}

	if !p.multi {
		out["partId"], out["blob"] = p.id, content

		return out
	}

	out["size"] = number(0)

	if deep {
		subs := make([]any, len(p.subs))
		for i, s := range p.subs {
			subs[i] = m.partObject(s, true)
		}

		out["subParts"] = subs
	}

	return out
}

func (m *Message) partList(parts []*part) []any {
	out := make([]any, len(parts))
	for i, p := range parts {
		out[i] = m.partObject(p, false)
	}

	return out
}

// bodyValues holds the value of every text part.
func (m *Message) bodyValues() map[string]any {
	out := map[string]any{}

	for p := range m.leaves() {
		if strings.HasPrefix(p.kind, "text/") {
			v, problem := m.text(p)
			out[p.id] = map[string]any{"value": v, "isEncodingProblem": problem, "isTruncated": false}
		}
	}

	return out
}

// leaves are the parts that are no multipart, in message order.
func (m *Message) leaves() func(yield func(*part) bool) {
	var walk func(p *part, yield func(*part) bool) bool

	walk = func(p *part, yield func(*part) bool) bool {
		if !p.multi {
			return yield(p)
		}

		for _, s := range p.subs {
			if !walk(s, yield) {
				return false
			}
		}

		return true
	}

	return func(yield func(*part) bool) { walk(m.root, yield) }
}

// bodyLists are textBody, htmlBody and attachments.
type bodyLists struct{ text, html, attached []*part }

// lists follows the algorithm of RFC 8621 §4.1.4.
func (m *Message) lists() bodyLists {
	var l bodyLists

	l.walk([]*part{m.root}, "mixed", false, true, true)

	return l
}

func (l *bodyLists) walk(parts []*part, multipart string, alternative, text, html bool) {
	textN, htmlN := len(l.text), len(l.html)

	for i, p := range parts {
		if p.multi {
			sub := strings.TrimPrefix(p.kind, "multipart/")
			l.walk(p.subs, sub, alternative || sub == "alternative", text, html)

			continue
		}

		if inline(p, i, multipart) {
			l.inline(p, multipart, alternative, &text, &html)
		} else {
			l.attached = append(l.attached, p)
		}
	}

	if multipart != "alternative" || !text || !html {
		return
	}

	// Found only one of the two: it stands for both.
	if textN == len(l.text) && htmlN != len(l.html) {
		l.text = append(l.text, l.html[htmlN:]...)
	} else if htmlN == len(l.html) && textN != len(l.text) {
		l.html = append(l.html, l.text[textN:]...)
	}
}

func inline(p *part, i int, multipart string) bool {
	d, dp := contentType(p.get("Content-Disposition"), "inline")
	name := dp["filename"] + p.params["name"]

	return d != "attachment" && (p.kind == "text/plain" || p.kind == "text/html" || media(p.kind)) &&
		(i == 0 || multipart != "related" && (media(p.kind) || name == ""))
}

func media(kind string) bool {
	return strings.HasPrefix(kind, "image/") || strings.HasPrefix(kind, "audio/") || strings.HasPrefix(kind, "video/")
}

func (l *bodyLists) inline(p *part, multipart string, alternative bool, text, html *bool) {
	if multipart == "alternative" {
		switch p.kind {
		case "text/plain":
			l.text = append(l.text, p)
		case "text/html":
			l.html = append(l.html, p)
		default:
			l.attached = append(l.attached, p)
		}

		return
	}

	if alternative {
		if p.kind == "text/plain" {
			*html = false
		}

		if p.kind == "text/html" {
			*text = false
		}
	}

	if *text {
		l.text = append(l.text, p)
	}

	if *html {
		l.html = append(l.html, p)
	}

	if (!*text || !*html) && media(p.kind) {
		l.attached = append(l.attached, p)
	}
}

func (l *bodyLists) hasAttachment() bool {
	return slices.ContainsFunc(l.attached, func(p *part) bool {
		d, _ := contentType(p.get("Content-Disposition"), "")

		return d != "inline"
	})
}

// maxPreview is the length of a preview in characters (RFC 8621 §4.1.4).
const maxPreview = 256

var tags = regexp.MustCompile(`(?is)<(style|script|head)\b.*?</(style|script|head)>|<[^>]*>`)

func (m *Message) preview(l bodyLists) string {
	for _, p := range l.text {
		if !strings.HasPrefix(p.kind, "text/") {
			continue
		}

		s, _ := m.text(p)
		if p.kind == "text/html" {
			s = tags.ReplaceAllString(s, " ")
		}

		if r := []rune(strings.Join(strings.Fields(s), " ")); len(r) > 0 {
			return string(r[:min(len(r), maxPreview)])
		}
	}

	return ""
}

var words = mime.WordDecoder{CharsetReader: func(charset string, r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	s, _ := decodeCharset(charset, b)

	return strings.NewReader(s), nil
}}

func decodeWords(s string) string {
	if d, err := words.DecodeHeader(s); err == nil {
		s = d
	}

	return norm.NFC.String(text(s))
}

// headerText is the last field of a name as text (RFC 8621 §4.1.2.2).
func headerText(fields []Field, name string) any {
	for _, f := range slices.Backward(fields) {
		if strings.EqualFold(f.Name, name) {
			return strings.TrimSpace(decodeWords(strings.TrimSpace(unfold(f.Value))))
		}
	}

	return nil
}

// addressList is the last field of a name as addresses (RFC 8621 §4.1.2.3).
func addressList(fields []Field, name string) any {
	i := -1

	for k, f := range fields {
		if strings.EqualFold(f.Name, name) {
			i = k
		}
	}

	if i < 0 {
		return nil
	}

	return addresses(fields[i].Value)
}

func addresses(value string) []any {
	out := []any{}

	v := strings.TrimSpace(unfold(value))
	if v == "" {
		return out
	}

	list, err := (&mail.AddressParser{WordDecoder: &words}).ParseList(text(v))
	if err != nil {
		// Best effort: a list that is no list is shown as it stands.
		return append(out, map[string]any{"name": nil, "email": text(v)})
	}

	for _, a := range list {
		out = append(out, map[string]any{"name": orNull(norm.NFC.String(a.Name)), "email": a.Address})
	}

	return out
}

var messageID = regexp.MustCompile(`^<([^<>\s]+)>`)

// messageIDs is the form asMessageIds (RFC 8621 §4.1.2.5): null unless the
// value is a list of them.
func messageIDs(v string) any {
	v = strings.TrimSpace(uncomment(unfold(v)))
	out := []any{}

	for v != "" {
		m := messageID.FindStringSubmatch(v)
		if m == nil {
			return nil
		}

		out = append(out, text(m[1]))
		v = strings.TrimLeft(v[len(m[0]):], " \t,")
	}

	if len(out) == 0 {
		return nil
	}

	return out
}

func date(v string) any {
	t, err := mail.ParseDate(strings.TrimSpace(unfold(v)))
	if err != nil {
		return nil
	}

	return t.Format(time.RFC3339)
}

func strip(v string) any {
	return orNull(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(uncomment(unfold(v))), "<"), ">"))
}

func languages(v string) any {
	out := []any{}

	for l := range strings.SplitSeq(uncomment(unfold(v)), ",") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, text(l))
		}
	}

	if len(out) == 0 {
		return nil
	}

	return out
}

func orNull(s string) any {
	if s == "" {
		return nil
	}

	return text(s)
}
