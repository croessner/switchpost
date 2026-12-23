package mailobj

import (
	"slices"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// The Email filter conditions of RFC 8621 §4.4.1. Text is compared without
// regard to case and compatible forms, as a substring.

func fold(s string) string { return cases.Fold().String(norm.NFKC.String(s)) }

func contains(s, sub string) bool { return strings.Contains(fold(s), fold(sub)) }

// HasAttachment is the property of that name.
func (m *Message) HasAttachment() bool {
	l := m.lists()

	return l.hasAttachment()
}

// FieldHas reports a header field of the message with a name whose text
// contains sub; an empty one only asks for the field.
func (m *Message) FieldHas(name, sub string) bool {
	return slices.ContainsFunc(m.root.fields, func(f Field) bool {
		return strings.EqualFold(f.Name, name) && (sub == "" || contains(decodeWords(unfold(f.Value)), sub))
	})
}

// BodyHas reports a text part that contains sub.
func (m *Message) BodyHas(sub string) bool {
	for p := range m.leaves() {
		if !strings.HasPrefix(p.kind, "text/") {
			continue
		}

		s, _ := m.text(p)
		if p.kind == "text/html" {
			s = tags.ReplaceAllString(s, " ")
		}

		if contains(strings.Join(strings.Fields(s), " "), strings.Join(strings.Fields(sub), " ")) {
			return true
		}
	}

	return false
}

// TextHas is the condition "text": the addresses, the subject or the body.
func (m *Message) TextHas(sub string) bool {
	return slices.ContainsFunc([]string{"From", "To", "Cc", "Bcc", "Subject"}, func(n string) bool { return m.FieldHas(n, sub) }) || m.BodyHas(sub)
}
