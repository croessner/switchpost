package jmapserver

import (
	"bytes"
	"io"
	"mime"
	"net/mail"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/relay"
)

// setError is the SetError of one object (RFC 8620 §5.3, RFC 8621 §6.3, §7.5).
type setError struct {
	Type              string   `json:"type"`
	Description       string   `json:"description,omitzero"`
	Properties        []string `json:"properties,omitempty"`
	MaxSize           int64    `json:"maxSize,omitzero"`
	MaxRecipients     int      `json:"maxRecipients,omitzero"`
	InvalidRecipients []string `json:"invalidRecipients,omitempty"`
}

func (e *setError) Error() string { return e.Type + ": " + e.Description }

const (
	setInvalidProperties = "invalidProperties"
	setInvalidPatch      = "invalidPatch"
	setNotFound          = "notFound"
	setForbidden         = "forbidden"
	setOverQuota         = "overQuota"
	setTooLarge          = "tooLarge"
	setServerFail        = "serverFail"
	setInvalidEmail      = "invalidEmail"
	setTooManyRecipients = "tooManyRecipients"
	setNoRecipients      = "noRecipients"
	setInvalidRecipients = "invalidRecipients"
	setForbiddenMailFrom = "forbiddenMailFrom"
	setForbiddenFrom     = "forbiddenFrom"
	setForbiddenToSend   = "forbiddenToSend"
	setCannotUnsend      = "cannotUnsend"
)

func invalidProperty(name, text string) *setError {
	return &setError{Type: setInvalidProperties, Properties: []string{name}, Description: text}
}

// headers are the fields of a message by their name in lower case, unfolded.
type headers map[string][]string

// maxHeader bounds the header section that is read.
const maxHeader = 1 << 20

// readHeaders reads the header section of a message. A line that is neither a
// field nor a continuation makes the message unusable, since programs
// disagree about where its header ends.
func readHeaders(msg []byte) (headers, *setError) {
	var folded strings.Builder

	h, last := headers{}, ""

	// Joined once, since a header may consist of very many short lines.
	unfold := func() {
		if folded.Len() > 0 {
			h[last][len(h[last])-1] += folded.String()
			folded.Reset()
		}
	}
	defer unfold()

	for n := 0; len(msg) > 0; {
		line, rest, _ := bytes.Cut(msg, []byte("\n"))
		if n += len(line) + 1; n > maxHeader {
			return nil, &setError{Type: setInvalidEmail, Description: "the header of the message is too long"}
		}

		msg = rest
		text := string(bytes.TrimSuffix(line, []byte("\r")))

		switch {
		case text == "":
			return h, nil
		case text[0] == ' ' || text[0] == '\t':
			if last == "" {
				return nil, &setError{Type: setInvalidEmail, Description: "the message starts with a continuation line"}
			}

			folded.WriteByte(' ')
			folded.WriteString(strings.TrimLeft(text, " \t"))
		default:
			name, value, ok := strings.Cut(text, ":")
			name = strings.ToLower(strings.TrimRight(name, " \t"))

			if !ok || name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
				return nil, &setError{Type: setInvalidEmail, Description: "the header of the message has a line that is no field"}
			}

			unfold()

			last = name
			h[name] = append(h[name], strings.TrimSpace(value))
		}
	}

	return h, nil
}

// addressParser reads addresses only: a display name in an unknown charset is
// left as it is.
var addressParser = &mail.AddressParser{WordDecoder: &mime.WordDecoder{
	CharsetReader: func(_ string, in io.Reader) (io.Reader, error) { return in, nil },
}}

func addresses(v string) ([]string, bool) {
	if strings.TrimSpace(v) == "" {
		return nil, true
	}

	list, err := addressParser.ParseList(v)
	if err != nil {
		return nil, false
	}

	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.Address
	}

	return out, true
}

// recipientFields are the fields a derived envelope takes its recipients from.
var recipientFields = []string{"to", "cc", "bcc"}

// originators are the checked addresses of From and Sender.
type originators struct {
	from   []string
	sender string
}

// originatorsOf checks the fields that say who wrote and sent the message
// (RFC 5322 §3.6.2, RFC 8621 §7): one From, at most one Sender, and a Sender
// when From names several people.
func originatorsOf(h headers) (originators, *setError) {
	bad := func(field, text string) (originators, *setError) {
		return originators{}, &setError{Type: setInvalidEmail, Properties: []string{field}, Description: text}
	}

	if len(h["from"]) != 1 {
		return bad("from", "the message needs exactly one From field")
	}

	from, ok := addresses(h["from"][0])
	if !ok || len(from) == 0 {
		return bad("from", "the From field has no address")
	}

	o := originators{from: from}

	switch len(h["sender"]) {
	case 0:
		if len(from) > 1 {
			return bad("sender", "a From field with several addresses needs a Sender field")
		}
	case 1:
		sender, ok := addresses(h["sender"][0])
		if !ok || len(sender) != 1 {
			return bad("sender", "the Sender field is not one address")
		}

		o.sender = sender[0]
	default:
		return bad("sender", "the message has more than one Sender field")
	}

	return o, nil
}

// recipientsOf are the addresses of To, Cc and Bcc, each once.
func recipientsOf(h headers) ([]envelopeAddress, *setError) {
	var out []envelopeAddress

	seen := map[string]bool{}

	for _, field := range recipientFields {
		for _, v := range h[field] {
			list, ok := addresses(v)
			if !ok {
				return nil, &setError{Type: setInvalidEmail, Properties: []string{field}, Description: "the field " + field + " cannot be read"}
			}

			for _, a := range list {
				if k := recipientKey(a); !seen[k] {
					seen[k] = true

					out = append(out, envelopeAddress{Email: a})
				}
			}
		}
	}

	return out, nil
}

// recipientKey compares recipients. Only their own server knows whether it
// regards case in the local part (RFC 5321 §2.4).
func recipientKey(a string) string {
	i := strings.LastIndexByte(a, '@') + 1

	return a[:i] + strings.ToLower(a[i:])
}

// addressKey compares the addresses of an account, whose local parts Nauthilus
// treats without regard to case.
func addressKey(a string) string { return strings.ToLower(a) }

// mailbox reports one address that SMTP takes.
func mailbox(a string) bool {
	_, ok := relay.Mailbox(a, true)

	return ok
}

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > 126 })
}

// eightBit reports content that needs 8BITMIME.
func eightBit(b []byte) bool { return slices.ContainsFunc(b, func(c byte) bool { return c > 127 }) }

// headerOf is the header section of a message.
func headerOf(msg []byte) []byte {
	for _, end := range []string{"\r\n\r\n", "\n\n"} {
		if i := bytes.Index(msg, []byte(end)); i >= 0 {
			return msg[:i]
		}
	}

	return msg
}

// wireForm gives every line the end that SMTP requires. A lone CR stays, and
// the instance refuses it.
func wireForm(msg []byte) []byte {
	if len(msg) == 0 {
		return msg
	}

	if n := bytes.Count(msg, []byte("\n")); n != bytes.Count(msg, []byte("\r\n")) {
		out := make([]byte, 0, len(msg)+n)

		for i, c := range msg {
			if c == '\n' && (i == 0 || msg[i-1] != '\r') {
				out = append(out, '\r')
			}

			out = append(out, c)
		}

		msg = out
	}

	if !bytes.HasSuffix(msg, []byte("\r\n")) {
		msg = append(bytes.TrimSuffix(msg, []byte("\r")), "\r\n"...)
	}

	return msg
}
