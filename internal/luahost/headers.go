package luahost

import (
	"fmt"
	"mime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luareg"
)

// Field is one header field: its name and the whole field with its
// folded lines and the last CRLF.
type Field struct {
	Name string
	Raw  []byte
}

// Snapshot is ctx.headers for fields: each with its ID, name and unfolded
// value. An ID is the field's position and holds for the one call it was given to.
func Snapshot(fields []Field) []any {
	list := make([]any, 0, len(fields))

	for i, h := range fields {
		_, value, _ := strings.Cut(string(h.Raw), ":")
		value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
		list = append(list, map[string]any{"id": "h" + strconv.Itoa(i+1), "name": UTF8(h.Name), "value": UTF8(Unfold(value))})
	}

	return list
}

// Granted is the field k of ctx as the binding may see it: lua.read_header_names
// narrows headers.
func Granted(b luaapi.Binding, k string, v any) any {
	list, ok := v.([]any)
	if k != "headers" || !ok || len(b.ReadHeaders) == 0 {
		return v
	}

	return slices.DeleteFunc(slices.Clone(list), func(h any) bool {
		name, _ := h.(map[string]any)["name"].(string)

		return !luaapi.HeaderNameGranted(b.ReadHeaders, name)
	})
}

// UTF8 replaces octets that are not UTF-8 with U+FFFD.
func UTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}

	return strings.ToValidUTF8(s, "\uFFFD")
}

// Unfold joins folded lines, also those ending in a bare LF, and drops
// the space after the colon.
func Unfold(v string) string {
	v = strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", ""), "\n", "")

	return strings.TrimPrefix(v, " ")
}

// ErrChange is a change the section cannot take; the whole result is
// invalid.
var ErrChange = fmt.Errorf("%w: change", luaapi.ErrInvalid)

// Apply returns the section after the changes, without the removed
// fields; any change it cannot take invalidates all of them. Only
// granted, unprotected fields may be replaced or removed.
func Apply(granted []string, fields []Field, changes []luaapi.Change) ([]Field, error) {
	out := slices.Clone(fields)
	removed := make([]bool, len(fields))

	for _, c := range changes {
		if c.Op == "add_header" {
			if !FieldOK(c.Name, c.Value) {
				return nil, ErrChange
			}

			out = append(out, Field{Name: c.Name, Raw: []byte(c.Name + ": " + c.Value + "\r\n")})

			continue
		}

		i := HeaderIndex(c.ID)
		if i < 1 || i > len(fields) || removed[i-1] {
			return nil, ErrChange
		}

		name := fields[i-1].Name
		if !luaapi.HeaderNameGranted(granted, name) || slices.Contains(luareg.Protected, strings.ToLower(name)) {
			return nil, ErrChange
		}

		switch {
		case c.Op == "remove_header":
			removed[i-1] = true
		case !FieldOK(name, c.Value):
			return nil, ErrChange
		default:
			out[i-1] = Field{Name: name, Raw: []byte(name + ": " + c.Value + "\r\n")}
		}
	}

	kept := out[:0]

	for i, h := range out {
		if i < len(removed) && removed[i] {
			continue
		}

		kept = append(kept, h)
	}

	return kept, nil
}

// HeaderIndex is the position an ID h1, h2, … names, or 0: exactly the
// IDs the snapshot hands out.
func HeaderIndex(id string) int {
	digits, ok := strings.CutPrefix(id, "h")
	if !ok || digits == "" || digits[0] == '0' || strings.Trim(digits, "0123456789") != "" || len(digits) > 7 {
		return 0
	}

	i, _ := strconv.Atoi(digits)

	return i
}

// FieldOK accepts a field SwitchPost can write unchanged: an
// unprotected name and a printable ASCII value on one line within the
// 998-octet limit (RFC 5322 §2.1.1, §2.2).
func FieldOK(name, value string) bool {
	if !fieldName(name) || slices.Contains(luareg.Protected, strings.ToLower(name)) || len(name)+2+len(value) > 998 || strings.TrimSpace(value) == "" {
		return false
	}

	for i := range len(value) {
		if c := value[i]; (c < 32 && c != '\t') || c > 126 {
			return false
		}
	}

	return true
}

// fieldName is an RFC 5322 §3.6.8 field name.
func fieldName(s string) bool {
	if s == "" || len(s) > 76 {
		return false
	}

	for i := range len(s) {
		if c := s[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}

	return true
}

// ReportKind classifies a message by its Content-Type value: dsn for a
// delivery-status report (RFC 3464 §2, RFC 6522 §3), else message. The
// classification alone establishes no trust.
func ReportKind(contentType string) string {
	mt, params, err := mime.ParseMediaType(Unfold(strings.TrimSpace(contentType)))
	if err == nil && mt == "multipart/report" && strings.EqualFold(params["report-type"], "delivery-status") {
		return "dsn"
	}

	return "message"
}
