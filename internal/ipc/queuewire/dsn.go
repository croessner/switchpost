package queuewire

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// DSN parameter helpers (RFC 3461) for the roles that may not import the
// SMTP library: the queue checks what it stores and derives what deliver
// forwards. They match the smtp package's checks.

// ValidDSN checks the MAIL parameters RET and ENVID as stored: empty, or
// RET as FULL or HDRS and ENVID as xtext of 1 to 100 printable decoded
// octets (RFC 3461 §4.3, §4.4).
func ValidDSN(ret, envid string) bool {
	if ret != "" && ret != "FULL" && ret != "HDRS" {
		return false
	}

	if envid == "" {
		return true
	}

	d, ok := DecodeXtext(envid)
	if !ok || d == "" || len(d) > 100 {
		return false
	}

	return printable(d, 100, false)
}

// DecodeXtext decodes xtext (RFC 3461 §4); ok is false for invalid input.
func DecodeXtext(s string) (string, bool) {
	var b strings.Builder

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '+':
			if i+2 >= len(s) || !upperHexDigit(s[i+1]) || !upperHexDigit(s[i+2]) {
				return "", false
			}

			b.WriteByte(hexDigit(s[i+1])<<4 | hexDigit(s[i+2]))
			i += 2
		case c >= '!' && c <= '~' && c != '=':
			b.WriteByte(c)
		default:
			return "", false
		}
	}

	return b.String(), true
}

// EncodeXtext encodes printable US-ASCII as xtext; false for any other
// octet.
func EncodeXtext(s string) (string, bool) {
	var b strings.Builder

	for i := range len(s) {
		c := s[i]

		switch {
		case c < ' ' || c > '~':
			return "", false
		case c == '+' || c == '=' || c == ' ':
			fmt.Fprintf(&b, "+%02X", c)
		default:
			b.WriteByte(c)
		}
	}

	return b.String(), true
}

func upperHexDigit(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') }

func hexDigit(c byte) byte {
	if c <= '9' {
		return c - '0'
	}

	return c - 'A' + 10
}

// NotifyHas reports whether a NOTIFY value requests a flag (SUCCESS,
// FAILURE, DELAY or NEVER); an empty value means FAILURE,DELAY.
func NotifyHas(v, flag string) bool {
	if v == "" {
		return flag == "FAILURE" || flag == "DELAY"
	}

	for p := range strings.SplitSeq(strings.ToUpper(v), ",") {
		if p == flag {
			return true
		}
	}

	return false
}

// WithoutSuccess removes SUCCESS from a NOTIFY value for the branches of a
// split alias (RFC 3461 §5.2.7.3); a value of SUCCESS alone becomes NEVER,
// and an empty value stays empty.
func WithoutSuccess(v string) string {
	if v == "" {
		return ""
	}

	var keep []string

	for p := range strings.SplitSeq(strings.ToUpper(v), ",") {
		if p != "SUCCESS" {
			keep = append(keep, p)
		}
	}

	if len(keep) == 0 {
		return "NEVER"
	}

	return strings.Join(keep, ",")
}

// validNotify accepts an empty NOTIFY or one as RFC 3461 §4.1 allows:
// NEVER alone, or SUCCESS, FAILURE and DELAY each at most once.
func validNotify(v string) bool {
	if v == "" {
		return true
	}

	parts := strings.Split(strings.ToUpper(v), ",")
	seen := map[string]bool{}

	for _, p := range parts {
		ok := p == "SUCCESS" || p == "FAILURE" || p == "DELAY" || (p == "NEVER" && len(parts) == 1)
		if !ok || seen[p] {
			return false
		}

		seen[p] = true
	}

	return true
}

// validORCPT accepts an empty ORCPT or "addr-type;xtext" (RFC 3461 §4.2)
// that a report can carry (ReportORCPT).
func validORCPT(v string) bool {
	if v == "" {
		return true
	}

	_, ok := ReportORCPT(v)

	return ok
}

// MaxReportORCPT bounds an ORCPT as a report writes it, so the
// Original-Recipient line stays far below 998 octets (RFC 5322 §2.1.1).
const MaxReportORCPT = 900

// ReportORCPT returns an ORCPT as a report's Original-Recipient field
// carries it (RFC 3461 §6.3(d)): the address decoded from xtext; a
// non-ASCII address only with the utf-8 type, in RFC 6533
// utf-8-addr-xtext. False for a value no report could carry: not xtext,
// a control character or invalid UTF-8 after decoding, a non-ASCII
// address of another type, or longer than MaxReportORCPT written out.
// smtp.ValidORCPT applies the same rule.
func ReportORCPT(v string) (string, bool) {
	typ, addr, ok := strings.Cut(v, ";")
	if !ok || typ == "" || addr == "" || !atom(typ) {
		return "", false
	}

	d, ok := DecodeXtext(addr)
	if !ok || !utf8.ValidString(d) {
		return "", false
	}

	ascii := true

	for _, c := range d {
		if c < 0x20 || c == 0x7f {
			return "", false
		}

		ascii = ascii && c < 0x80
	}

	if !ascii {
		if !strings.EqualFold(typ, "utf-8") {
			return "", false
		}

		d = AddrXtext(d)
	}

	out := typ + ";" + d

	return out, len(out) <= MaxReportORCPT
}

// atom reports an address type made of RFC 5322 atext only.
func atom(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(c)) {
			return false
		}
	}

	return true
}

// AddrXtext writes a non-ASCII address in RFC 6533 utf-8-addr-xtext:
// QCHAR (printable ASCII but '+', '=' and backslash) as is, everything
// else as \x{HEX} of its code point.
func AddrXtext(s string) string {
	var b strings.Builder

	for _, c := range s {
		if c > 0x20 && c < 0x7f && c != '\\' && c != '+' && c != '=' {
			b.WriteRune(c)

			continue
		}

		fmt.Fprintf(&b, "\\x{%X}", c)
	}

	return b.String()
}
