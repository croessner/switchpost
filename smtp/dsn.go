package smtp

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DSN parameters of RFC 3461. The server checks them when it offers the
// DSN extension; the client sends them only to a peer that offers it.

// Limits of the DSN parameters (RFC 3461 §4.4 and §4.2).
const (
	MaxEnvID = 100 // ENVID, decoded
	MaxORCPT = 500 // ORCPT value as sent
)

// Notify flags of RCPT NOTIFY (RFC 3461 §4.1).
const (
	NotifySuccess = "SUCCESS"
	NotifyFailure = "FAILURE"
	NotifyDelay   = "DELAY"
	NotifyNever   = "NEVER"
)

// ValidXtext reports whether s is xtext (RFC 3461 §4): printable
// US-ASCII other than "+" and "=", or "+" with two uppercase hex digits.
func ValidXtext(s string) bool {
	_, ok := DecodeXtext(s)

	return ok
}

// DecodeXtext decodes xtext; ok is false for invalid input.
func DecodeXtext(s string) (string, bool) {
	var b strings.Builder

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '+':
			if i+2 >= len(s) || !upperHex(s[i+1]) || !upperHex(s[i+2]) {
				return "", false
			}

			b.WriteByte(hexValue(s[i+1])<<4 | hexValue(s[i+2]))
			i += 2
		case c >= '!' && c <= '~' && c != '=':
			b.WriteByte(c)
		default:
			return "", false
		}
	}

	return b.String(), true
}

// EncodeXtext encodes printable US-ASCII as xtext; it reports false for
// any other octet, which has no xtext form of the rfc822 address type.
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

func hexValue(c byte) byte {
	if c <= '9' {
		return c - '0'
	}

	return c - 'A' + 10
}

// ValidEnvID checks an ENVID value: xtext whose decoded form is 1 to
// MaxEnvID printable US-ASCII octets (RFC 3461 §4.4).
func ValidEnvID(v string) bool {
	d, ok := DecodeXtext(v)
	if !ok || d == "" || len(d) > MaxEnvID {
		return false
	}

	for i := range len(d) {
		if d[i] < ' ' || d[i] > '~' {
			return false
		}
	}

	return true
}

// ValidRet checks a RET value (RFC 3461 §4.3); case is ignored.
func ValidRet(v string) bool {
	v = strings.ToUpper(v)

	return v == "FULL" || v == "HDRS"
}

// ValidNotify checks a NOTIFY value (RFC 3461 §4.1): NEVER alone, or
// SUCCESS, FAILURE and DELAY each at most once; case is ignored.
func ValidNotify(v string) bool {
	parts := strings.Split(strings.ToUpper(v), ",")
	seen := map[string]bool{}

	for _, p := range parts {
		switch p {
		case NotifyNever:
			if len(parts) != 1 {
				return false
			}
		case NotifySuccess, NotifyFailure, NotifyDelay:
		default:
			return false
		}

		if seen[p] {
			return false
		}

		seen[p] = true
	}

	return true
}

// NotifyHas reports whether a NOTIFY value requests a flag; an empty
// value means FAILURE,DELAY (RFC 3461 §4.1).
func NotifyHas(v, flag string) bool {
	if v == "" {
		return flag == NotifyFailure || flag == NotifyDelay
	}

	for p := range strings.SplitSeq(strings.ToUpper(v), ",") {
		if p == flag {
			return true
		}
	}

	return false
}

// ValidORCPT checks an ORCPT value (RFC 3461 §4.2): an address type
// (an atom), ";" and xtext, at most MaxORCPT octets, whose address a
// delivery status notification can carry: no control character or
// invalid UTF-8 after decoding, a non-ASCII address only with the utf-8
// type (RFC 6533), and at most MaxORCPT octets also written out with
// RFC 6533 escapes (the queue applies the same rule).
//
// In an SMTPUTF8 transaction a utf-8 value may carry UTF-8 characters
// (RFC 6533 §3: a server offering SMTPUTF8 and DSN "MUST accept" them);
// the parser admits 8-bit parameter octets only there. NormalizeORCPT
// gives the form to store.
func ValidORCPT(v string) bool {
	_, ok := NormalizeORCPT(v)

	return ok
}

// NormalizeORCPT returns the ORCPT value to store and pass on, "" for a valid value too long to keep. A utf-8 value is decoded from xtext,
// raw UTF-8 and EmbeddedUnicodeChar alike and written again as
// "utf-8;" and utf-8-addr-xtext, an ASCII form any hop and any report
// can carry (RFC 6533 §3); another type is kept as received.
func NormalizeORCPT(v string) (string, bool) {
	typ, addr, ok := strings.Cut(v, ";")
	if !ok || len(v) > MaxORCPT || typ == "" || addr == "" {
		return "", false
	}

	for i := range len(typ) {
		if !isAtext(typ[i]) {
			return "", false
		}
	}

	if !strings.EqualFold(typ, "utf-8") {
		if !validORCPTValue(addr) {
			return "", false
		}

		return v, true
	}

	d, ok := decodeUTF8Addr(addr)
	if !ok {
		return "", false
	}

	// The stored form is bounded like the received one. A valid value whose form would exceed it is accepted, as RFC
	// 6533 §3 requires, and dropped: the RCPT keeps its recipient, the
	// report names no Original-Recipient.
	out := typ + ";" + addrXtext(d)
	if len(out) > MaxORCPT {
		return "", true
	}

	return out, true
}

// DecodeORCPT splits a stored ORCPT value into its lower-case address
// type and the decoded address: xtext for any type (RFC 3461 §4.2),
// utf-8-addr-xtext and its escapes for utf-8 (RFC 6533 §3).
func DecodeORCPT(v string) (typ, addr string, ok bool) {
	typ, enc, ok := strings.Cut(v, ";")
	if !ok || typ == "" || enc == "" {
		return "", "", false
	}

	typ = strings.ToLower(typ)
	if typ == "utf-8" {
		addr, ok = decodeUTF8Addr(enc)
	} else {
		addr, ok = DecodeXtext(enc)
	}

	return typ, addr, ok && addr != ""
}

// decodeUTF8Addr decodes a utf-8 ORCPT address: RFC 3461 "+HH" octets,
// raw UTF-8 characters and RFC 6533 EmbeddedUnicodeChar "\x{HEX}". A
// backslash that starts no valid escape, a surrogate or a code point
// beyond Unicode is refused.
func decodeUTF8Addr(s string) (string, bool) {
	var raw strings.Builder

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '+':
			if i+2 >= len(s) || !upperHex(s[i+1]) || !upperHex(s[i+2]) {
				return "", false
			}

			raw.WriteByte(hexValue(s[i+1])<<4 | hexValue(s[i+2]))
			i += 2
		case c == '=' || c <= ' ' || c == 0x7f:
			return "", false
		default:
			raw.WriteByte(c)
		}
	}

	r := raw.String()
	if !utf8.ValidString(r) {
		return "", false
	}

	var out strings.Builder

	for i := 0; i < len(r); i++ {
		if r[i] != '\\' {
			out.WriteByte(r[i])

			continue
		}

		cp, n, ok := embedded(r[i:])
		if !ok {
			return "", false
		}

		out.WriteRune(cp)

		i += n - 1
	}

	return out.String(), true
}

// embedded parses "\x{HEX}" of 2 to 6 hex digits at the start of s.
func embedded(s string) (rune, int, bool) {
	if !strings.HasPrefix(s, "\\x{") {
		return 0, 0, false
	}

	end := strings.IndexByte(s, '}')
	if end < 5 || end > 9 {
		return 0, 0, false
	}

	v, err := strconv.ParseUint(s[3:end], 16, 32)
	if err != nil || v > utf8.MaxRune || (v >= 0xd800 && v <= 0xdfff) {
		return 0, 0, false
	}

	return rune(v), end + 1, true
}

// addrXtext writes a decoded utf-8 address as utf-8-addr-xtext: QCHAR as
// is, everything else as "\x{HEX}".
func addrXtext(s string) string {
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

// validORCPTValue checks an ORCPT of a type other than utf-8: xtext
// whose decoded address is ASCII without controls.
func validORCPTValue(addr string) bool {
	d, ok := DecodeXtext(addr)
	if !ok {
		return false
	}

	_, ascii, ok := reportLength(d)

	return ok && ascii
}

// reportLength is a decoded ORCPT address's length written out with RFC
// 6533 escapes and whether it is ASCII; false for a control character.
func reportLength(d string) (int, bool, bool) {
	n, ascii := 0, true

	for _, c := range d {
		switch {
		case c < 0x20 || c == 0x7f:
			return 0, false, false
		case c > 0x20 && c < 0x7f && c != '\\' && c != '+' && c != '=':
			n++
		default:
			n += len(fmt.Sprintf("\\x{%X}", c))
		}

		ascii = ascii && c < 0x80
	}

	return n, ascii, true
}
