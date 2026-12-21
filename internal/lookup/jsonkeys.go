package lookup

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

// UniqueObject reports a JSON object whose top-level keys are unique
// without regard to case, the way encoding/json matches them to fields:
// a reply that names a decision field twice could be read either way,
// so callers treat it as malformed (M6.1).
func UniqueObject(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))

	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}

	seen := map[string]bool{}

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return false
		}

		// encoding/json folds keys by Unicode rules (U+017F matches s):
		// a non-ASCII key is refused rather than folded differently.
		k, _ := tok.(string)
		if !ascii(k) {
			return false
		}

		if k = strings.ToLower(k); seen[k] {
			return false
		}

		seen[k] = true

		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return false
		}
	}

	_, err := dec.Token()

	return err == nil
}

// ascii reports a string of ASCII bytes only.
func ascii(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}

	return true
}

// StatusFields reports whether data, a JSON object, names a status or a
// code field at all, whatever its value: an empty or null field is
// present too (srsmail's validation reply carries neither).
func StatusFields(data []byte) bool {
	var f struct {
		Status json.RawMessage `json:"status"`
		Code   json.RawMessage `json:"code"`
	}

	return json.Unmarshal(data, &f) != nil || f.Status != nil || f.Code != nil
}

// StrictText reports JSON text in valid UTF-8 whose \u escapes pair
// every surrogate: encoding/json would turn an unpaired one into U+FFFD
// and let a malformed reply pass as a valid value (RFC 8259 §8.2).
func StrictText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}

	high := false // a high surrogate escape waits for its low half

	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			if high {
				return false
			}

			continue
		}

		k, w, ok := escape(data[i:])
		if !ok || (k == lowSurrogate) != high {
			return false
		}

		high = k == highSurrogate
		i += w - 1
	}

	return !high
}

// The kinds of a JSON escape.
const (
	otherEscape = iota
	highSurrogate
	lowSurrogate
)

// escape classifies the escape at the start of data and gives its
// length: two bytes, or six for \uXXXX.
func escape(data []byte) (kind, width int, ok bool) {
	if len(data) < 2 || data[1] != 'u' {
		return otherEscape, 2, len(data) >= 2
	}

	if len(data) < 6 {
		return 0, 0, false
	}

	v, err := strconv.ParseUint(string(data[2:6]), 16, 16)

	switch {
	case err != nil:
		return 0, 0, false
	case v >= 0xD800 && v < 0xDC00:
		return highSurrogate, 6, true
	case v >= 0xDC00 && v < 0xE000:
		return lowSurrogate, 6, true
	}

	return otherEscape, 6, true
}
