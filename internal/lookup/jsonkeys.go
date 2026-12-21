package lookup

import (
	"bytes"
	"encoding/json"
	"strings"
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
