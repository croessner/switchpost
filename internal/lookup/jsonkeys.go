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

		k, _ := tok.(string)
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
