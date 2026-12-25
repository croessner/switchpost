//go:build unix

package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// maxJSONDepth bounds the nesting of a request.
const maxJSONDepth = 64

// inspect reads the bounded body and refuses what two JSON readers could
// understand differently: repeated names, names that differ only in case, and
// protocol header fields that contradict the body. The SDK then reads
// exactly what was inspected.
func (s *Server) inspect(r *http.Request) *refusal {
	if r.Method != http.MethodPost {
		return nil
	}

	b, err := io.ReadAll(io.LimitReader(r.Body, s.service.Limits.MaxRequestBytes+1))
	if err != nil {
		return &refusal{status: http.StatusBadRequest, result: resultRejected, reason: "unreadable_body"}
	}

	if int64(len(b)) > s.service.Limits.MaxRequestBytes {
		return &refusal{status: http.StatusRequestEntityTooLarge, result: resultRejected, reason: "body_too_large"}
	}

	if reason := defect(r.Header, bytes.TrimSpace(b)); reason != "" {
		return &refusal{status: http.StatusBadRequest, result: resultRejected, reason: reason}
	}

	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))

	return nil
}

// defect says why a body is refused, or nothing.
func defect(h http.Header, b []byte) string {
	if len(b) > 0 && b[0] == '[' {
		return "batch_not_supported"
	}

	// The SDK would read the first value and ignore what follows it.
	if !json.Valid(b) || b[0] != '{' {
		return "invalid_json"
	}

	if repeats(b) {
		return "duplicate_json_names"
	}

	method, tool, ok := asked(b)
	if !ok {
		return "ambiguous_message"
	}

	// Without the field the SDK assumes a version that is not served here.
	if method != "initialize" && h.Get("MCP-Protocol-Version") == "" {
		return "protocol_version_missing"
	}

	if v := h.Get("Mcp-Method"); v != "" && v != method {
		return "mcp_method_mismatch"
	}

	if v := h.Get("Mcp-Name"); v != "" && method == "tools/call" && v != tool {
		return "mcp_name_mismatch"
	}

	return ""
}

// asked returns the method of a message and the tool it calls.
func asked(b []byte) (method, tool string, ok bool) {
	message, ok := members(b, "jsonrpc", "id", "method", "params")
	if !ok || !stringMember(message, "method", &method) {
		return "", "", false
	}

	raw, given := message["params"]
	if !given {
		return method, "", true
	}

	if raw[0] != '{' {
		return "", "", false
	}

	if method != "tools/call" {
		return method, "", true
	}

	params, ok := members(raw, "name", "arguments", "_meta")

	return method, tool, ok && stringMember(params, "name", &tool)
}

// members reads an object and refuses a name that is one of names in another
// case.
func members(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, false
	}

	for k := range m {
		for _, n := range names {
			if k != n && strings.EqualFold(k, n) {
				return nil, false
			}
		}
	}

	return m, true
}

func stringMember(m map[string]json.RawMessage, name string, out *string) bool {
	raw, ok := m[name]

	return !ok || json.Unmarshal(raw, out) == nil
}

// repeats reports whether an object in valid JSON names a member twice, or is
// nested too deeply to tell.
func repeats(b []byte) bool {
	type level struct {
		names map[string]bool // nil in an array
		value bool            // a member's value comes next
	}

	var stack []level

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	for {
		tok, err := dec.Token()
		if err != nil {
			return false // the end; the caller checked the syntax
		}

		d, isDelim := tok.(json.Delim)
		if isDelim && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]

			continue
		}

		if n := len(stack); n > 0 && stack[n-1].names != nil {
			top := &stack[n-1]

			if !top.value {
				name, _ := tok.(string)
				if top.names[name] {
					return true
				}

				top.names[name] = true
			}

			top.value = !top.value
		}

		if isDelim {
			l := level{}
			if d == '{' {
				l.names = map[string]bool{}
			}

			if stack = append(stack, l); len(stack) > maxJSONDepth {
				return true
			}
		}
	}
}
