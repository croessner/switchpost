package config

import (
	"math"
	"path/filepath"
	"strconv"
	"strings"
)

// queryParams returns the positional parameters of a PostgreSQL query
// outside string literals, quoted identifiers, dollar-quoted strings and
// comments.
func queryParams(q string) []string {
	var out []string

	for i := 0; i < len(q); {
		next, param := scanToken(q, i)
		if param {
			out = append(out, q[i:next])
		}

		i = next
	}

	return out
}

// scanToken returns the index after the token at i and whether it is a
// positional parameter.
func scanToken(q string, i int) (int, bool) {
	switch c := q[i]; {
	case escapeString(q, i):
		return skipEscaped(q, i+1), false
	case c == '\'' || c == '"':
		return skipQuoted(q, i, c), false
	case strings.HasPrefix(q[i:], "--"):
		return lineEnd(q, i), false
	case strings.HasPrefix(q[i:], "/*"):
		return skipComment(q, i), false
	case c == '$':
		j := i + 1
		for j < len(q) && q[j] >= '0' && q[j] <= '9' {
			j++
		}

		if j > i+1 {
			return j, true
		}

		return skipDollar(q, i), false
	default:
		return i + 1, false
	}
}

// escapeString reports an E'...' string starting at i.
func escapeString(q string, i int) bool {
	c := q[i]

	return (c == 'E' || c == 'e') && i+1 < len(q) && q[i+1] == '\'' && (i == 0 || !identByte(q[i-1]))
}

// lineEnd returns the index after the line comment at i.
func lineEnd(q string, i int) int {
	if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
		return i + j + 1
	}

	return len(q)
}

// identByte reports a byte that may continue an identifier.
func identByte(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= 0x80
}

// skipEscaped returns the index after an E'...' string, where a backslash
// escapes the next byte and a doubled quote continues it.
func skipEscaped(q string, i int) int {
	for j := i + 1; j < len(q); j++ {
		switch {
		case q[j] == '\\':
			j++
		case q[j] == '\'' && j+1 < len(q) && q[j+1] == '\'':
			j++
		case q[j] == '\'':
			return j + 1
		}
	}

	return len(q)
}

// skipComment returns the index after a block comment; PostgreSQL block
// comments nest.
func skipComment(q string, i int) int {
	depth := 0

	for j := i; j+1 < len(q); j++ {
		switch {
		case q[j] == '/' && q[j+1] == '*':
			depth++
			j++
		case q[j] == '*' && q[j+1] == '/':
			depth--
			j++

			if depth == 0 {
				return j + 1
			}
		}
	}

	return len(q)
}

// skipQuoted returns the index after a quoted run; a doubled quote
// continues it.
func skipQuoted(q string, i int, quote byte) int {
	for j := i + 1; j < len(q); j++ {
		if q[j] == quote {
			if j+1 < len(q) && q[j+1] == quote {
				j++

				continue
			}

			return j + 1
		}
	}

	return len(q)
}

// skipDollar returns the index after a dollar-quoted string $tag$...$tag$,
// or after the dollar sign alone.
func skipDollar(q string, i int) int {
	j := i + 1
	for j < len(q) && (q[j] == '_' || q[j] >= 'a' && q[j] <= 'z' || q[j] >= 'A' && q[j] <= 'Z' || q[j] >= '0' && q[j] <= '9') {
		j++
	}

	if j >= len(q) || q[j] != '$' {
		return i + 1
	}

	tag := q[i : j+1]
	if k := strings.Index(q[j+1:], tag); k >= 0 {
		return j + 1 + k + len(tag)
	}

	return len(q)
}

// validateLookupHelper checks the optional lookup program (M4.4 WP-1): a
// socket, peers in range and maps whose query takes the key as its one
// parameter, through a PostgreSQL profile.
func validateLookupHelper(c *Config, fail func(Code, Path, string, ...Source)) {
	h, hp := c.LookupHelper, Path{"lookup.helper"}

	if h.Socket == "" {
		if len(h.Providers) > 0 {
			fail(CodeRequired, hp.Child("lookup.socket"), "the helper's socket path")
		}

		return
	}

	if len(h.Providers) == 0 {
		fail(CodeRequired, hp.Child("lookup.providers"), "at least one map")
	}

	// The length prefix of the largest request and reply must fit the
	// digits.
	if d := int64(len(strconv.FormatInt(max(h.MaxQueryBytes, h.MaxReplyBytes), 10))); d > h.MaxLengthDigits {
		fail(CodeConflict, hp.Child("lookup.max_length_digits"), "at least the digits of the largest request or reply")
	}

	queues := queueProfiles(c)

	for i, u := range h.PeerUIDs {
		if u < 0 || u > math.MaxUint32 {
			fail(CodeInvalidValue, hp.Child("lookup.peer_uids").Index(i), "a user ID")
		}
	}

	for _, name := range sortedKeys(h.Providers) {
		p, pp := h.Providers[name], hp.Child("lookup.providers").Child(name)

		if name == "" || strings.ContainsAny(name, " \t\r\n,:") {
			fail(CodeInvalidValue, pp, "a map name without spaces, commas or colons")
		}

		switch prof, ok := c.PostgreSQL[string(p.ProfileRef)]; {
		case !ok:
			fail(CodeUnknownReference, pp.Child("lookup.profile_ref"), "the name of a postgresql.profiles entry")
		case queues[dbIdentity(prof)]:
			// The queue's role could read every message.
			fail(CodeConflict, pp.Child("lookup.profile_ref"), "a database role of its own, not that of a queue store")
		}

		if !onlyKeyParam(p.Query) {
			fail(CodeInvalidValue, pp.Child("lookup.query"), "a query whose only parameter is $1, the key")
		}
	}
}

// onlyKeyParam reports whether $1 is the query's only parameter.
func onlyKeyParam(q string) bool {
	params := queryParams(q)
	ok := len(params) > 0

	for _, p := range params {
		ok = ok && p == "$1"
	}

	return ok
}

// dbIdentity is what makes two profiles the same database role: roles
// are cluster-wide, so the database does not count.
// The endpoint is compared as the socket it names.
func dbIdentity(p PostgreSQLProfile) string {
	if dir, port, err := PostgreSQLSocket(p.Endpoint); err == nil {
		return filepath.Clean(dir) + "\x00" + strconv.Itoa(int(port)) + "\x00" + p.Username
	}

	return p.Endpoint + "\x00" + p.Username
}

// queueProfiles are the database identities of every PostgreSQL queue
// store.
func queueProfiles(c *Config) map[string]bool {
	out := map[string]bool{}

	for _, in := range c.Instances {
		if p, ok := c.PostgreSQL[string(in.Store.ProfileRef)]; ok && in.Store.Type == "postgresql" {
			out[dbIdentity(p)] = true
		}
	}

	return out
}
