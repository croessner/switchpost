package lookup

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// Pattern is one entry of a pattern map: an RE2 expression and the
// values of a key it matches. A value may name the expression's
// submatches as $1 or ${name}.
type Pattern struct {
	Expr   string
	Values []string
}

// Regexp is a map of patterns tried in order (Postfix pcre_table(5) and
// regexp_table(5), with RE2 syntax): the first expression that matches
// the whole key or a part of it, as the expression says, gives the hit.
type Regexp struct {
	entries []regexpEntry
}

type regexpEntry struct {
	re     *regexp.Regexp
	values []string
}

// NewRegexp compiles the patterns in order.
func NewRegexp(ps []Pattern) (*Regexp, error) {
	r := &Regexp{entries: make([]regexpEntry, 0, len(ps))}

	for i, p := range ps {
		re, err := regexp.Compile(p.Expr)
		if err != nil {
			return nil, fmt.Errorf("pattern %d: %w", i, err)
		}

		r.entries = append(r.entries, regexpEntry{re: re, values: p.Values})
	}

	return r, nil
}

// Lookup returns the values of the first matching pattern, with its
// submatches substituted; no match is a miss.
func (r *Regexp) Lookup(_ context.Context, key string) Result {
	for _, e := range r.entries {
		m := e.re.FindStringSubmatchIndex(key)
		if m == nil {
			continue
		}

		list := make([]string, len(e.values))

		for i, v := range e.values {
			if strings.Contains(v, "$") {
				v = string(e.re.ExpandString(nil, v, key, m))
			}

			list[i] = v
		}

		return Result{Kind: Hit, List: list}
	}

	return Result{Kind: Miss}
}
