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

// MaxExpansion bounds the values of one hit: every $ reference counts
// as the whole key, so the bound holds before anything is expanded.
const MaxExpansion = 64 << 10

// references counts the submatch references of a value; $$ is a literal
// dollar, not a reference.
func references(v string) int {
	n := 0

	for i := 0; i < len(v); i++ {
		if v[i] != '$' {
			continue
		}

		if i+1 < len(v) && v[i+1] == '$' {
			i++

			continue
		}

		n++
	}

	return n
}

// Lookup returns the values of the first matching pattern, with its
// submatches substituted; no match is a miss. A substitution that
// yields an empty value or could exceed MaxExpansion is a contract
// error, never a hit.
func (r *Regexp) Lookup(_ context.Context, key string) Result {
	for _, e := range r.entries {
		m := e.re.FindStringSubmatchIndex(key)
		if m == nil {
			continue
		}

		bound := 0
		for _, v := range e.values {
			bound += len(v) - strings.Count(v, "$$") + references(v)*len(key)
		}

		if bound > MaxExpansion {
			return Result{Kind: Contract, Detail: "substitution too long"}
		}

		list := make([]string, len(e.values))

		for i, v := range e.values {
			if strings.Contains(v, "$") {
				v = string(e.re.ExpandString(nil, v, key, m))
			}

			if v == "" {
				return Result{Kind: Contract, Detail: "empty substitution"}
			}

			list[i] = v
		}

		return Result{Kind: Hit, List: list}
	}

	return Result{Kind: Miss}
}
