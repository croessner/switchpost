package hooks

import (
	"encoding/json"
	"net/netip"
	"strings"
)

// Filter is a subscription filter (§4.1.1): a FilterOperator with
// nested filters, or one FilterCondition. The zero Filter matches
// everything (null in the registration). Only the conditions the draft
// adds are implemented; the Email conditions of RFC 8621 are refused by
// the configuration.
type Filter struct {
	// Operator is AND, OR or NOT; empty for a condition or no filter.
	Operator   string
	Conditions []Filter
	Cond       *Condition
}

// Condition is a FilterCondition; every property set must match.
type Condition struct {
	EnvelopeFrom  *string
	EnvelopeTo    *string
	ClientIP      *netip.Prefix
	ServerPort    *uint16
	TLS           *bool
	Authenticated *bool
	AuthLogin     *string
}

// Facts are what a filter is evaluated against; a fact that is not
// available at the stage makes its condition false (§4.1.1).
type Facts struct {
	HaveEnvelope  bool
	From          string   // the reverse-path, "" for the null path
	To            []string // recipients not failed, deferred or discarded
	ClientIP      netip.Addr
	ServerPort    uint16
	TLS           bool
	Authenticated bool
	AuthLogin     string
}

// IsZero reports whether the filter matches everything.
func (f Filter) IsZero() bool { return f.Operator == "" && f.Cond == nil }

// Match evaluates the filter.
func (f Filter) Match(x Facts) bool {
	switch f.Operator {
	case "AND":
		for _, c := range f.Conditions {
			if !c.Match(x) {
				return false
			}
		}

		return true
	case "OR":
		for _, c := range f.Conditions {
			if c.Match(x) {
				return true
			}
		}

		return false
	case "NOT":
		// RFC 8620 §5.5: NOT is true when none of the conditions is.
		for _, c := range f.Conditions {
			if c.Match(x) {
				return false
			}
		}

		return true
	}

	if f.Cond == nil {
		return true
	}

	return f.Cond.match(x)
}

func (c *Condition) match(x Facts) bool {
	return c.matchEnvelope(x) && c.matchSession(x)
}

func (c *Condition) matchEnvelope(x Facts) bool {
	if c.EnvelopeFrom != nil && (!x.HaveEnvelope || !addressMatch(*c.EnvelopeFrom, x.From)) {
		return false
	}

	if c.EnvelopeTo != nil {
		hit := false

		for _, to := range x.To {
			if addressMatch(*c.EnvelopeTo, to) {
				hit = true

				break
			}
		}

		if !x.HaveEnvelope || !hit {
			return false
		}
	}

	return true
}

func (c *Condition) matchSession(x Facts) bool {
	if c.ClientIP != nil && (!x.ClientIP.IsValid() || !c.ClientIP.Contains(x.ClientIP.Unmap())) {
		return false
	}

	if c.ServerPort != nil && (x.ServerPort == 0 || *c.ServerPort != x.ServerPort) {
		return false
	}

	if c.TLS != nil && *c.TLS != x.TLS {
		return false
	}

	if c.Authenticated != nil && *c.Authenticated != x.Authenticated {
		return false
	}

	if c.AuthLogin != nil && (!x.Authenticated || !wildcard(*c.AuthLogin, x.AuthLogin)) {
		return false
	}

	return true
}

// addressMatch compares an address with a pattern: the domain
// case-insensitively, the local part exactly (§4.1.1).
func addressMatch(pattern, addr string) bool {
	pi, ai := strings.LastIndexByte(pattern, '@'), strings.LastIndexByte(addr, '@')
	if pi < 0 || ai < 0 {
		return wildcard(pattern, addr)
	}

	return wildcard(pattern[:pi], addr[:ai]) && wildcard(strings.ToLower(pattern[pi+1:]), strings.ToLower(addr[ai+1:]))
}

// MarshalJSON writes the filter as in the registration (null for none).
func (f Filter) MarshalJSON() ([]byte, error) {
	if f.Operator != "" {
		return json.Marshal(struct {
			Operator   string   `json:"operator"`
			Conditions []Filter `json:"conditions"`
		}{f.Operator, f.Conditions})
	}

	if f.Cond == nil {
		return []byte("null"), nil
	}

	m := map[string]any{}
	c := f.Cond

	if c.EnvelopeFrom != nil {
		m["envelopeFrom"] = *c.EnvelopeFrom
	}

	if c.EnvelopeTo != nil {
		m["envelopeTo"] = *c.EnvelopeTo
	}

	if c.ClientIP != nil {
		if c.ClientIP.IsSingleIP() {
			m["clientIp"] = c.ClientIP.Addr().String()
		} else {
			m["clientIp"] = c.ClientIP.String()
		}
	}

	if c.ServerPort != nil {
		m["serverPort"] = *c.ServerPort
	}

	if c.TLS != nil {
		m["tls"] = *c.TLS
	}

	if c.Authenticated != nil {
		m["authenticated"] = *c.Authenticated
	}

	if c.AuthLogin != nil {
		m["authLogin"] = *c.AuthLogin
	}

	return json.Marshal(m)
}
