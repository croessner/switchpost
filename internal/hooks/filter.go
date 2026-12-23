package hooks

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/mailobj"
)

// Filter is a subscription filter (§4.1.1): a FilterOperator with
// nested filters, or one FilterCondition. The zero Filter matches
// everything (null in the registration).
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
	// The Email conditions (RFC 8621 §4.4.1); Header is a field name and
	// perhaps the text it contains.
	MinSize, MaxSize                       *uint64
	HasAttachment                          *bool
	Text, From, To, Cc, Bcc, Subject, Body *string
	Header                                 []string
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
	// Message is the message where the stage has one, else nil.
	Message *mailobj.Message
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
	return c.matchEnvelope(x) && c.matchSession(x) && c.matchMessage(x.Message)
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

// NeedsMessage reports a condition that looks into the message.
func (f Filter) NeedsMessage() bool {
	return slices.ContainsFunc(f.Conditions, Filter.NeedsMessage) || f.Cond != nil && f.Cond.needsMessage()
}

func (c *Condition) needsMessage() bool {
	return c.MinSize != nil || c.MaxSize != nil || c.HasAttachment != nil || c.Header != nil || slices.ContainsFunc(c.texts(), func(t textCond) bool { return t.want != nil })
}

// textCond is a condition that searches text.
type textCond struct {
	name string
	want *string
	has  func(m *mailobj.Message, s string) bool
}

func (c *Condition) texts() []textCond {
	field := func(n string) func(*mailobj.Message, string) bool {
		return func(m *mailobj.Message, s string) bool { return m.FieldHas(n, s) }
	}

	return []textCond{
		{"text", c.Text, (*mailobj.Message).TextHas}, {"from", c.From, field("From")}, {"to", c.To, field("To")}, {"cc", c.Cc, field("Cc")},
		{"bcc", c.Bcc, field("Bcc")}, {"subject", c.Subject, field("Subject")}, {"body", c.Body, (*mailobj.Message).BodyHas},
	}
}

func (c *Condition) matchMessage(m *mailobj.Message) bool {
	if !c.needsMessage() {
		return true
	}

	if m == nil {
		return false
	}

	size := uint64(m.Size()) //nolint:gosec // a length
	if c.MinSize != nil && size < *c.MinSize || c.MaxSize != nil && size >= *c.MaxSize {
		return false
	}

	if c.HasAttachment != nil && *c.HasAttachment != m.HasAttachment() {
		return false
	}

	if len(c.Header) > 0 && !m.FieldHas(c.Header[0], strings.Join(c.Header[1:], "")) {
		return false
	}

	return !slices.ContainsFunc(c.texts(), func(t textCond) bool { return t.want != nil && !t.has(m, *t.want) })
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

	c := f.Cond
	m := map[string]any{}

	put(m, "envelopeFrom", c.EnvelopeFrom)
	put(m, "envelopeTo", c.EnvelopeTo)
	put(m, "serverPort", c.ServerPort)
	put(m, "tls", c.TLS)
	put(m, "authenticated", c.Authenticated)
	put(m, "authLogin", c.AuthLogin)
	put(m, "minSize", c.MinSize)
	put(m, "maxSize", c.MaxSize)
	put(m, "hasAttachment", c.HasAttachment)

	if c.ClientIP != nil {
		if m["clientIp"] = c.ClientIP.String(); c.ClientIP.IsSingleIP() {
			m["clientIp"] = c.ClientIP.Addr().String()
		}
	}

	if len(c.Header) > 0 {
		m["header"] = c.Header
	}

	for _, t := range c.texts() {
		put(m, t.name, t.want)
	}

	return json.Marshal(m)
}

// put sets a member that is given.
func put[T any](m map[string]any, name string, v *T) {
	if v != nil {
		m[name] = *v
	}
}
