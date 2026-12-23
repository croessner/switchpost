package receive

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// The static conditions of the end_of_headers rules (M10.2, ARCHITECTURE
// "Static patterns and field counts at the end of the headers").

// maxHeaderValue bounds one field value a pattern sees, before and after
// decoding. A longer one is an error, never cut.
const maxHeaderValue = 64 << 10

// headerCond is a compiled smtpd.when; every part that is set must hold.
type headerCond struct {
	listeners           []string
	clients, notClients []netip.Prefix
	authenticated, null bool
	match               *headerMatch
	count               *headerCount
}

type headerMatch struct {
	name, view      string
	pattern, unless *regexp.Regexp
}

type headerCount struct {
	name                 string
	equal, not, moreThan int64 // -1 is unset
}

func compileHeaderCond(w config.HeaderCondition) headerCond {
	c := headerCond{
		listeners: w.Listeners, clients: prefixes(w.ClientIPs), notClients: prefixes(w.ClientIPsNot),
		authenticated: w.Authenticated, null: w.SenderIsNull,
	}

	// Load has compiled the expressions.
	if m := w.Matches; m.Name != "" {
		c.match = &headerMatch{name: m.Name, view: m.View, pattern: regexp.MustCompile(m.Pattern)}
		if m.Unless != "" {
			c.match.unless = regexp.MustCompile(m.Unless)
		}
	}

	if n := w.Count; n.Name != "" {
		c.count = &headerCount{name: n.Name, equal: n.Equal, not: n.NotEqual, moreThan: n.GreaterThan}
	}

	return c
}

var unfold = strings.NewReplacer("\r\n", "", "\n", "")

// wordDecoder decodes encoded words (RFC 2047) of the character sets the
// Go library knows; a word in another one stays as it is written.
var wordDecoder = mime.WordDecoder{CharsetReader: func(string, io.Reader) (io.Reader, error) { return nil, errCharset }}

var errCharset = errors.New("character set not known")

// render is the field's value as a pattern sees it; false when it is too
// long.
func (m *headerMatch) render(v string) (string, bool) {
	if len(v) > maxHeaderValue {
		return "", false
	}

	if m.view == "raw" {
		return v, true
	}

	s := strings.TrimLeft(unfold.Replace(v), " \t")

	if m.view == "decoded" {
		s = decodeWords(s)
	}

	return s, len(s) <= maxHeaderValue
}

// decodeWords decodes a value word by word when the whole does not decode.
func decodeWords(s string) string {
	if d, err := wordDecoder.DecodeHeader(s); err == nil {
		return d
	}

	parts := strings.SplitAfter(s, " ")
	for i, p := range parts {
		if d, err := wordDecoder.DecodeHeader(p); err == nil {
			parts[i] = d
		}
	}

	return strings.Join(parts, "")
}

// matches reports whether the rule applies; ok is false when a value is
// too long to judge.
func (c *headerCond) matches(f sessionFacts, fields []headerField) (hit, ok bool) {
	switch {
	case len(c.listeners) > 0 && !slices.Contains(c.listeners, f.listener),
		!inPrefixes(c.clients, f.client), notIn(c.notClients, f.client),
		c.authenticated && f.account == "", c.null && !f.nullSender,
		c.count != nil && !c.count.holds(fields):
		return false, true
	case c.match == nil:
		return true, true
	}

	for _, h := range fields {
		if !strings.EqualFold(h.name, c.match.name) {
			continue
		}

		v, ok := c.match.render(h.rawValue())
		if !ok {
			return false, false
		}

		if c.match.pattern.MatchString(v) && (c.match.unless == nil || !c.match.unless.MatchString(v)) {
			return true, true
		}
	}

	return false, true
}

func (n *headerCount) holds(fields []headerField) bool {
	var got int64

	for _, h := range fields {
		if strings.EqualFold(h.name, n.name) {
			got++
		}
	}

	return (n.equal < 0 || got == n.equal) && (n.not < 0 || got != n.not) && (n.moreThan < 0 || got > n.moreThan)
}

// headerAccess is an access map asked with the visible senders.
type headerAccess struct {
	m    lookup.Map
	name string
	key  string // header.from.address or header.sender.address
}

// decide asks the map for each mailbox, address first and then its domain:
// one refusal refuses, then one failure or deferral defers, and only
// mailboxes that are all permitted permit. A message whose From cannot be
// read is refused, or it would pass a list that names its author.
func (a *headerAccess) decide(ctx context.Context, r *rules, f sessionFacts, id, mode string, from, sender []string, parsed bool) string {
	if !parsed {
		return "reject"
	}

	list := from
	if a.key == "header.sender.address" {
		list = sender
	}

	permitted, result := 0, "continue"

	for _, addr := range list {
		switch act := r.accessCheck(ctx, f, id, a.name, a.m, accessKeys(addr)); act {
		case "reject":
			return "reject"
		case "permit":
			permitted++
		case "continue":
		default:
			if r.held(f, id, mode, act) {
				continue
			}

			// PREPEND cannot act on a message whose header has ended.
			result = "defer"
		}
	}

	if result == "continue" && permitted > 0 && permitted == len(list) {
		return "permit"
	}

	return result
}
