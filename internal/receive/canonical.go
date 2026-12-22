package receive

import (
	"context"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
)

// canonical rewrites envelope addresses one to one (ARCHITECTURE
// "Canonical rewriting and automatic blind copies"): the class's own map
// first, then the common map on a genuine miss; per map the full mailbox
// with its domain folded, then the exact @domain. A result is never
// rewritten again.
type canonical struct {
	sender, recipient bool
	senderMaps        []namedMap
	rcptMaps          []namedMap
	// headers are the field names of each header class in use (M10.5).
	headers map[string][]string
}

// headerMaps are the maps of a header class: those of its envelope class.
func (c *canonical) headerMaps(class string) []namedMap {
	if class == "header_recipient" {
		return c.rcptMaps
	}

	return c.senderMaps
}

type namedMap struct {
	name string
	m    lookup.Map
}

func compileCanonical(r *rules, ic config.Instance, lk *lookups) {
	if len(ic.CanonicalClasses) == 0 {
		return
	}

	named := func(names ...string) []namedMap {
		var out []namedMap

		for _, n := range names {
			if n != "" {
				out = append(out, namedMap{n, lk.build(ic, n, canonicalMap)})
			}
		}

		return out
	}

	r.canonical = &canonical{
		sender:     slices.Contains(ic.CanonicalClasses, "envelope_sender"),
		recipient:  slices.Contains(ic.CanonicalClasses, "envelope_recipient"),
		senderMaps: named(ic.CanonicalSenderMap, ic.CanonicalMap),
		rcptMaps:   named(ic.CanonicalRcptMap, ic.CanonicalMap),
		headers:    map[string][]string{},
	}

	for _, class := range ic.CanonicalClasses {
		if names, ok := headerClasses[class]; ok {
			r.canonical.headers[class] = names
		}
	}
}

// canonicalMap keys a static map like the lookups: domains folded.
func canonicalMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	switch {
	case m.Dynamic():
		return dynamic
	case m.Regexp():
		return patternMap(m)
	}

	s := lookup.Static{}
	for k, v := range m.Entries {
		s[config.CanonicalKey(k)] = v
	}

	return s
}

// rewrite returns the canonical form of addr, addr itself after a genuine
// miss in every map, or ok=false after a failure or an invalid value (the
// caller defers).
func (r *rules) rewrite(ctx context.Context, maps []namedMap, addr string) (string, bool) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return addr, true
	}

	local, domain := addr[:at], config.DomainKey(addr[at+1:])

	for _, nm := range maps {
		for _, key := range []string{local + "@" + domain, "@" + domain} {
			res := nm.m.Lookup(ctx, key)

			switch {
			case res.Kind == lookup.Miss:
				continue
			case res.Failed():
				r.lookupFailed("canonical", nm.name, res)

				return "", false
			}

			v := res.Items()
			if len(v) != 1 || !config.CanonicalTarget(v[0]) {
				r.lookupFailed("canonical", nm.name, lookup.Result{Kind: lookup.Contract, Detail: "not one mailbox or @domain"})

				return "", false
			}

			out := v[0]
			if strings.HasPrefix(out, "@") {
				out = local + out // the domain only; local part kept
			}

			// A joined result must still fit the wire.
			if len(out) > queuewire.MaxAddress {
				r.lookupFailed("canonical", nm.name, lookup.Result{Kind: lookup.Contract, Detail: "result longer than an address"})

				return "", false
			}

			return out, true
		}
	}

	return addr, true
}

// sameAddress compares two addresses with their domains folded: a
// rewrite that changes only the domain's case is no rewrite.
func sameAddress(a, b string) bool {
	return config.CanonicalKey(a) == config.CanonicalKey(b)
}

// canonicalRecipient is the effective form of a received recipient.
func (r *rules) canonicalRecipient(ctx context.Context, addr string) (string, bool) {
	if r == nil || r.canonical == nil || !r.canonical.recipient || r.dirs[domainOf(addr)].returns {
		// srsmail's return addresses are never rewritten: a mapping of
		// their domain would let a forged one past its validation.
		return addr, true
	}

	return r.rewrite(ctx, r.canonical.rcptMaps, addr)
}

// canonicalSender is the effective form of a non-null envelope sender.
func (r *rules) canonicalSender(ctx context.Context, addr string) (string, bool) {
	if r == nil || r.canonical == nil || !r.canonical.sender || addr == "" {
		return addr, true
	}

	return r.rewrite(ctx, r.canonical.senderMaps, addr)
}
