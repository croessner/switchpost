package receive

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
)

// bccStageTimeout bounds all copy lookups of one message before the DATA
// reply; exceeding it defers the transaction.
const bccStageTimeout = 10 * time.Second

// bccRule is one compiled automatic copy rule (ARCHITECTURE "Canonical
// rewriting and automatic blind copies").
type bccRule struct {
	id, source, key, target string
	mapName                 string
	m                       lookup.Map
	allowed                 []string
	route                   string
	// archive keeps every source association: a copy that would lose
	// one defers the message (ARCHITECTURE "Archive copies and role-specific controls").
	archive bool
}

// origin is what one accepted RCPT contributes to recipient copy rules.
type origin struct {
	received, canonical string
	// added marks an address an envelope change added: its copies name
	// no RCPT (M3.4 WP-9b).
	added bool
	// returns marks a source whose every target, after canonical
	// rewriting and aliases, is an SRS return (M6.1).
	returns bool
	// gone marks an RCPT a filter removed: no recipient rule copies it, and
	// its position still numbers the origins (M13.2).
	gone bool
	// hidden marks an automatic copy another instance handed over: it is not
	// copied again, and its position still numbers the origins.
	hidden bool
}

func compileBcc(r *rules, ic config.Instance, lk *lookups) {
	for _, c := range ic.BccRules {
		b := bccRule{
			id: c.ID, source: c.Source, key: c.Key, target: c.Target, mapName: c.MapRef,
			allowed: lower(c.AllowedDomains), route: string(c.Route), archive: c.Archive,
		}

		if c.MapRef != "" {
			b.m = lk.build(ic, c.MapRef, canonicalMap)
		}

		r.bcc = append(r.bcc, b)
	}
}

// copyTarget looks up one source address: the full mailbox with its domain
// folded, then @domain. It returns "" for a genuine miss and ok=false for
// a failure or a value that is not one mailbox inside the allowlist.
func (r *rules) copyTarget(ctx context.Context, b bccRule, addr string) (string, bool) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return "", true
	}

	local, domain := addr[:at], config.DomainKey(addr[at+1:])

	for _, key := range []string{local + "@" + domain, "@" + domain} {
		res := b.m.Lookup(ctx, key)

		switch {
		case res.Kind == lookup.Miss:
			continue
		case res.Failed():
			r.lookupFailed(b.id, b.mapName, res)

			return "", false
		}

		v := res.Items()
		if len(v) != 1 || strings.HasPrefix(v[0], "@") || !config.CanonicalTarget(v[0]) || len(v[0]) > queuewire.MaxAddress {
			r.lookupFailed(b.id, b.mapName, lookup.Result{Kind: lookup.Contract, Detail: "not one mailbox"})

			return "", false
		}

		return v[0], true
	}

	return "", true
}

// copyPlan collects the copies of one message: one recipient per target,
// never merged with a visible recipient.
type copyPlan struct {
	r      *rules
	copies []cleanupwire.Recipient
}

// add records a copy to target from rule b for origin o; a target that
// another rule sends on a different route is ambiguous and defers.
func (p *copyPlan) add(b bccRule, target string, v queuewire.Via) bool {
	if !slices.Contains(b.allowed, domainOf(target)) {
		p.r.bccAlarm(b.id, "target outside bcc.allowed_domains", target)

		return false
	}

	v.Rule, v.RuleID, v.Hidden = "bcc", b.id, true

	for i := range p.copies {
		c := &p.copies[i]
		if !strings.EqualFold(c.Effective, target) {
			continue
		}

		if c.Route != b.route {
			p.r.bccAlarm(b.id, "one target on two routes", target)

			return false
		}

		// The copy exists; more sources than MaxVias keep the copy and
		// drop only the surplus associations.
		switch {
		case slices.ContainsFunc(c.Via, func(o queuewire.Via) bool { return o.Origin == v.Origin && o.RuleID == v.RuleID }):
		case len(c.Via) < queuewire.MaxVias:
			c.Via = append(c.Via, v)
		case b.archive:
			p.r.bccAlarm(b.id, "archive copy would lose a source", target)

			return false
		default:
			p.r.log.Warn("automatic copy keeps no more sources", "rule", b.id, "target", target, "limit", queuewire.MaxVias)
		}

		return true
	}

	p.copies = append(p.copies, cleanupwire.Recipient{Original: target, Effective: target, Route: b.route, Via: []queuewire.Via{v}})

	return true
}

// sender applies a sender rule to the non-null sender.
func (p *copyPlan) sender(ctx context.Context, b bccRule, from, canonical string) bool {
	src := canonical
	if b.key == "original" || src == "" {
		src = from
	}

	if src == "" {
		return true
	}

	t, ok := p.r.copyTarget(ctx, b, src)

	return ok && (t == "" || p.add(b, t, queuewire.Via{Origin: queuewire.NoOrigin, Address: src}))
}

// recipients applies a recipient rule to each accepted RCPT.
func (p *copyPlan) recipients(ctx context.Context, b bccRule, origins []origin) bool {
	for i, o := range origins {
		if o.gone || o.hidden || p.r.srsSource(o) {
			// An SRS return is no business mail (ARCHITECTURE "Automatic
			// BCC"): no copy and no lookup.
			continue
		}

		src := o.canonical
		if b.key == "original" {
			src = o.received
		}

		n := i
		if o.added {
			n = queuewire.NoOrigin
		}

		t, ok := p.r.copyTarget(ctx, b, src)
		if !ok || (t != "" && !p.add(b, t, queuewire.Via{Origin: n, Address: o.received})) {
			return false
		}
	}

	return true
}

// archiveKey is an address as archive destinations compare it: the
// local part lower-cased, the domain as its DNS key (A-label).
func archiveKey(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return strings.ToLower(addr)
	}

	return strings.ToLower(addr[:at]) + "@" + config.DomainKey(addr[at+1:])
}

// archiveDelivery reports a message whose every accepted recipient is an
// archive destination of any archive rule: a static target, or an address
// in a map-target rule's allowed domains, which load keeps apart from
// served domains. Such a message is an archive copy arriving again, and
// no archive rule copies it.
func (r *rules) archiveDelivery(origins []origin) bool {
	if len(origins) == 0 {
		return false
	}

	targets := map[string]bool{}

	var domains []string

	for _, b := range r.bcc {
		switch {
		case !b.archive:
		case b.target != "":
			targets[archiveKey(b.target)] = true
		default:
			domains = append(domains, b.allowed...)
		}
	}

	if len(targets) == 0 && len(domains) == 0 {
		return false
	}

	for _, o := range origins {
		if !targets[archiveKey(o.received)] && !slices.Contains(domains, domainOf(o.received)) {
			return false
		}
	}

	return true
}

// copies computes the automatic copies of a message from its senders and
// accepted RCPTs, before alias expansion so a fanout cannot multiply
// them. The null sender skips only sender rules. A
// failed lookup or an invalid target defers the whole message.
func (r *rules) copies(ctx context.Context, from, sender string, origins []origin) ([]cleanupwire.Recipient, bool) {
	if r == nil || len(r.bcc) == 0 {
		return nil, true
	}

	ctx, cancel := context.WithTimeout(ctx, bccStageTimeout)
	defer cancel()

	live := slices.DeleteFunc(slices.Clone(origins), func(o origin) bool { return o.gone })

	if len(live) > 0 && !slices.ContainsFunc(live, func(o origin) bool { return !r.srsSource(o) }) {
		// Only SRS returns: srsmail returns the bounce, no rule copies it.
		return nil, true
	}

	p := &copyPlan{r: r}

	again := r.archiveDelivery(live)

	for _, b := range r.bcc {
		if b.archive && again {
			// The message is an archive copy arriving again: archiving it
			// would loop.
			continue
		}

		switch b.source {
		case "always":
			if !p.add(b, b.target, queuewire.Via{Origin: queuewire.NoOrigin}) {
				return nil, false
			}
		case "sender":
			if !p.sender(ctx, b, from, sender) {
				return nil, false
			}
		case "recipient":
			if !p.recipients(ctx, b, origins) {
				return nil, false
			}
		}
	}

	return p.copies, true
}

// srsReturn reports an address at a domain whose addresses srsmail
// issued for returns (M6.1); receive admits it only for the null sender.
func (r *rules) srsReturn(addr string) bool {
	return r.dirs[domainOf(addr)].returns
}

// srsSource reports a source that is an SRS return: resolved only to
// such targets, or rewritten to one. A received return address that
// resolved elsewhere, Postmaster at the return domain, is ordinary mail
// for the copy rules.
func (r *rules) srsSource(o origin) bool {
	return o.returns || (!strings.EqualFold(o.canonical, o.received) && r.srsReturn(o.canonical))
}

// returnsOnly reports targets that are all SRS returns.
func (r *rules) returnsOnly(targets []string) bool {
	return r != nil && len(targets) > 0 && !slices.ContainsFunc(targets, func(t string) bool { return !r.srsReturn(t) })
}

// bccAlarm logs a broken copy mapping at error level with the target, the
// operator's own map data.
func (r *rules) bccAlarm(rule, reason, target string) {
	r.log.Error("automatic copy refused", "rule", rule, "reason", reason, "target", target)
}
