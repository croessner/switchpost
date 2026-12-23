package receive

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/idna"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// DNS checks of MAIL and RCPT rules (M5; ARCHITECTURE "Rejection policy
// by reason", docs/status.md): an unknown sender or recipient domain, an
// unknown HELO name and a client address without a PTR record. Only a
// conclusive negative answer refuses; a failure, timeout or bogus answer
// is a temporary lookup error and never proves absence.

// Results of one DNS check besides "continue" and "error".
const (
	actionUnknownDomain = "unknown_domain"
	actionUnknownHelo   = "unknown_helo"
	actionUnknownClient = "unknown_client"
)

// dnsChecker answers the questions of the checks.
type dnsChecker interface {
	MX(ctx context.Context, domain string) (dnsres.MX, error)
	Addrs(ctx context.Context, host string) (dnsres.Addrs, error)
	// A asks for A records only.
	A(ctx context.Context, host string) ([]netip.Addr, error)
	// HasPTR reports whether addr has a PTR record.
	HasPTR(ctx context.Context, addr netip.Addr) (bool, error)
	// PTR are the names of addr.
	PTR(ctx context.Context, addr netip.Addr) ([]string, error)
}

// resolverChecker asks a configured resolver profile.
type resolverChecker struct{ r *dnsres.Resolver }

func (c resolverChecker) MX(ctx context.Context, domain string) (dnsres.MX, error) {
	return c.r.MX(ctx, domain)
}

func (c resolverChecker) Addrs(ctx context.Context, host string) (dnsres.Addrs, error) {
	return c.r.Addrs(ctx, host)
}

func (c resolverChecker) A(ctx context.Context, host string) ([]netip.Addr, error) {
	return c.r.A(ctx, host)
}

func (c resolverChecker) HasPTR(ctx context.Context, addr netip.Addr) (bool, error) {
	return c.r.HasPTR(ctx, addr)
}

func (c resolverChecker) PTR(ctx context.Context, addr netip.Addr) ([]string, error) {
	return c.r.PTR(ctx, addr)
}

// dnsMemo keeps one session's conclusive results; failures are asked
// again. Its size is bounded so a long session cannot grow it.
type dnsMemo struct {
	mu   sync.Mutex
	from string // the resolver profile the answers came from
	seen map[string]string
	// found are the conclusive findings, by what they are about.
	found map[foundKey]string
}

// foundKey names a check and what it looked at: the client, which XCLIENT
// may replace, and for a hello check the name, which each hello replaces.
type foundKey struct{ source, check, client, helo string }

// note records a finding of resolver profile c. Two rules may read the same
// list differently: a listing stands.
func (m *dnsMemo) note(c string, k foundKey, result string) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.from != c {
		return
	}

	if m.found == nil {
		m.found = map[foundKey]string{}
	}

	if _, known := m.found[k]; (known || len(m.found) < maxDNSMemo) && m.found[k] != "listed" {
		m.found[k] = result
	}
}

// findings are those about the client and its present hello name, in a fixed
// order.
func (m *dnsMemo) findings(client, helo string) []cleanupwire.Finding {
	if m == nil {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var out []cleanupwire.Finding

	for k, v := range m.found {
		if k.client == client && (k.helo == "" || k.helo == helo) {
			out = append(out, cleanupwire.Finding{Source: k.source, Check: k.check, Result: v})
		}
	}

	slices.SortFunc(out, func(a, b cleanupwire.Finding) int {
		return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Check, b.Check))
	})

	return out
}

const maxDNSMemo = 256

// get returns a kept answer of resolver profile c. A reload that
// selects another profile forgets the answers of the old one; one that
// keeps it keeps them (a profile's settings change only on restart).
func (m *dnsMemo) get(c, key string) (string, bool) {
	if m == nil {
		return "", false
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.from != c {
		m.from, m.seen, m.found = c, nil, nil
	}

	v, ok := m.seen[key]

	return v, ok
}

// use forgets the answers when a transaction selects another resolver
// profile, also one that asks nothing.
func (m *dnsMemo) use(c string) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.from != c {
		m.from, m.seen, m.found = c, nil, nil
	}
}

func (m *dnsMemo) put(c, key, v string) {
	if m == nil || v == "error" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.from != c {
		m.from, m.seen, m.found = c, nil, nil
	}

	if m.seen == nil {
		m.seen = map[string]string{}
	}

	if len(m.seen) < maxDNSMemo {
		m.seen[key] = v
	}
}

// dnsDomainKey is the memo key of a domain check of addr, or the answer
// without a question: "continue" for the null address, an address
// literal and a served domain, "error" when a domain map failed.
func (r *rules) dnsDomainKey(ctx context.Context, f sessionFacts, addr string) (key, answer string) {
	d := domainOf(addr)
	if addr == "" || strings.HasPrefix(d, "[") {
		return "", "continue"
	}

	switch served, failed := r.isServed(ctx, f, addr); {
	case failed:
		return "", "error"
	case served:
		return "", "continue"
	}

	return "domain:" + d, ""
}

// noteDNS records what a check found about the client itself.
func (r *rules) noteDNS(f sessionFacts, use, v string) {
	check, ok := map[string]string{"unknown_helo_hostname": "helo_hostname", "unknown_reverse_client_hostname": "reverse_client_hostname"}[use]
	if !ok || v == "error" {
		return
	}

	result := "known"
	if v != "continue" {
		result = "unknown"
	}

	k := foundKey{source: "dns", check: check, client: addrText(f.client)}
	if check == "helo_hostname" {
		k.helo = strings.ToLower(f.heloName)
	}

	f.dns.note(r.dnsProfile, k, result)
}

// dnsCheck runs one unknown_* check: "continue", "error" or the
// check's refusal.
func (r *rules) dnsCheck(ctx context.Context, use string, f sessionFacts, addr string) string {
	if r.dns == nil {
		return "error"
	}

	var key string

	switch use {
	case "unknown_sender_domain", "unknown_recipient_domain":
		var skip string
		if key, skip = r.dnsDomainKey(ctx, f, addr); skip != "" {
			return skip
		}
	case "unknown_helo_hostname":
		if f.heloName == "" || strings.HasPrefix(f.heloName, "[") {
			return "continue"
		}

		key = "helo:" + strings.ToLower(f.heloName)
	case "unknown_reverse_client_hostname":
		if !f.client.IsValid() {
			return "continue"
		}

		key = "ptr:" + f.client.Unmap().String()
	default:
		return "error"
	}

	if v, ok := f.dns.get(r.dnsProfile, key); ok {
		r.noteDNS(f, use, v)

		return v
	}

	name := key[strings.IndexByte(key, ':')+1:]

	var v string

	switch use {
	case "unknown_helo_hostname":
		v = r.heloKnown(ctx, name)
	case "unknown_reverse_client_hostname":
		v = r.clientKnown(ctx, f.client)
	default:
		v = r.domainKnown(ctx, name)
	}

	f.dns.put(r.dnsProfile, key, v)

	r.noteDNS(f, use, v)

	if v == "error" {
		r.log.Warn("dns check unavailable", "check", use, "listener", f.listener)
	}

	return v
}

// domainKnown: a domain with MX hosts, or without MX but with an
// address, can receive mail; one that does not exist, has neither, or
// publishes a Null MX (RFC 7505 §3) cannot.
func (r *rules) domainKnown(ctx context.Context, domain string) string {
	a, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return actionUnknownDomain
	}

	mx, err := r.dns.MX(ctx, a)

	switch {
	case err != nil:
		return "error"
	case mx.Kind == dnsres.MXHosts:
		return "continue"
	case mx.Kind != dnsres.MXImplicit:
		return actionUnknownDomain
	}

	return addressVerdict(r.dns.Addrs(ctx, a))(actionUnknownDomain)
}

// heloKnown: a HELO name needs an address or MX records; either one
// is enough, and only two conclusive negative answers refuse.
func (r *rules) heloKnown(ctx context.Context, name string) string {
	a, err := idna.Lookup.ToASCII(strings.TrimSuffix(name, "."))
	if err != nil {
		return actionUnknownHelo
	}

	v := addressVerdict(r.dns.Addrs(ctx, a))(actionUnknownHelo)
	if v == "continue" {
		return v
	}

	mx, err := r.dns.MX(ctx, a)

	switch {
	case err == nil && mx.Kind == dnsres.MXHosts:
		return "continue"
	case err != nil:
		return "error"
	default:
		return v
	}
}

// clientKnown: the client address needs a PTR record.
func (r *rules) clientKnown(ctx context.Context, addr netip.Addr) string {
	ok, err := r.dns.HasPTR(ctx, addr)

	switch {
	case err != nil:
		return "error"
	case ok:
		return "continue"
	default:
		return actionUnknownClient
	}
}

// addressVerdict turns an address answer into continue, error or the
// given refusal; a partial answer with addresses is enough, one without
// is a failure, never absence.
func addressVerdict(a dnsres.Addrs, err error) func(string) string {
	return func(unknown string) string {
		switch {
		case err != nil:
			return "error"
		case len(a.IPs) > 0:
			return "continue"
		case a.Partial:
			return "error"
		default:
			return unknown
		}
	}
}
