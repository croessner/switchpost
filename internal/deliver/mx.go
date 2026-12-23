package deliver

import (
	"context"
	"crypto/x509"
	"errors"
	"iter"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/tlsrpt"
	"github.com/croessner/switchpost/smtp"
)

// MXResolver resolves mail exchangers and their addresses; dnsres.Resolver
// implements it.
type MXResolver interface {
	MX(ctx context.Context, domain string) (dnsres.MX, error)
	Addrs(ctx context.Context, host string) (dnsres.Addrs, error)
	TLSA(ctx context.Context, name string) (dnsres.TLSA, error)
	TXT(ctx context.Context, name string) (dnsres.TXT, error)
}

// Self names this instance as a mail exchanger: its host names and the
// addresses it listens on (ARCHITECTURE "MX ordering and budgets").
type Self struct {
	Names map[string]bool
	Addrs map[netip.Addr]bool
	// Input reports an address one of the instance's listeners takes mail
	// at (M10.1); nil knows none.
	Input func(netip.Addr) bool
}

// addressed reports whether any address identifies this instance.
func (s Self) addressed() bool { return len(s.Addrs) > 0 || s.Input != nil }

// is reports an address of this instance.
func (s Self) is(a netip.Addr) bool {
	a = a.Unmap()

	return s.Addrs[a] || s.Input != nil && s.Input(a)
}

// MXConfig configures mx routes.
type MXConfig struct {
	Resolver MXResolver
	// Budget bounds the whole resolution of one domain: its MX answer
	// and every address query (docs/status.md, "five seconds total per
	// resolution").
	Budget  time.Duration
	Self    Self
	hopPort uint16 // the port a scanner chose; 0 for that of SMTP
	// Outage pauses an exchanger after repeated failures (M12.1).
	Outage config.TargetOutage
	// MaxAddresses bounds the distinct addresses tried per pass, failed
	// connections included; MaxSessions the SMTP sessions.
	MaxAddresses, MaxSessions int
	// Port is 25 outside tests.
	Port uint16
	// Allow is the destination guard; nil allows public unicast only.
	Allow func(netip.Addr) bool
	// Shuffle randomizes equal preferences; nil uses math/rand/v2.
	Shuffle func(n int, swap func(i, j int))
	// DANEOnly is the route's dane_only policy, set per delivery.
	DANEOnly bool
	// TLSOptional, set per delivery, leaves the recipient domain's DANE
	// and MTA-STS policy unconsulted for a message tagged "TLS-Required:
	// No", as if the client supported neither (RFC 8689 §8.4; §4.2.2's
	// "follow any policy" is not done); STARTTLS is still attempted under
	// the route's policy, and an operator's dane_only stays in force.
	TLSOptional bool
	// STS holds MTA-STS policies; nil disables MTA-STS. STSRoots verify
	// exchangers under an enforced policy; nil uses the system roots.
	STS      *mtasts.Cache
	STSRoots *x509.CertPool
	// Log records policy lookups that failed; New sets the service log.
	Log *slog.Logger
	// Report receives the TLS reporting findings (M3.4 WP-7a); nil
	// records none. It must not block.
	Report func(tlsrpt.Finding)
	// close ends the connections of the policy store.
	close func()
}

// Reasons of an mx route. A failure to reach one domain's exchangers
// says nothing about the route, so it never counts against the route's
// endpoint (target outage control for mail exchangers is owed by a later
// package).
const (
	reasonMXUnreachable = "mx.unreachable"
	// reasonFamilyDisabled: every candidate address is of a family the
	// route disabled (M3.4 WP-6).
	reasonFamilyDisabled = "mx.family_disabled"
	reasonNoDomain       = "dns.no_domain"
	reasonNullMX         = "dns.null_mx"
	reasonSelfMX         = "dns.self_mx"
	reasonNoAddress      = "dns.no_address"
	reasonBlocked        = "dns.blocked"
	reasonMixedDomains   = "mx.mixed_domains"
	reasonUnresolved     = "dns.unresolved" // indeterminate, or an address family failed
	reasonBogus          = "dns.bogus"
	reasonInvalidDomain  = "dns.invalid_domain"
)

// target is one address to dial, under the exchanger's verified name.
type target struct {
	host string
	addr netip.Addr
	dane danePolicy
	// pref and mxStatus describe the candidate for outbound.resolve
	// (M4.4 WP-3b): the exchanger's preference and the DNSSEC status of
	// the MX answer ("" for an address literal).
	pref     uint16
	mxStatus string
}

// planFailure ends a delivery before any connection.
type planFailure struct {
	outcome  string
	code     int
	enhanced string
	reason   string
}

// plan resolves a recipient domain into the ordered addresses to dial:
// preferences ascending, equal preferences shuffled, IPv6 before IPv4 per
// host, the own exchanger's level and every worse one pruned, duplicates
// and guarded addresses left out.
func (m MXConfig) plan(ctx context.Context, domain string) ([]target, *planFailure) {
	outer := ctx

	ctx, cancel := context.WithTimeout(ctx, m.Budget)
	defer cancel()

	if lit, ok := addressLiteral(domain); ok {
		return m.literal(domain, lit)
	}

	// A U-label domain from an SMTPUTF8 transaction is asked as its
	// A-labels (RFC 5890 §2.3.2.1); a domain that cannot be converted is
	// no valid domain.
	ascii, err := toASCII(domain)
	if err != nil {
		return nil, &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonInvalidDomain}
	}

	mx, err := m.Resolver.MX(ctx, ascii)
	if errors.Is(err, dnsres.ErrBogus) {
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonBogus}
	} else if err != nil {
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}
	}

	switch mx.Kind {
	case dnsres.MXNoDomain:
		return nil, &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonNoDomain}
	case dnsres.MXNull:
		// RFC 7505 §4.2.
		return nil, &planFailure{queuewire.OutcomeFailed, 556, "5.1.10", reasonNullMX}
	}

	return m.candidates(ctx, outer, ascii, mx)
}

// planHost plans one host without a lookup of exchangers: the same loop and
// destination checks, and the DANE records of the host itself (RFC 7672 §2.2.3).
func (m MXConfig) planHost(ctx context.Context, host string) ([]target, *planFailure) {
	outer := ctx

	ctx, cancel := context.WithTimeout(ctx, m.Budget)
	defer cancel()

	ascii, err := toASCII(host)
	if err != nil {
		return nil, &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonInvalidDomain}
	}

	return m.candidates(ctx, outer, ascii, dnsres.MX{Kind: dnsres.MXHosts, Status: dnsres.Secure, Hosts: []dnsres.MXHost{{Host: ascii}}})
}

// level is one exchanger with its addresses.
type level struct {
	dnsres.MXHost

	addrs []netip.Addr
	self  bool
	dane  danePolicy
}

// candidates resolves the exchangers, prunes the own level and every
// worse one over the complete set before any truncation (RFC 5321 §5.1),
// and flattens the rest into distinct guarded addresses.
func (m MXConfig) candidates(ctx, stsCtx context.Context, domain string, mx dnsres.MX) ([]target, *planFailure) {
	levels, failPref, failed := m.resolve(ctx, m.shuffled(mx.Hosts))

	if i := slices.IndexFunc(levels, func(r level) bool { return r.self }); i >= 0 {
		pref := levels[i].Pref
		levels = slices.DeleteFunc(levels, func(r level) bool { return r.Pref >= pref })
		// A failure at or below the own level is pruned with it.
		failed = failed && failPref < pref

		if len(levels) == 0 {
			if failed {
				return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}
			}

			return nil, &planFailure{queuewire.OutcomeFailed, 554, "5.4.6", reasonSelfMX}
		}
	}

	var daneFailed, stsFailed string
	if !m.TLSOptional || m.DANEOnly {
		levels, daneFailed = m.applyDANE(ctx, domain, mx, levels)
		levels, stsFailed = m.applySTS(stsCtx, domain, levels)
	}

	// An exchanger that did not resolve may be this instance under
	// another name: with addresses to recognize it by, no worse level is
	// used until it resolves.
	if failed && m.Self.addressed() {
		levels = slices.DeleteFunc(levels, func(r level) bool { return r.Pref > failPref })
	}

	out := flatten(levels)
	for i := range out {
		out[i].mxStatus = mx.Status.String()
	}

	if len(out) > 0 {
		return m.guard(out)
	}

	switch {
	case failed:
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}
	case daneFailed != "":
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: daneFailed}
	case stsFailed != "":
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: stsFailed}
	case mx.Kind == dnsres.MXImplicit:
		// An implicit MX without addresses is no mail domain.
		return nil, &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonNoAddress}
	default:
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonNoAddress}
	}
}

// resolve looks up each exchanger's addresses, except one named as self,
// and reports the best preference whose lookup failed, wholly or for one
// address family.
func (m MXConfig) resolve(ctx context.Context, hosts []dnsres.MXHost) ([]level, uint16, bool) {
	var (
		levels   []level
		failPref uint16
		failed   bool
	)

	for _, h := range hosts {
		r := level{MXHost: h, self: m.Self.Names[strings.ToLower(h.Host)]}

		if !r.self {
			a, err := m.Resolver.Addrs(ctx, h.Host)
			if (err != nil || a.Partial) && (!failed || h.Pref < failPref) {
				failPref, failed = h.Pref, true
			}

			r.addrs = a.IPs
			r.dane = danePolicy{status: a.Status, name: a.Name}
			r.self = slices.ContainsFunc(a.IPs, m.Self.is)
		}

		levels = append(levels, r)
	}

	return levels, failPref, failed
}

// literal plans an address literal: no DNS, but the same loop and
// destination checks. Neither outcome can change, so both are final.
func (m MXConfig) literal(domain string, a netip.Addr) ([]target, *planFailure) {
	a = a.Unmap()

	if m.Self.is(a) {
		return nil, &planFailure{queuewire.OutcomeFailed, 554, "5.4.6", reasonSelfMX}
	}

	ts, fail := m.guard([]target{{host: domain, addr: a}})
	if fail != nil {
		return nil, &planFailure{queuewire.OutcomeFailed, 554, "5.4.4", reasonBlocked}
	}

	return ts, nil
}

// toASCII converts a domain to A-labels; an ASCII domain is kept.
func toASCII(domain string) (string, error) {
	for i := range len(domain) {
		if domain[i] >= 0x80 {
			return idna.Lookup.ToASCII(domain)
		}
	}

	return domain, nil
}

// flatten lists the addresses in order. An address several exchangers share stays
// once for each, since the name decides what TLS has to prove there.
func flatten(levels []level) []target {
	var out []target

	type named struct {
		host string
		addr netip.Addr
	}

	seen := map[named]bool{}

	for _, r := range levels {
		for _, ip := range r.addrs {
			ip = ip.Unmap()
			if k := (named{strings.ToLower(r.Host), ip}); !seen[k] {
				seen[k] = true

				out = append(out, target{host: r.Host, addr: ip, dane: r.dane, pref: r.Pref})
			}
		}
	}

	return out
}

// shuffled randomizes hosts of equal preference; the order of the
// levels stays.
func (m MXConfig) shuffled(hosts []dnsres.MXHost) []dnsres.MXHost {
	out := slices.Clone(hosts)

	shuffle := m.Shuffle
	if shuffle == nil {
		shuffle = rand.Shuffle
	}

	for i := 0; i < len(out); {
		j := i
		for j < len(out) && out[j].Pref == out[i].Pref {
			j++
		}

		level := out[i:j]
		shuffle(len(level), func(a, b int) { level[a], level[b] = level[b], level[a] })

		i = j
	}

	return out
}

// guard drops destinations outside the network boundary before any
// socket opens. A route without candidates left defers; no dynamic
// exception exists for mail exchangers.
func (m MXConfig) guard(ts []target) ([]target, *planFailure) {
	allow := m.Allow
	if allow == nil {
		allow = PublicUnicast
	}

	out := slices.DeleteFunc(ts, func(t target) bool { return !allow(t.addr) })
	if len(out) == 0 {
		return nil, &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonBlocked}
	}

	return out, nil
}

// PublicUnicast is the destination guard of public SMTP routes
// (dnsres.PublicUnicast).
func PublicUnicast(a netip.Addr) bool { return dnsres.PublicUnicast(a) }

// addressLiteral parses a domain literal such as [192.0.2.1] or
// [IPv6:2001:db8::1] (RFC 5321 §4.1.3).
func addressLiteral(domain string) (netip.Addr, bool) {
	inner, ok := strings.CutPrefix(domain, "[")
	if !ok {
		return netip.Addr{}, false
	}

	inner, ok = strings.CutSuffix(inner, "]")
	if !ok {
		return netip.Addr{}, false
	}

	if v6, ok := strings.CutPrefix(inner, "IPv6:"); ok {
		a, err := netip.ParseAddr(v6)

		return a, err == nil && a.Is6() && a.Zone() == ""
	}

	a, err := netip.ParseAddr(inner)

	return a, err == nil && a.Is4()
}

// viaMX delivers to the recipient domain's mail exchangers: a lease of
// an mx route holds one domain. Each address is dialed in plan order
// within the pass's address and session budgets; a session that ends
// before MAIL (greeting, EHLO, STARTTLS or the handshake) moves to the
// next address under the same TLS policy. Once MAIL was sent the result
// stands: no fallback after an SMTP reply to the transaction or a lost
// final reply.
func (a *run) viaMX(ctx context.Context, route Route, env smtp.Envelope, sendIdx []int, data *queueConn, results []queuewire.Result) []queuewire.Result {
	route, reason := a.withPolicy(ctx, route, route.Hop.policyKey(env.To[0].Domain))
	if reason != "" {
		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reason)
	}

	domain := env.To[0].Domain
	if !route.Hop.named() {
		sendIdx, env.To = oneDomain(domain, sendIdx, env.To, results)
	}

	targets, fail := a.planRoute(ctx, a.planConfig(route, env), route, domain)
	if fail != nil && fail.reason == reasonBlocked {
		// The destination guard refused every candidate: an operator
		// matter (ARCHITECTURE "Network boundaries and MX selection").
		a.s.cfg.Log.Warn("mail exchangers outside the network boundary", "queue_id", a.l.QueueID, "route", a.l.Route, "outcome", fail.outcome)
	}

	if fail != nil {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = fail.outcome, fail.code, fail.enhanced, fail.reason
		}

		return results
	}

	targets, done := a.narrow(ctx, route, env, domain, targets, sendIdx, results)
	if done {
		return results
	}

	res, sessions, last, complete := a.tryExchangers(ctx, route, env, targets, sendIdx, data)

	if sessions > 0 && unsupported(res) {
		a.prove(sendIdx, results)

		// The last session refused REQUIRETLS; earlier ones refused it
		// too or ended before MAIL (RFC 8689 §4.2.1: try the others).
		if complete {
			return failRequireTLS(results, sendIdx, reasonRequireTLSUnsupported)
		}

		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonRequireTLSUnsupported)
	}

	if sessions == 0 && errors.Is(res.Err, errLuaDeferred) {
		// outbound.connect deferred before a connection (M4.4 WP-3).
		return luaDeferFill(results, sendIdx)
	}

	if sessions == 0 && !errors.Is(res.Err, errBudgetWait) {
		return a.noExchanger(ctx, sendIdx, results)
	}

	a.collect(ctx, res, route, sendIdx, results)
	exchangerReasons(sendIdx, results, last)

	return results
}

// mxConfig is the exchanger configuration of the attempt's generation.
func (a *run) mxConfig() MXConfig {
	m := a.s.cfg.MX
	if l := a.g.instance.MXLimits; l.MaxAddresses > 0 {
		m.MaxAddresses, m.MaxSessions = int(l.MaxAddresses), int(l.MaxSessions)
	}

	if a.g.self.Names != nil {
		m.Self = a.g.self
	}

	return m
}

// planConfig is the exchanger configuration a route plans with.
func (a *run) planConfig(route Route, env smtp.Envelope) MXConfig {
	m := a.mxConfig()
	m.DANEOnly = route.DANEOnly

	if route.Hop != nil {
		m.hopPort = route.Hop.port
	}

	m.TLSOptional = a.tlsOptional(route, env) || route.Unpublished

	if m.TLSOptional {
		// Nothing about a TLS report's own way goes into the next one, what
		// dane_only finds while planning neither (RFC 8460 §3).
		m.Report = nil
	}

	return m
}

// sessionConfig is the exchanger configuration a route connects with.
func (a *run) sessionConfig(route Route) MXConfig {
	m := a.mxConfig()
	if route.Hop != nil && route.Hop.port != 0 {
		m.Port = route.Hop.port
	}

	if route.Unpublished {
		m.Report = nil
	}

	return m
}

// noExchanger defers the recipients of a pass without a session.
func (a *run) noExchanger(ctx context.Context, sendIdx []int, results []queuewire.Result) []queuewire.Result {
	reason := reasonMXUnreachable

	switch {
	case ctx.Err() != nil:
		reason = queuewire.ReasonCancelled
	case a.tried == 0 && !a.reopens.IsZero():
		reason = reasonMXPaused

		for _, k := range sendIdx {
			results[k].NotBefore = a.reopens
		}
	case a.bindFailed:
		// A source address that is not there says nothing about the
		// exchangers.
		reason = reasonBind
	}

	return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reason)
}

// tlsOptional reports a message tagged "TLS-Required: No" without
// REQUIRETLS (RFC 8689 §4.2.2) and logs when that relaxes the attempt:
// the exception is the sender's, recorded apart from the normal policy
// decisions (ARCHITECTURE "REQUIRETLS").
func (a *run) tlsOptional(route Route, env smtp.Envelope) bool {
	optional := a.l.TLSOptional && !env.RequireTLS
	if optional && !route.DANEOnly {
		a.s.cfg.Log.Info("recipient TLS policy not consulted: TLS-Required: No", "queue_id", a.l.QueueID, "route", a.l.Route)
	}

	return optional
}

// narrow drops the candidates the route's source binding or REQUIRETLS
// excludes; done reports that it decided the recipients instead.
func (a *run) narrow(ctx context.Context, route Route, env smtp.Envelope, domain string, targets []target, sendIdx []int, results []queuewire.Result) ([]target, bool) {
	targets, done := a.narrowPolicy(route, env, targets, sendIdx, results)
	if done {
		return nil, true
	}

	if targets, done = a.luaResolve(ctx, route, domain, targets); done {
		luaDeferFill(results, sendIdx)

		return nil, true
	}

	return targets, false
}

// narrowPolicy drops the candidates the route's source binding or
// REQUIRETLS excludes.
func (a *run) narrowPolicy(route Route, env smtp.Envelope, targets []target, sendIdx []int, results []queuewire.Result) ([]target, bool) {
	// A disabled family's addresses never count against the limits
	// (M3.4 WP-6).
	if targets = slices.DeleteFunc(targets, func(t target) bool { return !route.Source.allows(t.addr) }); len(targets) == 0 {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonFamilyDisabled)

		return nil, true
	}

	if !env.RequireTLS {
		return targets, false
	}

	targets, unknown := requireTLSQualified(targets, a.s.cfg.MX.STSRoots)

	switch {
	case len(targets) > 0:
		return targets, false
	case unknown:
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonRequireTLSPolicyUnavailable)
	default:
		failRequireTLS(results, sendIdx, reasonRequireTLSUnauthenticated)
	}

	return nil, true
}

// unsettled are the targets in order without those at an address that settled: no
// other name changes what it answered.
func unsettled(targets []target, settled map[netip.Addr]bool) iter.Seq[target] {
	return func(yield func(target) bool) {
		for _, t := range targets {
			if !settled[t.addr] && !yield(t) {
				return
			}
		}
	}
}

// tryExchangers runs sessions over the candidates until one gets past
// MAIL or the limits end the search. complete reports that every
// candidate got a session and every session ended at the REQUIRETLS
// check; only then may REQUIRETLS fail for good.
func (a *run) tryExchangers(ctx context.Context, route Route, env smtp.Envelope, targets []target, sendIdx []int, data *queueConn) (smtp.Result, int, target, bool) {
	m := a.sessionConfig(route)

	var (
		res      smtp.Result
		sessions int
		last     target
		complete = true
	)

	targets = a.preferOpen(route, targets)

	a.reopens = time.Time{}
	a.tried = 0
	settled := map[netip.Addr]bool{}

	for t := range unsettled(targets, settled) {
		if a.tried >= m.MaxAddresses || sessions >= m.MaxSessions || ctx.Err() != nil {
			return res, sessions, last, false
		}

		key := outageKey(a.exchangerKey(route, t), route)

		probe, open := a.enterExchanger(key)
		if !open {
			complete = false

			continue
		}

		if r, stop := a.beforeDial(ctx, route, t, env, sendIdx, sessions, res); stop {
			a.judged(key, probe, hostNeutral, t)

			res = r

			break
		}

		lk, err := a.connect(ctx, a.exchangerKey(route, t), func(ctx context.Context) (net.Conn, error) {
			return a.s.dialAddr(ctx, route.Source, netip.AddrPortFrom(t.addr, m.Port))
		})
		if err != nil {
			a.dialFailed(ctx, key, probe, err, t)

			settled[t.addr], complete = true, false

			continue
		}

		a.onLink(lk)

		sessions++
		last = t
		local, ct, reused := lk.conn.LocalAddr(), t.clientTLS(route.TLS), lk.sess != nil
		a.tlsFrom = t.policySources()
		res = a.transact(ctx, route, ct, lk, t.host, env, sendIdx, data)

		a.proof = a.evidence(route, &t, lk.conn, ct, res)
		a.judged(key, probe, sessionVerdict(ctx.Err() != nil, a.sent(res, sendIdx)), t)

		if errors.Is(res.Err, errBudgetWait) || errors.Is(res.Err, errBudgetUnavailable) {
			// Nothing was sent; the budget is this egress's, not the
			// exchanger's (M3.4 WP-8).
			break
		}

		settled[t.addr] = smtp.TLSFailure(res.Err) == ""

		// Recipients the budget held back were not in the session.
		sent := a.sent(res, sendIdx)

		m.sessionFinding(env.To[0].Domain, t, local, sent, !reused && a.reportable(route, env, t, ct, res))

		if unsupported(res) && !luaStopped(res) {
			continue
		}

		complete = false

		// A plan's defer ends the search, as at connect.
		if !beforeMail(sent) || luaStopped(res) {
			break
		}
	}

	return res, sessions, last, complete
}

// reportable reports a session with something to tell the domain: TLS was
// asked for, and a failure is not one of the operator's own policy alone. A
// message tagged "TLS-Required: No", a TLS report above all, consulted no
// policy of the domain and does not count (RFC 8460 §3).
func (a *run) reportable(route Route, env smtp.Envelope, t target, ct *smtp.ClientTLS, res smtp.Result) bool {
	if a.l.TLSOptional && !env.RequireTLS {
		return false
	}

	own := authenticates(route.TLS) && len(t.dane.records) == 0 && !t.dane.pkix

	return ct != nil && (!own || smtp.TLSFailure(res.Err) == "")
}

// enterExchanger starts a try unless the exchanger is paused, which costs
// neither a try nor budget.
func (a *run) enterExchanger(key linkKey) (probe *hostState, open bool) {
	wait, probe := a.s.hosts.enter(a.s.cfg.MX.Outage, key, time.Now())
	if wait.IsZero() {
		a.tried++

		return probe, true
	}

	if a.reopens.IsZero() || wait.Before(a.reopens) {
		a.reopens = wait
	}

	return nil, false
}

func (a *run) dialFailed(ctx context.Context, key linkKey, probe *hostState, err error, t target) {
	var bind *bindError

	a.bindFailed = a.bindFailed || errors.As(err, &bind)
	a.judged(key, probe, dialVerdict(ctx.Err() != nil, err), t)
}

// judged records a try of an exchanger and tells the operator of a pause.
func (a *run) judged(key linkKey, probe *hostState, v hostVerdict, t target) {
	if a.s.hosts.done(a.s.cfg.MX.Outage, key, probe, v, time.Now()) {
		a.s.cfg.Log.Warn("mail exchanger paused after repeated failures", "route", a.l.Route, "host", t.host, "address", t.addr.String(), "pause", a.s.cfg.MX.Outage.Pause.Std().String())
	}
}

// beforeDial checks the egress budget and outbound.connect before an
// exchanger's dial; stop ends the search with res. A run that already
// had a session keeps its result prev.
func (a *run) beforeDial(ctx context.Context, route Route, t target, env smtp.Envelope, sendIdx []int, sessions int, prev smtp.Result) (smtp.Result, bool) {
	waits, scopes := a.waits, a.waitScope
	if r, blocked := a.budgetBlocked(route, "tcp", route.Source.local(t.addr), env, sendIdx); blocked {
		// No room on this source: no connection is opened.
		if sessions == 0 {
			return r, true
		}

		a.waits, a.waitScope = waits, scopes

		return prev, true
	}

	return a.luaExchanger(ctx, route, t, a.s.cfg.MX.Port, sessions, prev, len(sendIdx))
}

// oneDomain keeps the recipients of domain: the queue leases one domain
// per mx lease, and a recipient of another domain is never sent to this
// domain's exchangers.
func oneDomain(domain string, sendIdx []int, to []smtp.Path, results []queuewire.Result) ([]int, []smtp.Path) {
	var (
		keepIdx []int
		keepTo  []smtp.Path
	)

	for i, p := range to {
		if strings.EqualFold(p.Domain, domain) {
			keepIdx, keepTo = append(keepIdx, sendIdx[i]), append(keepTo, p)
		} else {
			results[sendIdx[i]].Outcome, results[sendIdx[i]].Reason = queuewire.OutcomeDeferred, reasonMixedDomains
		}
	}

	return keepIdx, keepTo
}

// exchangerReasons renames failures before MAIL: a domain's exchangers
// failing says nothing about the route, so these reasons must not pause
// it (target outage control).
//
// A missing STARTTLS where TLSA records or an enforced MTA-STS policy
// demanded it is a downgrade signal and keeps its own reason.
func exchangerReasons(sendIdx []int, results []queuewire.Result, last target) {
	for _, k := range sendIdx {
		switch r := &results[k]; {
		case r.Reason == queuewire.ReasonTLSUnavailable && last.dane.encrypt:
			r.Reason = reasonDANEStartTLS
		case r.Reason == queuewire.ReasonTLSUnavailable && last.dane.pkix:
			r.Reason = reasonSTSStartTLS
		case r.Reason == queuewire.ReasonGreeting || r.Reason == queuewire.ReasonHello:
			r.Reason = reasonMXUnreachable
		case queuewire.TLSHandshakeReason(r.Reason):
			r.Reason = "mx." + r.Reason
		}
	}
}

// beforeMail reports a session that ended before the transaction began:
// every recipient temporary at the greeting or EHLO, nothing handed off.
func beforeMail(res smtp.Result) bool {
	if res.Terminated {
		return false
	}

	for _, r := range res.Recipients {
		if r.Outcome != smtp.OutcomeTemporary || r.Phase > smtp.PhaseHello {
			return false
		}
	}

	return true
}

// withServerName gives an exchanger's name to the TLS policy.
func withServerName(ct *smtp.ClientTLS, host string) *smtp.ClientTLS {
	if ct == nil {
		return nil
	}

	cfg := ct.Config.Clone()
	cfg.ServerName = host

	return &smtp.ClientTLS{Config: cfg, Required: ct.Required}
}
