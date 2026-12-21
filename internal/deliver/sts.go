package deliver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// reasonSTSNoMatch: an enforced MTA-STS policy permits none of the
// exchangers left (RFC 8461 §4.1). It defers: a later policy may permit
// them, and the RFC asks for a fresh policy before a permanent failure.
const (
	reasonSTSNoMatch  = "sts.no_match"
	reasonSTSState    = "sts.state_unknown" // the stored policy state is unreadable and no policy was found
	reasonSTSStartTLS = "mx.sts.starttls"   // an enforced policy, and the exchanger offered no STARTTLS
)

// applySTS applies the domain's MTA-STS policy to the exchangers that
// DANE does not authenticate: under enforce, a host outside the mx
// patterns is dropped and the rest need STARTTLS with a PKIX certificate
// for their name; testing and none change nothing (RFC 8461 §5). DANE
// takes precedence where it authenticates (RFC 8461 §2), and an
// unusable-only TLSA set keeps its encryption demand.
func (m MXConfig) applySTS(ctx context.Context, domain string, levels []level) ([]level, string) {
	if m.STS == nil || len(levels) == 0 {
		return levels, ""
	}

	r := m.STS.Lookup(ctx, domain)
	if r.Err != nil && m.Log != nil {
		// A failed discovery or fetch never refuses by itself; operators
		// and TLS-RPT need to see it.
		m.Log.Info("mta-sts policy lookup failed", "domain", domain, "cached_policy", r.Found, "error", r.Err)
	}

	m.markSTS(domain, r, levels)

	if r.StateUnknown {
		// A policy may be in force that this process cannot read: only
		// exchangers DANE authenticates keep their protection.
		levels = slices.DeleteFunc(levels, func(l level) bool { return len(l.dane.records) == 0 })
		if len(levels) == 0 {
			return levels, reasonSTSState
		}

		return levels, ""
	}

	if !r.Found || r.Policy.Mode != mtasts.ModeEnforce {
		return levels, ""
	}

	before := len(levels)

	levels = slices.DeleteFunc(levels, func(l level) bool {
		drop := len(l.dane.records) == 0 && !r.Policy.MatchesAny(l.Host)
		if drop {
			m.report(tlsrpt.Finding{Policy: stsPolicy(domain, r.Policy), Result: tlsrpt.ValidationFailure, ReceivingMX: l.Host, Reason: reasonSTSNoMatch})
		}

		return drop
	})

	for i := range levels {
		if len(levels[i].dane.records) == 0 {
			levels[i].dane.pkix, levels[i].dane.roots = true, m.STSRoots
		}
	}

	if len(levels) == 0 && before > 0 {
		return levels, reasonSTSNoMatch
	}

	return levels, ""
}

// markSTS marks the levels with what the lookup found: an unknown
// policy, and a policy in enforce or testing mode under which their
// sessions report (RFC 8460 §4.4); a failed fetch is a finding of its
// own (§4.3.2).
func (m MXConfig) markSTS(domain string, r mtasts.Result, levels []level) {
	if r.Err != nil && !r.Found {
		// Whether a policy exists is unknown: REQUIRETLS must not treat
		// that as a known absence.
		for i := range levels {
			levels[i].dane.stsUnknown = true
		}
	}

	if r.Err != nil && r.Fetch {
		p := tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: domain}
		if r.Found {
			p = stsPolicy(domain, r.Policy)
		}

		m.report(tlsrpt.Finding{Policy: p, Result: stsFetchResult(r.Err)})
	}

	if r.Found && r.Policy.Mode != mtasts.ModeNone {
		p := r.Policy
		for i := range levels {
			levels[i].dane.sts = &p
		}
	}
}

// STSSource discovers and fetches MTA-STS policies through the trusted
// resolver: the TXT record at _mta-sts.<domain>, and the policy over
// HTTPS from mta-sts.<domain>, dialed only at addresses the destination
// guard allows, verified by PKIX, without proxy or redirects.
type STSSource struct {
	Resolver MXResolver
	Allow    func(netip.Addr) bool
	Roots    *x509.CertPool
	Timeout  time.Duration
	// Port is 443 outside tests.
	Port uint16
}

// DiscoveryRecords returns the TXT records at _mta-sts.<domain>; a bogus
// or failed answer is an error, which keeps a cached policy in force.
func (s STSSource) DiscoveryRecords(ctx context.Context, domain string) ([]string, error) {
	t, err := s.Resolver.TXT(ctx, "_mta-sts."+domain)
	if err != nil {
		return nil, err
	}

	return t.Records, nil
}

// FetchPolicy fetches and parses the policy of domain.
func (s STSSource) FetchPolicy(ctx context.Context, domain string) (mtasts.Policy, error) {
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       s.dial,
			TLSClientConfig:   &tls.Config{RootCAs: s.Roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	return mtasts.Fetch(ctx, client, domain)
}

// dial resolves the policy host through the trusted resolver and dials
// the first permitted address.
func (s STSSource) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	port := s.Port
	if port == 0 {
		port = 443
	}

	return dnsres.GuardedDial(ctx, s.Resolver, s.Allow, port, network, addr)
}
