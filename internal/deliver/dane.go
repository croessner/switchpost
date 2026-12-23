package deliver

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"

	"github.com/croessner/switchpost/internal/dane"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/tlsrpt"
	"github.com/croessner/switchpost/smtp"
)

// Reasons of DANE (M3.4 WP-3).
const (
	reasonTLSAUnresolved = "dane.unresolved"  // a required TLSA lookup failed or was bogus
	reasonDANERequired   = "dane.required"    // dane_only, and no candidate has usable TLSA records
	reasonDANEStartTLS   = "mx.dane.starttls" // the exchanger publishes TLSA records but offered no STARTTLS
)

// danePolicy is one exchanger's DANE finding (RFC 7672 §2.2).
type danePolicy struct {
	// status and name are the address answer's finding and the host
	// after its CNAME chain, the input of the TLSA lookup.
	status dnsres.Status
	name   string
	// records are the usable TLSA records; encrypt is set for a secure
	// nonempty set, usable or not; names are the reference identifiers.
	records []dane.Record
	encrypt bool
	names   []string
	failed  bool
	// pkix is set by an enforced MTA-STS policy: STARTTLS and a
	// certificate valid for the exchanger's name are required.
	pkix  bool
	roots *x509.CertPool
	// secureMX: the MX answer that named the exchanger was DNSSEC-secure
	// (RFC 8689 §4.2.1 accepts it as the MX binding for REQUIRETLS).
	secureMX bool
	// stsUnknown: the MTA-STS lookup failed without a cached policy.
	stsUnknown bool
	// bogus: the failed TLSA lookup was a bogus answer. tlsa is the
	// secure TLSA set in presentation form, usable or not, and sts the
	// MTA-STS policy in enforce or testing mode; both feed TLS reporting.
	bogus bool
	tlsa  []string
	sts   *mtasts.Policy
}

// applyDANE looks up the TLSA records of every exchanger that a secure
// MX answer and secure addresses identify (RFC 7672 §§2.1, 2.2.1) and
// drops the levels whose lookup failed: such a candidate is skipped,
// never tried without DANE (ARCHITECTURE "DANE and MTA-STS in normal
// delivery"). Under dane_only a level without usable records is dropped
// too. It returns the reason when this emptied the plan.
func (m MXConfig) applyDANE(ctx context.Context, domain string, mx dnsres.MX, levels []level) ([]level, string) {
	var reason string

	for i := range levels {
		r := &levels[i]
		r.dane.secureMX = mx.Status == dnsres.Secure

		if len(r.addrs) == 0 || mx.Status != dnsres.Secure || r.dane.status != dnsres.Secure {
			continue
		}

		r.dane = m.tlsa(ctx, domain, r.Host, r.dane)
	}

	before := len(levels)

	levels = slices.DeleteFunc(levels, func(r level) bool {
		switch {
		case len(r.addrs) == 0:
			return false
		case r.dane.failed:
			reason = reasonTLSAUnresolved

			if r.dane.bogus {
				// A bogus TLSA answer is a DNSSEC failure of the policy
				// (RFC 8460 §4.3.1); a lookup that merely failed is not.
				m.report(tlsrpt.Finding{Policy: tlsrpt.Policy{Type: tlsrpt.PolicyTLSA, Domain: domain, MXHost: []string{r.Host}}, Result: tlsrpt.DNSSECInvalid, ReceivingMX: r.Host, Reason: reasonTLSAUnresolved})
			}

			return true
		case m.DANEOnly && len(r.dane.records) == 0:
			if reason == "" {
				reason = reasonDANERequired
			}

			m.report(tlsrpt.Finding{Policy: tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: domain}, Result: tlsrpt.DANERequired, ReceivingMX: r.Host, Reason: reasonDANERequired})

			return true
		}

		return false
	})

	if len(levels) == before {
		reason = ""
	}

	return levels, reason
}

// tlsa looks up the TLSA base names of one exchanger: the CNAME-expanded
// name first, then the original name when the expanded one has no
// records (RFC 7672 §2.2.2), each for the port deliveries go to.
func (m MXConfig) tlsa(ctx context.Context, domain, host string, p danePolicy) danePolicy {
	bases := []string{host}
	if p.name != "" && p.name != host {
		bases = []string{p.name, host}
	}

	service := "_" + strconv.Itoa(int(cmp.Or(m.hopPort, smtpPort))) + "._tcp."

	for _, base := range bases {
		t, err := m.Resolver.TLSA(ctx, service+base)
		if err != nil {
			p.failed, p.bogus = true, errors.Is(err, dnsres.ErrBogus)

			return p
		}

		if t.Status != dnsres.Secure || len(t.Records) == 0 {
			continue
		}

		var rs []dane.Record
		for _, r := range t.Records {
			rs = append(rs, dane.Record{Usage: r.Usage, Selector: r.Selector, MatchingType: r.MatchingType, Data: r.Data})
			p.tlsa = append(p.tlsa, tlsaString(r.Usage, r.Selector, r.MatchingType, r.Data))
		}

		p.encrypt, p.records = true, dane.Usable(rs)
		// The reference identifiers are the TLSA base name, the original
		// MX host name and, the MX answer being secure, the recipient
		// domain (RFC 7672 §3.2.2). A certificate subject CN is not
		// consulted (Go verifies DNS SANs only).
		p.names = slices.Compact([]string{base, host, domain})

		return p
	}

	return p
}

// clientTLS is the TLS policy for one candidate: DANE when its usable
// TLSA records authenticate it, encryption without authentication for a
// secure set of only unusable records, and otherwise the route's policy
// under the exchanger's name. Usable records bind even under "none":
// the TLSA owner demanded TLS.
func (t target) policySources() []any {
	switch {
	case t.dane.encrypt:
		// A secure TLSA set, usable or not, mandates encryption (RFC 7672 §2.1.1).
		return []any{"route", "dane"}
	case t.dane.pkix:
		return []any{"route", "mta-sts"}
	}

	return []any{"route"}
}

// clientTLS is the TLS policy for the exchanger t.
func (t target) clientTLS(route *smtp.ClientTLS) *smtp.ClientTLS {
	ct := t.policyTLS(route)

	// The route's minimum stands beside what the domain publishes.
	if ct != nil && route != nil && route.Config != nil && ct.Config.MinVersion < route.Config.MinVersion {
		ct.Config.MinVersion = route.Config.MinVersion
	}

	return ct
}

func (t target) policyTLS(route *smtp.ClientTLS) *smtp.ClientTLS {
	switch {
	case len(t.dane.records) > 0:
		return both(daneVerifiedTLS(t.dane), route)
	case routeAuthenticated(route):
		// An enforced MTA-STS policy asks for the same certificate.
		return withServerName(route, t.host)
	case t.dane.pkix:
		return both(&smtp.ClientTLS{Config: &tls.Config{ServerName: t.host, RootCAs: t.dane.roots, MinVersion: tls.VersionTLS12}, Required: true}, route)
	case authenticates(route):
		return withServerName(route, t.host)
	case t.dane.encrypt:
		return unverifiedTLS(t.host, true)
	}

	return withServerName(route, t.host)
}

// daneVerifiedTLS authenticates the peer by its TLSA records alone: the
// standard chain check is replaced by dane.Verifier, which is the
// verification here (RFC 7672 §3). SNI carries the TLSA base name
// (RFC 7672 §8.1).
func daneVerifiedTLS(p danePolicy) *smtp.ClientTLS {
	cfg := &tls.Config{
		ServerName:         p.names[0],
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the TLSA records instead
		MinVersion:         tls.VersionTLS12,
		VerifyConnection:   dane.Verifier(p.records, p.names, nil),
	}

	return &smtp.ClientTLS{Config: cfg, Required: true}
}
