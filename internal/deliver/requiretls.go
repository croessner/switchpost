package deliver

import (
	"crypto/x509"
	"errors"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// Reasons of REQUIRETLS (RFC 8689, M3.4 WP-5).
const (
	// reasonRequireTLSUnauthenticated: no candidate next hop is
	// authenticated the way RFC 8689 §4.2.1 demands.
	reasonRequireTLSUnauthenticated = "requiretls.unauthenticated"
	// reasonRequireTLSPolicyUnavailable: no candidate qualifies, and an
	// MTA-STS lookup that might qualify one failed; deferred.
	reasonRequireTLSPolicyUnavailable = "requiretls.policy_unavailable"
	// reasonRequireTLSUnsupported: every next hop tried answered inside
	// TLS without REQUIRETLS.
	reasonRequireTLSUnsupported = "requiretls.unsupported"
)

// requireTLSQualified keeps the exchangers whose identity REQUIRETLS
// accepts (RFC 8689 §4.2.1): the MX binding must be authenticated by a
// DNSSEC-secure MX answer or an enforced MTA-STS policy that matches the
// exchanger, and the certificate verified by DANE or by PKIX under the
// exchanger's name. An exchanger with usable TLSA records already has
// both; one under an enforced policy already needs PKIX; one named by a
// secure MX answer is given PKIX against roots (nil: the system pool).
//
// unknown reports that an MTA-STS lookup failed without a cached policy,
// so a candidate might qualify once it succeeds.
func requireTLSQualified(ts []target, roots *x509.CertPool) (keep []target, unknown bool) {
	for _, t := range ts {
		unknown = unknown || t.dane.stsUnknown

		switch {
		case len(t.dane.records) > 0 || t.dane.pkix:
		case t.dane.secureMX:
			t.dane.pkix, t.dane.roots = true, roots
		default:
			continue
		}

		keep = append(keep, t)
	}

	return keep, unknown
}

// routeAuthenticated reports a static next hop that the route's TLS
// policy verifies: a required TLS with certificate checks.
func routeAuthenticated(ct *smtp.ClientTLS) bool {
	return ct != nil && ct.Required && ct.Config != nil && !ct.Config.InsecureSkipVerify
}

// requireTLSFor decides REQUIRETLS for a non-mx route: send reports
// that the MAIL parameter goes out, ok false that the route cannot carry
// the message. A final hop (final delivery or LMTP) over a Unix socket
// satisfies the requirement; over TCP it needs verified TLS but not the
// peer's keyword (a recorded choice). A relay hop needs
// verified TLS and sends the parameter.
func requireTLSFor(route Route, required bool) (send, ok bool) {
	switch {
	case !required:
		return false, true
	case route.Relay != nil:
		// The handoff authenticates its host and carries the requirement.
		return true, true
	case (route.FinalDelivery || route.LMTP) && strings.HasPrefix(route.NextHop, "unix:"):
		return false, true
	case !routeAuthenticated(route.TLS):
		return false, false
	}

	return !route.FinalDelivery && !route.LMTP, true
}

// unsupported reports a session that ended at the local REQUIRETLS check:
// nothing was sent, and another exchanger may support it.
func unsupported(res smtp.Result) bool {
	return errors.Is(res.Err, smtp.ErrRequireTLS)
}

// failRequireTLS fails the recipients permanently (RFC 8689 §4.2.1):
// 5.7.30 when the next hops lack REQUIRETLS, 5.7.10 when no TLS session
// of the required kind can be established.
func failRequireTLS(results []queuewire.Result, sendIdx []int, reason string) []queuewire.Result {
	enhanced := "5.7.30"
	if reason == reasonRequireTLSUnauthenticated {
		enhanced = "5.7.10"
	}

	for _, k := range sendIdx {
		results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 550, enhanced, reason
	}

	return results
}
