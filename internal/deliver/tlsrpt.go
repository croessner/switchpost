package deliver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/tlsrpt"
	"github.com/croessner/switchpost/smtp"
)

// TLS reporting findings (RFC 8460, M3.4 WP-7a). Deliver records one
// finding per TLS session on an mx route and per planning decision a
// policy forced: the policy that applied and the result. Recording never
// changes a delivery, and a finding carries no address, queue ID or
// content.

// report passes a finding to the configured recorder, if any.
func (m MXConfig) report(f tlsrpt.Finding) {
	if m.Report != nil {
		m.Report(f)
	}
}

// stsPolicy is an MTA-STS policy as reported: its lines in the order of
// RFC 8461 §3.2 and its mx patterns.
func stsPolicy(domain string, p mtasts.Policy) tlsrpt.Policy {
	lines := []string{"version: STSv1", "mode: " + p.Mode}
	for _, mx := range p.MX {
		lines = append(lines, "mx: "+mx)
	}

	lines = append(lines, "max_age: "+strconv.FormatInt(int64(p.MaxAge.Seconds()), 10))

	return tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: domain, Strings: lines, MXHost: append([]string(nil), p.MX...)}
}

// targetPolicy is the policy that applied to a candidate: a TLSA set
// with usable records, else an MTA-STS policy in enforce or testing mode
// (which authenticates a host whose TLSA set is unusable), else an
// unusable-only TLSA set, else none (RFC 8460 §4.4).
func targetPolicy(domain string, t target) tlsrpt.Policy {
	tlsa := tlsrpt.Policy{Type: tlsrpt.PolicyTLSA, Domain: domain, Strings: t.dane.tlsa, MXHost: []string{t.host}}

	switch {
	case len(t.dane.records) > 0:
		return tlsa
	case t.dane.sts != nil:
		return stsPolicy(domain, *t.dane.sts)
	case len(t.dane.tlsa) > 0:
		return tlsa
	default:
		return tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: domain}
	}
}

// reasonTLSAUnusable: the secure TLSA set has no usable record.
const reasonTLSAUnusable = "dane.unusable"

// stsFetchResult classifies a failed policy fetch (RFC 8460 §4.3.2).
func stsFetchResult(err error) string {
	var verify *tls.CertificateVerificationError

	switch {
	case errors.Is(err, mtasts.ErrPolicy):
		return tlsrpt.STSPolicyInvalid
	case errors.As(err, &verify), certificateError(err) != "":
		return tlsrpt.STSWebPKIInvalid
	default:
		return tlsrpt.STSPolicyFetchError
	}
}

// certificateError maps an x509 verification error to a result type, ""
// for any other error.
func certificateError(err error) string {
	var (
		host    x509.HostnameError
		unknown x509.UnknownAuthorityError
		invalid x509.CertificateInvalidError
	)

	switch {
	case errors.As(err, &host):
		return tlsrpt.CertificateHostMismatch
	case errors.As(err, &unknown):
		return tlsrpt.CertificateNotTrusted
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return tlsrpt.CertificateExpired
	case errors.As(err, &invalid):
		return tlsrpt.ValidationFailure
	}

	return ""
}

// sessionResult is the finding of one session: success, a TLS failure
// kind as a result type, or the outcome of checking a testing-mode
// MTA-STS policy after the fact. ok is false for a session that ended
// before STARTTLS was decided.
func (m MXConfig) sessionResult(t target, res smtp.Result) (result, reason string, ok bool) {
	switch kind := smtp.TLSFailure(res.Err); kind {
	case smtp.TLSFailureUnavailable, smtp.TLSFailureRefused:
		return tlsrpt.StartTLSNotSupported, "tls." + kind, true
	case smtp.TLSFailureName:
		return tlsrpt.CertificateHostMismatch, "tls." + kind, true
	case smtp.TLSFailureUntrusted:
		return tlsrpt.CertificateNotTrusted, "tls." + kind, true
	case smtp.TLSFailureCertificate:
		if r := certificateError(res.Err); r != "" {
			return r, "tls." + kind, true
		}

		return tlsrpt.ValidationFailure, "tls." + kind, true
	case "":
	default: // dane, handshake
		return tlsrpt.ValidationFailure, "tls." + kind, true
	}

	if res.TLS == nil {
		if beforeMail(res) {
			return "", "", false // greeting or EHLO failed
		}

		// The exchanger offered no STARTTLS and the route allowed
		// cleartext.
		return tlsrpt.StartTLSNotSupported, "tls.unavailable", true
	}

	// The policy targetPolicy reports: STS also when no TLSA record is
	// usable.
	if len(t.dane.records) == 0 && t.dane.sts != nil && t.dane.sts.Mode == mtasts.ModeTesting {
		return m.testingResult(t, res.TLS)
	}

	return tlsrpt.Success, "", true
}

// testingResult checks a testing-mode MTA-STS policy against a session
// that succeeded anyway: the exchanger must match the policy and present
// a PKIX certificate for its name (RFC 8461 §§4.1, 5).
func (m MXConfig) testingResult(t target, cs *tls.ConnectionState) (string, string, bool) {
	if !t.dane.sts.MatchesAny(t.host) {
		return tlsrpt.ValidationFailure, reasonSTSNoMatch, true
	}

	if len(cs.PeerCertificates) == 0 {
		return tlsrpt.CertificateNotTrusted, "sts.certificate", true
	}

	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}

	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: t.host, Roots: m.STSRoots, Intermediates: inter})
	if err == nil {
		return tlsrpt.Success, "", true
	}

	if r := certificateError(err); r != "" {
		return r, "sts.certificate", true
	}

	return tlsrpt.ValidationFailure, "sts.certificate", true
}

// sessionFinding records the finding of one session to t. counts is false
// without TLS by the route's choice, which leaves nothing to report, and for
// a further transaction of a session that was reported.
func (m MXConfig) sessionFinding(domain string, t target, local net.Addr, res smtp.Result, counts bool) {
	if m.Report == nil || !counts {
		return
	}

	result, reason, ok := m.sessionResult(t, res)
	if !ok {
		return
	}

	if ascii, err := toASCII(domain); err == nil {
		domain = ascii
	}

	f := tlsrpt.Finding{Policy: targetPolicy(strings.ToLower(domain), t), Result: result}
	if f.Policy.Type == tlsrpt.PolicyTLSA && len(t.dane.records) == 0 {
		// None of the records is usable: the policy itself is invalid,
		// whatever the session did (RFC 8460 §4.3.1).
		f.Result, reason = tlsrpt.TLSAInvalid, reasonTLSAUnusable
	}

	if f.Result != tlsrpt.Success {
		f.ReceivingMX, f.ReceivingIP, f.Reason = t.host, t.addr.String(), reason
		f.SendingIP = localIP(local)
	}

	m.report(f)
}

func localIP(a net.Addr) string {
	if a == nil {
		return ""
	}

	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return ""
	}

	return ap.Addr().Unmap().String()
}

// tlsaString is a TLSA record in presentation form (RFC 6698 §2.2).
func tlsaString(usage, selector, matching uint8, data []byte) string {
	return fmt.Sprintf("%d %d %d %x", usage, selector, matching, data)
}
