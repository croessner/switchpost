// Package dane verifies a TLS peer against DNSSEC-validated TLSA records
// for SMTP (RFC 7672, with the usage rules of RFC 7671). Only DANE-TA(2)
// and DANE-EE(3) are usable for SMTP; PKIX-TA(0) and PKIX-EE(1) records
// are unusable (RFC 7672 §3.1.3).
package dane

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// Record is one TLSA record (RFC 6698 §2.1).
type Record struct {
	Usage, Selector, MatchingType uint8
	Data                          []byte
}

// TLSA certificate usages, selectors and matching types.
const (
	UsageDANETA = 2
	UsageDANEEE = 3

	SelectorCert = 0
	SelectorSPKI = 1

	MatchFull   = 0
	MatchSHA256 = 1
	MatchSHA512 = 2
)

// Usable returns the records SMTP can use: DANE-TA or DANE-EE with a
// known selector and matching type and a digest of the right length.
func Usable(rs []Record) []Record {
	var out []Record

	for _, r := range rs {
		if (r.Usage == UsageDANETA || r.Usage == UsageDANEEE) && r.Selector <= SelectorSPKI && validData(r) {
			out = append(out, r)
		}
	}

	return out
}

func validData(r Record) bool {
	switch r.MatchingType {
	case MatchFull:
		return len(r.Data) > 0
	case MatchSHA256:
		return len(r.Data) == sha256.Size
	case MatchSHA512:
		return len(r.Data) == sha512.Size
	}

	return false
}

// MismatchError reports a peer that no usable record authenticates.
type MismatchError struct{ Reason string }

func (e *MismatchError) Error() string { return "dane: " + e.Reason }

// TLSFailureKind classifies the error for smtp.TLSFailure.
func (*MismatchError) TLSFailureKind() string { return "dane" }

// ErrMismatch matches every MismatchError with errors.Is.
var ErrMismatch = errors.New("dane: peer not authenticated")

// Is makes errors.Is(err, ErrMismatch) true.
func (*MismatchError) Is(target error) bool { return target == ErrMismatch }

// Verifier returns a tls.Config.VerifyConnection function: the peer is
// authenticated when its leaf matches a DANE-EE record, which skips name
// and validity checks (RFC 7672 §3.1.1), or when its chain leads to a
// certificate matching a DANE-TA record and the leaf names one of names,
// within its validity (RFC 7672 §§3.1.2, 3.2.2). rs must be usable.
func Verifier(rs []Record, names []string, now func() time.Time) func(tls.ConnectionState) error {
	if now == nil {
		now = time.Now
	}

	return func(cs tls.ConnectionState) error {
		chain := cs.PeerCertificates
		if len(chain) == 0 {
			return &MismatchError{Reason: "no peer certificate"}
		}

		for _, r := range rs {
			if r.Usage == UsageDANEEE && matches(r, chain[0]) {
				return nil
			}
		}

		var last error = &MismatchError{Reason: "no TLSA record matches the presented certificates"}

		for _, r := range rs {
			if r.Usage != UsageDANETA {
				continue
			}

			for _, ta := range chain {
				if !matches(r, ta) {
					continue
				}

				if err := verifyTA(chain, ta, names, now()); err != nil {
					last = &MismatchError{Reason: err.Error()}

					continue
				}

				return nil
			}
		}

		return last
	}
}

// verifyTA verifies the leaf up to ta as the only root and checks the
// reference identifiers.
func verifyTA(chain []*x509.Certificate, ta *x509.Certificate, names []string, now time.Time) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ta)

	for _, c := range chain[1:] {
		inter.AddCert(c)
	}

	var err error

	for _, n := range names {
		_, err = chain[0].Verify(x509.VerifyOptions{DNSName: n, Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err == nil {
			return nil
		}
	}

	if err == nil {
		err = errors.New("no reference identifier")
	}

	return fmt.Errorf("trust anchor matched, chain refused: %w", err)
}

// matches compares one certificate with one record.
func matches(r Record, c *x509.Certificate) bool {
	data := c.Raw
	if r.Selector == SelectorSPKI {
		data = c.RawSubjectPublicKeyInfo
	}

	switch r.MatchingType {
	case MatchSHA256:
		sum := sha256.Sum256(data)

		return bytes.Equal(sum[:], r.Data)
	case MatchSHA512:
		sum := sha512.Sum512(data)

		return bytes.Equal(sum[:], r.Data)
	default:
		return bytes.Equal(data, r.Data)
	}
}
