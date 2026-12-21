package dnsres

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// typeTLSA is the TLSA record type (RFC 6698 §7.1); dnsmessage parses
// it as an unknown resource.
const typeTLSA dnsmessage.Type = 52

// TLSARecord is one TLSA record (RFC 6698 §2.1).
type TLSARecord struct {
	Usage, Selector, MatchingType uint8
	Data                          []byte
}

// TLSA is the answer for one TLSA base name.
type TLSA struct {
	// Records are empty for NXDOMAIN and NOERROR without records.
	Records []TLSARecord
	// Status is the DNSSEC finding: only a Secure answer, records or
	// denial, may be used (RFC 7672 §2.2).
	Status Status
}

// TLSA asks for the TLSA records at name, such as _25._tcp.mx.example.
// A bogus answer is ErrBogus, a failed one ErrIndeterminate; neither is
// ever a negative answer.
func (r *Resolver) TLSA(ctx context.Context, name string) (TLSA, error) {
	a, err := r.Query(ctx, name, typeTLSA)
	if err != nil {
		return TLSA{}, err
	}

	if a.Status == Bogus {
		return TLSA{Status: Bogus}, fmt.Errorf("%w: TLSA %s", ErrBogus, name)
	}

	out := TLSA{Status: a.Status}
	if a.RCode == dnsmessage.RCodeNameError {
		return out, nil
	}

	owner := target(a.Answers, fqdn(name))

	for _, rr := range a.Answers {
		u, ok := rr.Body.(*dnsmessage.UnknownResource)
		if !ok || u.Type != typeTLSA || !strings.EqualFold(rr.Header.Name.String(), owner) {
			continue
		}

		// A record too short to hold its fields is malformed and
		// counts as unusable data, not as absence (RFC 7671 §4).
		if len(u.Data) < 3 {
			out.Records = append(out.Records, TLSARecord{Usage: 255})

			continue
		}

		out.Records = append(out.Records, TLSARecord{Usage: u.Data[0], Selector: u.Data[1], MatchingType: u.Data[2], Data: append([]byte(nil), u.Data[3:]...)})
	}

	return out, nil
}
