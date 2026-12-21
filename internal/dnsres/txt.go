package dnsres

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// TXT is the answer for one TXT name: each record's strings joined
// (RFC 7208 §3.3 style concatenation, also used by RFC 8461 §3.1).
type TXT struct {
	Records []string
	Status  Status
}

// TXT asks for the TXT records at name. NXDOMAIN and NOERROR without
// records give no records; a bogus answer is ErrBogus and a failed one
// ErrIndeterminate.
func (r *Resolver) TXT(ctx context.Context, name string) (TXT, error) {
	a, err := r.Query(ctx, name, dnsmessage.TypeTXT)
	if err != nil {
		return TXT{}, err
	}

	if a.Status == Bogus {
		return TXT{Status: Bogus}, fmt.Errorf("%w: TXT %s", ErrBogus, name)
	}

	out := TXT{Status: a.Status}
	if a.RCode == dnsmessage.RCodeNameError {
		return out, nil
	}

	owner := target(a.Answers, fqdn(name))

	for _, rr := range a.Answers {
		if t, ok := rr.Body.(*dnsmessage.TXTResource); ok && strings.EqualFold(rr.Header.Name.String(), owner) {
			out.Records = append(out.Records, strings.Join(t.TXT, ""))
		}
	}

	return out, nil
}
