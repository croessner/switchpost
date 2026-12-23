package dnsres

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// HasPTR reports whether addr has a PTR record (an address-to-name
// mapping, RFC 1035 §3.5), following a CNAME of a classless delegation
// (RFC 2317). NXDOMAIN and an answer without PTR records are a
// conclusive no; every other outcome is a temporary error.
func (r *Resolver) HasPTR(ctx context.Context, addr netip.Addr) (bool, error) {
	names, err := r.PTR(ctx, addr)

	return len(names) > 0, err
}

// PTR returns the names in the PTR records of addr, without the final dot.
func (r *Resolver) PTR(ctx context.Context, addr netip.Addr) ([]string, error) {
	n := ReverseName(addr)

	a, err := r.Query(ctx, n, dnsmessage.TypePTR)

	switch {
	case err != nil:
		return nil, err
	case a.Status == Bogus:
		return nil, fmt.Errorf("%w: PTR %s", ErrBogus, n)
	}

	owner := target(a.Answers, fqdn(n))

	var out []string

	for _, rr := range a.Answers {
		if p, ok := rr.Body.(*dnsmessage.PTRResource); ok && strings.EqualFold(rr.Header.Name.String(), owner) {
			out = append(out, strings.TrimSuffix(p.PTR.String(), "."))
		}
	}

	return out, nil
}

// ReverseName is the in-addr.arpa name of an IPv4 address, also of an
// IPv4-mapped one, or the nibble ip6.arpa name of an IPv6 address.
func ReverseName(addr netip.Addr) string {
	addr = addr.Unmap()

	var b strings.Builder

	if addr.Is4() {
		o := addr.As4()
		for i := 3; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(o[i])))
			b.WriteByte('.')
		}

		b.WriteString("in-addr.arpa")

		return b.String()
	}

	const hex = "0123456789abcdef"

	o := addr.As16()
	for i := 15; i >= 0; i-- {
		b.WriteByte(hex[o[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hex[o[i]>>4])
		b.WriteByte('.')
	}

	b.WriteString("ip6.arpa")

	return b.String()
}
