package dnsres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// MXKind tells what the MX question established.
type MXKind int

const (
	// MXHosts means the domain publishes mail exchangers.
	MXHosts MXKind = iota + 1
	// MXImplicit means the domain exists without MX records; the domain
	// itself is the only host, at preference 0 (RFC 5321 §5.1).
	MXImplicit
	// MXNull means the domain accepts no mail (RFC 7505 §3).
	MXNull
	// MXNoDomain means the domain does not exist (NXDOMAIN).
	MXNoDomain
)

// MXHost is one mail exchanger.
type MXHost struct {
	Pref uint16
	Host string // lower case, without the trailing dot
}

// MX is the outcome of an MX question for a domain.
type MX struct {
	Kind  MXKind
	Hosts []MXHost // sorted by preference, stable for equal ones
	// Status is the DNSSEC finding of the MX answer: Secure only when
	// the whole answer, its aliases included, validated.
	Status Status
}

// ErrBogus reports an answer the validating resolver refused.
var ErrBogus = errors.New("dnsres: bogus answer")

// MX asks for the mail exchangers of domain. NXDOMAIN, NOERROR without
// MX records and a Null MX are kept apart; every other outcome is a
// temporary error (ErrIndeterminate or ErrBogus), never a negative one.
func (r *Resolver) MX(ctx context.Context, domain string) (MX, error) {
	a, err := r.Query(ctx, domain, dnsmessage.TypeMX)
	if err != nil {
		return MX{}, err
	}

	if a.Status == Bogus {
		return MX{Status: Bogus}, fmt.Errorf("%w: MX %s", ErrBogus, domain)
	}

	if a.RCode == dnsmessage.RCodeNameError {
		return MX{Kind: MXNoDomain, Status: a.Status}, nil
	}

	owner := target(a.Answers, fqdn(domain))

	var hosts []MXHost

	null := false

	for _, rr := range a.Answers {
		mx, ok := rr.Body.(*dnsmessage.MXResource)
		if !ok || !strings.EqualFold(rr.Header.Name.String(), owner) {
			continue
		}

		host := strings.ToLower(strings.TrimSuffix(mx.MX.String(), "."))
		if host == "" {
			null = true

			continue
		}

		hosts = append(hosts, MXHost{Pref: mx.Pref, Host: host})
	}

	switch {
	case null && len(hosts) == 0:
		return MX{Kind: MXNull, Status: a.Status}, nil
	case len(hosts) == 0:
		return MX{Kind: MXImplicit, Hosts: []MXHost{{Host: strings.ToLower(strings.TrimSuffix(domain, "."))}}, Status: a.Status}, nil
	}

	// A "." mixed with real exchangers is ignored (RFC 7505 §3).
	slices.SortStableFunc(hosts, func(x, y MXHost) int { return int(x.Pref) - int(y.Pref) })

	return MX{Kind: MXHosts, Hosts: hosts, Status: a.Status}, nil
}

// Addrs are the addresses of one host, IPv6 first.
type Addrs struct {
	IPs []netip.Addr
	// Status is Secure only when every answer used validated.
	Status Status
	// Partial: one address family could not be resolved; the other's
	// addresses are listed, Status is that family's finding, and Failed
	// tells why the other family failed (Bogus or Indeterminate). A
	// partial result is never "insecure" by the failure: the caller
	// decides, and a DANE decision must not treat it as an unsigned host.
	Partial bool
	Failed  Status
	// Name is host after its CNAME chain, lower case without the
	// trailing dot; the TLSA base name candidate of RFC 7672 §2.2.2.
	Name string
}

// A asks for the A records of host only, as a DNS block list answers
// (RFC 5782 §2.1): the other family's failure says nothing about them.
func (r *Resolver) A(ctx context.Context, host string) ([]netip.Addr, error) {
	a, err := r.Query(ctx, host, dnsmessage.TypeA)

	switch {
	case err != nil:
		return nil, err
	case a.Status == Bogus:
		return nil, fmt.Errorf("%w: A %s", ErrBogus, host)
	}

	var out []netip.Addr

	owner := target(a.Answers, fqdn(host))
	for _, rr := range a.Answers {
		if b, ok := rr.Body.(*dnsmessage.AResource); ok && strings.EqualFold(rr.Header.Name.String(), owner) {
			out = append(out, netip.AddrFrom4(b.A))
		}
	}

	return out, nil
}

// Addrs asks for the AAAA and A records of host. A host without
// addresses yields an empty list; it is an error only when neither
// family could be resolved.
func (r *Resolver) Addrs(ctx context.Context, host string) (Addrs, error) {
	var (
		out    Addrs
		errs   []error
		status []Status
	)

	for _, t := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA} {
		a, err := r.Query(ctx, host, t)
		if err == nil && a.Status == Bogus {
			err = fmt.Errorf("%w: %s %s", ErrBogus, t, host)
		}

		if err != nil {
			errs = append(errs, err)
			out.Failed = Indeterminate

			if errors.Is(err, ErrBogus) {
				out.Failed = Bogus
			}

			continue
		}

		status = append(status, a.Status)
		owner := target(a.Answers, fqdn(host))

		if expanded := strings.ToLower(strings.TrimSuffix(owner, ".")); out.Name == "" || expanded != strings.ToLower(host) {
			out.Name = expanded
		}

		for _, rr := range a.Answers {
			if !strings.EqualFold(rr.Header.Name.String(), owner) {
				continue
			}

			switch b := rr.Body.(type) {
			case *dnsmessage.AAAAResource:
				out.IPs = append(out.IPs, netip.AddrFrom16(b.AAAA))
			case *dnsmessage.AResource:
				out.IPs = append(out.IPs, netip.AddrFrom4(b.A))
			}
		}
	}

	if len(errs) == 2 {
		return Addrs{}, errors.Join(errs...)
	}

	out.Partial = len(errs) == 1
	out.Status = combine(status)

	return out, nil
}

// target follows the CNAME chain of an answer from name and returns the
// owner name whose records answer the question (RFC 1034 §3.6.2). The
// chain is bounded by the answer's own records, so a loop ends.
func target(rrs []dnsmessage.Resource, name string) string {
	for range len(rrs) {
		next := ""

		for _, rr := range rrs {
			if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && strings.EqualFold(rr.Header.Name.String(), name) {
				next = c.CNAME.String()

				break
			}
		}

		if next == "" {
			return name
		}

		name = next
	}

	return name
}

func combine(s []Status) Status {
	if len(s) == 0 {
		return Indeterminate
	}

	for _, x := range s {
		if x != Secure {
			return Insecure
		}
	}

	return Secure
}
