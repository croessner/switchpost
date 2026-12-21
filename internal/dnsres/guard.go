package dnsres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// PublicUnicast is the destination guard of public SMTP routes: no
// loopback, unspecified, private, shared, link-local, multicast,
// documentation or otherwise reserved address (ARCHITECTURE "Network
// boundaries and MX selection"). IPv4-mapped IPv6 is checked as IPv4.
//
// IPv6 is allowed only in 2000::/3, or in the NAT64 well-known prefix
// 64:ff9b::/96 when the embedded IPv4 address passes (RFC 6052), so
// IPv4-compatible, site-local and other non-global space is refused.
func PublicUnicast(a netip.Addr) bool {
	a = a.Unmap()

	if a.Is6() && nat64.Contains(a) {
		b := a.As16()

		return PublicUnicast(netip.AddrFrom4([4]byte(b[12:])))
	}

	if a.Is6() && !global6.Contains(a) {
		return false
	}

	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}

	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}

	return true
}

var (
	global6 = netip.MustParsePrefix("2000::/3")
	nat64   = netip.MustParsePrefix("64:ff9b::/96")
)

var reserved = func() []netip.Prefix {
	var out []netip.Prefix

	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		"64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}

	return out
}()

// AddrResolver looks up the addresses of a host name.
type AddrResolver interface {
	Addrs(ctx context.Context, host string) (Addrs, error)
}

// ErrNoPermittedAddress reports that none of the host's addresses passed
// the guard.
var ErrNoPermittedAddress = errors.New("dnsres: no permitted address")

// GuardedDial resolves the host of addr through r and dials the first
// address allow permits (PublicUnicast when nil), never an address the
// system resolver would pick. A port of 0 keeps the port of addr.
func GuardedDial(ctx context.Context, r AddrResolver, allow func(netip.Addr) bool, port uint16, network, addr string) (net.Conn, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	if port != 0 {
		p = strconv.Itoa(int(port))
	}

	if allow == nil {
		allow = PublicUnicast
	}

	a, err := r.Addrs(ctx, host)
	if err != nil {
		return nil, err
	}

	var (
		d    net.Dialer
		last = ErrNoPermittedAddress
	)

	for _, ip := range a.IPs {
		if !allow(ip) {
			continue
		}

		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), p))
		if err == nil {
			return c, nil
		}

		last = err
	}

	return nil, fmt.Errorf("dnsres: host %s: %w", host, last)
}
