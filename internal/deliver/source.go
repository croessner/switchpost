package deliver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
)

// Source is a route's outbound source binding per address family (M3.4
// WP-6, ARCHITECTURE "Outbound SMTP with EHLO names and source
// addresses"): an invalid address means auto, NoV4 and NoV6 disable the
// family.
type Source struct {
	V4, V6     netip.Addr
	NoV4, NoV6 bool
}

// ParseSource builds a Source from effective configuration values
// (auto, disabled or an address); validation happened at load.
func ParseSource(v4, v6 string) Source {
	var s Source

	s.NoV4, s.NoV6 = v4 == "disabled", v6 == "disabled"
	s.V4, _ = netip.ParseAddr(v4)
	s.V6, _ = netip.ParseAddr(v6)

	return s
}

// bound reports a binding that changes how a connection is made.
func (s Source) bound() bool {
	return s.V4.IsValid() || s.V6.IsValid() || s.NoV4 || s.NoV6
}

// allows reports whether the family of a may be dialed.
func (s Source) allows(a netip.Addr) bool {
	if a.Unmap().Is4() {
		return !s.NoV4
	}

	return !s.NoV6
}

// local is the source address for a remote address; invalid is auto.
func (s Source) local(a netip.Addr) netip.Addr {
	if a.Unmap().Is4() {
		return s.V4
	}

	return s.V6
}

// errFamilyDisabled: the route disabled the remote address's family.
var errFamilyDisabled = errors.New("deliver: address family disabled for the route")

// Reasons of a local binding failure: neither says anything about the
// peer, so neither counts against the endpoint (ARCHITECTURE "Target outage control").
const (
	reasonBind = "connect.bind"
	// reasonBindingChanged: the recipient is bound to an egress identity
	// its route no longer has (M3.4 WP-6b).
	reasonBindingChanged = "route.binding_changed"
	reasonFamilyNoTarget = "connect.family_disabled"
)

// bindError: the bound source address could not be used.
type bindError struct {
	local netip.Addr
	err   error
}

func (e *bindError) Error() string {
	return "deliver: bind to " + e.local.String() + ": " + e.err.Error()
}
func (e *bindError) Unwrap() error { return e.err }

// dialAddr connects to a remote address from the bound source. A failed
// bind is never retried unbound (ARCHITECTURE "If a required binding
// fails").
func (s *Service) dialAddr(ctx context.Context, src Source, remote netip.AddrPort) (net.Conn, error) {
	if !src.allows(remote.Addr()) {
		return nil, errFamilyDisabled
	}

	local := src.local(remote.Addr())
	if !local.IsValid() {
		return s.cfg.Dial(ctx, "tcp", remote.String())
	}

	c, err := s.cfg.DialFrom(ctx, local, "tcp", remote.String())
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		s.cfg.Log.Warn("outbound source address not available", "source", local.String())

		return nil, &bindError{local: local, err: err}
	}

	return c, err
}

// dialHop connects to a fixed next hop. Without a binding the configured
// dialer resolves and connects as before; with one, the name is resolved
// here and its addresses are tried IPv6 first, each from its family's
// source, skipping a disabled family.
func (s *Service) dialHop(ctx context.Context, src Source, network, addr string) (net.Conn, error) {
	if network == "tcp" && s.own.Load().named(addr) {
		return nil, errOwnEndpoint
	}

	if network != "tcp" || !src.bound() {
		return s.cfg.Dial(ctx, network, addr)
	}

	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}

	addrs, err := s.lookupHost(ctx, host)
	if err != nil {
		return nil, err
	}

	// IPv6 first, then IPv4, as for mail exchangers.
	var ordered []netip.Addr

	for _, six := range []bool{true, false} {
		for _, a := range addrs {
			if a = a.Unmap(); a.Is6() == six && src.allows(a) {
				ordered = append(ordered, a)
			}
		}
	}

	if len(ordered) == 0 {
		return nil, errFamilyDisabled
	}

	return s.dialEach(ctx, src, ordered, uint16(port))
}

// dialEach tries a next hop's addresses in order. An own input among them is the
// reason of a failure, whatever the others said.
func (s *Service) dialEach(ctx context.Context, src Source, addrs []netip.Addr, port uint16) (net.Conn, error) {
	var last error

	for _, a := range addrs {
		c, err := s.dialAddr(ctx, src, netip.AddrPortFrom(a, port))
		if err == nil {
			return c, nil
		}

		if last == nil || !errors.Is(last, errOwnEndpoint) {
			last = err
		}
	}

	return nil, last
}

func (s *Service) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}

	return s.cfg.LookupHost(ctx, host)
}

// lookupHost is the default LookupHost.
func lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
