package deliver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"

	"github.com/croessner/switchpost/internal/config"
)

// own names this instance's SMTP inputs: its listeners and what
// smtp.self_endpoints adds, such as a load balancer in front of them. No
// route may lead there (ARCHITECTURE "Preventing routing loops back to the
// same instance"). Another port of the same address is another service.
type own struct {
	names map[string]bool         // "host:port", lower case
	addrs map[netip.AddrPort]bool // listeners and address entries
	// any are the unspecified addresses, 0.0.0.0 and ::, of listeners on
	// every address of the host in that family.
	any map[netip.AddrPort]bool
	// local reports an address of this host; nil asks the system.
	local func(netip.Addr) bool
}

// errOwnEndpoint: the target is one of the instance's own inputs. Nothing
// was sent.
var errOwnEndpoint = errors.New("deliver: the next hop is an input of this instance")

// reasonOwnEndpoint defers the recipients of a route that leads back here:
// only a changed route or name service can deliver them.
const reasonOwnEndpoint = "route.own_endpoint"

func ownEndpoints(ic config.Instance) own {
	o := own{names: map[string]bool{}, addrs: map[netip.AddrPort]bool{}, any: map[netip.AddrPort]bool{}}
	host := strings.ToLower(ic.Hostname)

	add := func(address string, port uint16) {
		a, err := netip.ParseAddr(address)

		switch {
		case err != nil:
			o.names[net.JoinHostPort(strings.ToLower(address), strconv.Itoa(int(port)))] = true
		case a.IsUnspecified():
			o.any[netip.AddrPortFrom(a.Unmap(), port)] = true
		default:
			o.addrs[netip.AddrPortFrom(a.Unmap(), port)] = true
		}
	}

	for _, l := range ic.Listeners {
		p := uint16(l.Port) //nolint:gosec // 1 to 65535
		add(host, p)

		for _, a := range l.Addresses {
			add(a, p)
		}
	}

	for _, e := range append([]string{ic.GRPCRelay.Listen}, ic.SelfEndpoints...) {
		if h, ps, err := net.SplitHostPort(e); err == nil {
			if p, err := strconv.ParseUint(ps, 10, 16); err == nil {
				add(h, uint16(p))
			}
		}
	}

	return o
}

// named reports a next hop that names an own input before any lookup.
func (o own) named(hop string) bool {
	return o.names[strings.ToLower(hop)]
}

// on reports an input at the port.
func (o own) on(port uint16) bool {
	for _, set := range []map[netip.AddrPort]bool{o.addrs, o.any} {
		for a := range set {
			if a.Port() == port {
				return true
			}
		}
	}

	return false
}

// reaches reports whether a is an own input.
func (o own) reaches(a netip.AddrPort) bool {
	a = netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
	if o.addrs[a] {
		return true
	}

	// 0.0.0.0 never accepts IPv6, nor :: IPv4 (receive's listenNetwork).
	unspecified := netip.IPv6Unspecified()
	if a.Addr().Is4() {
		unspecified = netip.IPv4Unspecified()
	}

	if !o.any[netip.AddrPortFrom(unspecified, a.Port())] {
		return false
	}

	if o.local != nil {
		return o.local(a.Addr())
	}

	return localAddress(a.Addr())
}

// localAddress reports an address of this host; when the system does not
// tell, only loopback counts.
func localAddress(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}

	list, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}

	for _, x := range list {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}

	return false
}

// control refuses a connection to an own input at the address actually
// dialed, whatever name led there (net.Dialer.Control).
func (o own) control(network, address string, _ syscall.RawConn) error {
	if !strings.HasPrefix(network, "tcp") {
		return nil
	}

	if a, err := netip.ParseAddrPort(address); err != nil || o.reaches(a) {
		return errOwnEndpoint
	}

	return nil
}

// dialer connects to a next hop, never to an own input.
func (o own) dialer(local netip.Addr) *net.Dialer {
	d := &net.Dialer{Control: o.control}
	if local.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}

	return d
}

func (o own) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := o.dialer(netip.Addr{})
	d.Timeout = connectTime

	return d.DialContext(ctx, network, address)
}
