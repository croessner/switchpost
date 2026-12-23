package deliver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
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

// networksKey carries a route's routing.allowed_networks to the dialer.
type networksKey struct{}

// errOutsideNetworks: the next hop resolved to an address outside the
// networks its route allows (M12.1).
var errOutsideNetworks = errors.New("deliver: the next hop is outside the route's allowed networks")

const reasonOutsideNetworks = "route.outside_networks"

// within checks the address actually dialed against the route's networks.
func within(ctx context.Context, network, address string) error {
	nets, _ := ctx.Value(networksKey{}).([]netip.Prefix)
	if len(nets) == 0 || !strings.HasPrefix(network, "tcp") {
		return nil
	}

	a, err := netip.ParseAddrPort(address)
	if err == nil {
		ip := a.Addr().Unmap().WithZone("")
		for _, n := range nets {
			if n.Contains(ip) {
				return nil
			}
		}
	}

	return errOutsideNetworks
}

// dialer connects to a next hop, never to an own input or outside the
// route's networks.
func (o own) dialer(local netip.Addr) *net.Dialer {
	d := &net.Dialer{ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if err := o.control(network, address, c); err != nil {
			return err
		}

		return within(ctx, network, address)
	}}
	if local.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}

	return d
}

// connect dials a name's addresses. When none answers and one of them is an own
// input, that is the reason, not what another address said.
func (o own) connect(ctx context.Context, network, address string) (net.Conn, error) {
	var met atomic.Bool

	d := o.dialer(netip.Addr{})
	control := d.ControlContext
	d.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
		err := control(ctx, network, address, c)
		if errors.Is(err, errOwnEndpoint) {
			met.Store(true)
		}

		return err
	}

	c, err := d.DialContext(ctx, network, address)
	if err != nil && met.Load() {
		return nil, errOwnEndpoint
	}

	return c, err
}

func (o own) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := o.dialer(netip.Addr{})
	d.Timeout = connectTime

	return d.DialContext(ctx, network, address)
}
