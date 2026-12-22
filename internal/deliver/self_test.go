package deliver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestOwnEndpoints (ARCHITECTURE "Preventing routing loops back to the same
// instance"): a listener, its host name and a configured load balancer are
// own inputs, each with its port only.
func TestOwnEndpoints(t *testing.T) {
	o := ownEndpoints(config.Instance{
		Hostname: "MX.example.test",
		Listeners: map[string]config.Listener{
			"a": {Addresses: []string{"192.0.2.1", "::ffff:192.0.2.2"}, Port: 25},
			"b": {Addresses: []string{"0.0.0.0"}, Port: 587},
		},
		GRPCRelay:     config.GRPCRelay{Listen: "192.0.2.1:9443"},
		SelfEndpoints: []string{"lb.example.test:25", "198.51.100.7:2525", "[2001:db8::7]:25"},
	})
	o.local = func(a netip.Addr) bool {
		return a == netip.MustParseAddr("192.0.2.9") || a == netip.MustParseAddr("2001:db8::9")
	}

	for hop, want := range map[string]bool{
		"mx.example.test:25": true, "mx.example.test:587": true, "LB.example.test:25": true,
		"mx.example.test:26": false, "lb.example.test:587": false, "other.example.test:25": false,
	} {
		if o.named(hop) != want {
			t.Errorf("%s: %v", hop, !want)
		}
	}

	for a, want := range map[string]bool{
		"192.0.2.1:25": true, "192.0.2.2:25": true, "[::ffff:192.0.2.1]:25": true, "192.0.2.9:587": true, "192.0.2.1:9443": true, "198.51.100.7:2525": true, "[2001:db8::7]:25": true,
		// Another service on the same address, and another host's.
		"192.0.2.1:2525": false, "192.0.2.9:25": false, "192.0.2.8:587": false, "[2001:db8::9]:587": false, "198.51.100.7:25": false,
	} {
		if o.reaches(netip.MustParseAddrPort(a)) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
}

// TestDialOwnEndpoint: a name that resolves to an own listener opens no
// connection, bound source or not; the port beside it does.
func TestDialOwnEndpoint(t *testing.T) {
	listen := func() (*net.TCPListener, uint16) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = l.Close() })

		return l.(*net.TCPListener), l.Addr().(*net.TCPAddr).AddrPort().Port()
	}

	_, mine := listen()
	_, hub := listen()

	s := New(Config{Own: ownEndpoints(config.Instance{Listeners: map[string]config.Listener{"a": {Addresses: []string{"0.0.0.0"}, Port: int64(mine)}}})})

	for name, src := range map[string]Source{"unbound": {}, "bound": ParseSource("127.0.0.1", "")} {
		hop := func(p uint16) string {
			return net.JoinHostPort("localhost", netip.AddrPortFrom(netip.IPv4Unspecified(), p).String()[8:])
		}

		if c, err := s.dialHop(context.Background(), src, "tcp", hop(mine)); !errors.Is(err, errOwnEndpoint) {
			t.Errorf("%s: own listener: %v %v", name, c, err)
		}

		c, err := s.dialHop(context.Background(), src, "tcp", hop(hub))
		if err != nil {
			t.Errorf("%s: another service: %v", name, err)

			continue
		}

		_ = c.Close()
	}

	if got := dialReason(t.Context(), errOwnEndpoint); got != reasonOwnEndpoint {
		t.Errorf("reason %s", got)
	}
}
