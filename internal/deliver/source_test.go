package deliver

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// sourceDial records which local address each remote address was dialed
// from; an invalid local means unbound. failFrom makes a bind fail.
type sourceDial struct {
	mu       sync.Mutex
	to       map[string]string
	calls    []string
	failFrom netip.Addr
}

func (d *sourceDial) record(local netip.Addr, addr string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	tag := "auto"
	if local.IsValid() {
		tag = local.String()
	}

	d.calls = append(d.calls, tag+">"+addr)
	real, ok := d.to[addr]

	return real, ok
}

func (d *sourceDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.connect(ctx, netip.Addr{}, network, addr)
}

func (d *sourceDial) dialFrom(ctx context.Context, local netip.Addr, network, addr string) (net.Conn, error) {
	return d.connect(ctx, local, network, addr)
}

func (d *sourceDial) connect(ctx context.Context, local netip.Addr, network, addr string) (net.Conn, error) {
	real, ok := d.record(local, addr)
	if local.IsValid() && local == d.failFrom {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.EADDRNOTAVAIL}
	}

	if !ok {
		return nil, errors.New("connection refused")
	}

	var nd net.Dialer

	return nd.DialContext(ctx, network, real)
}

func (d *sourceDial) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	return slices.Clone(d.calls)
}

// TestRouteSource (M3.4 WP-6, ARCHITECTURE "Outbound SMTP with EHLO
// names and source addresses"): a route's EHLO name and per-family
// source address apply; a fixed name is resolved and its disabled
// family skipped; mail exchangers of a disabled family are never dialed
// and a domain with only those defers; a failed bind is not retried
// unbound.
func TestRouteSource(t *testing.T) {
	f := newFixture(t)
	accept := func(string) string { return "250 2.1.5 ok" }
	hub, mxPeer := &peer{rcpt: accept, final: all("250 2.0.0 queued")}, &peer{rcpt: accept, final: all("250 2.0.0 queued")}
	d := &sourceDial{
		to: map[string]string{
			"192.0.2.25:25":   hub.listen(t, "tcp", "127.0.0.1:0"),
			"198.51.100.4:25": mxPeer.listen(t, "tcp", "127.0.0.1:0"),
		},
		failFrom: netip.MustParseAddr("192.0.2.99"),
	}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"dual.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "dual.mx")},
			"v6only.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "six.mx")},
		},
		addrs: map[string][]string{"dual.mx": {"2001:db8::4", "198.51.100.4"}, "six.mx": {"2001:db8::6"}},
	}

	hubQID := f.publish("a@example.test", message, "hub", "x@hub.test")
	dual := f.publish("a@example.test", message, "internet", "x@dual.test")
	v6only := f.publish("a@example.test", message, "internet", "x@v6only.test")
	badBind := f.publish("a@example.test", message, "broken", "x@hub.test")
	badBindMX := f.publish("a@example.test", message, "broken-mx", "x@dual.test")
	sixOnlyHub := f.publish("a@example.test", message, "six-hub", "x@hub.test")

	v4Only := Source{V4: netip.MustParseAddr("192.0.2.10"), NoV6: true}
	f.delivererCfg(map[string]Route{
		"hub":       {NextHop: "hub.example.test:25", LocalName: "west.example.test", Source: Source{V4: netip.MustParseAddr("192.0.2.20"), NoV6: true}},
		"internet":  {MX: true, Source: v4Only},
		"broken":    {NextHop: "192.0.2.25:25", Source: Source{V4: netip.MustParseAddr("192.0.2.99")}},
		"broken-mx": {MX: true, Source: Source{V4: netip.MustParseAddr("192.0.2.99"), NoV6: true}},
		"six-hub":   {NextHop: "six.example.test:25", Source: Source{NoV6: true}},
	}, func(c *Config) {
		c.Dial, c.DialFrom = d.dial, d.dialFrom
		c.LookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "six.example.test":
				return []netip.Addr{netip.MustParseAddr("2001:db8::26")}, nil
			case "hub.example.test":
			default:
				return nil, errors.New("unknown host")
			}

			return []netip.Addr{netip.MustParseAddr("2001:db8::25"), netip.MustParseAddr("192.0.2.25")}, nil
		}
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	for name, qid := range map[string]queue.QueueID{"hub": hubQID, "dual": dual} {
		if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
			t.Fatalf("%s: %+v", name, j.Rcpts[0])
		}
	}

	if j := f.waitFinal(v6only, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonFamilyDisabled {
		t.Fatalf("IPv6-only domain on an IPv4 route: %+v", j.Rcpts[0])
	}

	// Local binding failures are neutral reasons, never connect.failed or
	// mx.unreachable, so they do not count against a target.
	for name, tc := range map[string]struct {
		qid    queue.QueueID
		reason string
	}{
		"failed bind":                        {badBind, reasonBind},
		"failed bind on an mx route":         {badBindMX, reasonBind},
		"next hop only in a disabled family": {sixOnlyHub, reasonFamilyNoTarget},
	} {
		if j := f.waitFinal(tc.qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Attempts != 0 || j.Rcpts[0].Reason != tc.reason {
			t.Fatalf("%s: %+v", name, j.Rcpts[0])
		}
	}

	checkSourceDials(t, d, hub)
}

// checkSourceDials: every bound dial used its family's source, none was
// unbound or of a disabled family, and the hub saw the route's EHLO name.
func checkSourceDials(t *testing.T, d *sourceDial, hub *peer) {
	t.Helper()

	calls := d.seen()
	for _, want := range []string{"192.0.2.20>192.0.2.25:25", "192.0.2.10>198.51.100.4:25", "192.0.2.99>192.0.2.25:25"} {
		if !slices.Contains(calls, want) {
			t.Errorf("missing dial %s in %v", want, calls)
		}
	}

	for _, c := range calls {
		if c == "auto>192.0.2.25:25" || strings.Contains(c, "2001:db8") {
			t.Errorf("unbound or disabled-family dial %s", c)
		}
	}

	hub.mu.Lock()
	defer hub.mu.Unlock()

	if len(hub.hellos) == 0 || hub.hellos[0] != "EHLO west.example.test" {
		t.Errorf("route EHLO name: %q", hub.hellos)
	}
}

// TestSelfNames: only core.hostname and smtp.self_endpoints
// name this instance; an EHLO name, of the instance or a route, may be
// another machine's exchanger and is not pruned.
func TestSelfNames(t *testing.T) {
	c := config.Config{Routes: map[string]config.Route{"out": {EHLOName: "west.example.org"}}}
	ic := config.Instance{Hostname: "mx.example.test", EHLOName: "mail.example.org", SelfEndpoints: []string{"in.example.org:25", "other.example.org:587"}}

	m, err := mxConfig(t.Context(), c, "mx1", ic)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]bool{"mx.example.test": true, "in.example.org": true}
	if !maps.Equal(m.Self.Names, want) {
		t.Fatalf("self names %v, want %v", m.Self.Names, want)
	}
}

// bindingStore leases every candidate with a fixed egress identity, as a
// queue whose configuration bound the recipients earlier would.
type bindingStore struct {
	queue.Store
	binding string
}

func (s bindingStore) Lease(ctx context.Context, c queue.Candidate) (queue.Lease, error) {
	c.Binding = s.binding

	return s.Store.Lease(ctx, c)
}

// TestEgressBinding (M3.4 WP-6b, ARCHITECTURE "Required stable mapping"):
// a recipient bound to the route's current egress identity is sent; one
// bound to another identity waits as route.binding_changed without a
// connection.
func TestEgressBinding(t *testing.T) {
	const bound = "route=same ehlo=out.example.test v4=192.0.2.10 v6=auto"

	f := newWrappedFixture(t, func(s queue.Store) queue.Store { return bindingStore{Store: s, binding: bound} })
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &sourceDial{to: map[string]string{"192.0.2.25:25": p.listen(t, "tcp", "127.0.0.1:0")}}

	same := f.publish("a@example.test", message, "same", "x@example.net")
	changed := f.publish("a@example.test", message, "changed", "y@example.net")

	f.delivererCfg(map[string]Route{
		"same":    {NextHop: "192.0.2.25:25", Binding: bound},
		"changed": {NextHop: "192.0.2.25:25", Binding: "ehlo=out.example.test v4=192.0.2.11 v6=auto"},
	}, func(c *Config) { c.Dial, c.DialFrom = d.dial, d.dialFrom })

	if j := f.waitFinal(same, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].Binding != bound {
		t.Fatalf("same identity: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(changed, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 }); j.Rcpts[0].State.Final() || j.Rcpts[0].Attempts != 0 || j.Rcpts[0].Reason != reasonBindingChanged {
		t.Fatalf("changed identity: %+v", j.Rcpts[0])
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.mails) != 1 {
		t.Errorf("MAIL commands %d, want 1 (none for the changed identity)", len(p.mails))
	}
}
