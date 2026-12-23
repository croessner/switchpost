package deliver

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// fakeDNS answers from tables; a missing entry is a temporary failure.
type fakeDNS struct {
	mx    map[string]dnsres.MX
	addrs map[string][]string
	fail  map[string]bool
	// partial hosts lost one address family.
	partial map[string]bool
	// secure marks every answer as validated; tlsa answers TLSA names,
	// a missing one being a secure denial, and tlsaFail fails them.
	secure   bool
	tlsa     map[string][]dnsres.TLSARecord
	tlsaFail map[string]bool
	txt      map[string][]string
	// insecureMX answers these domains' MX lookups as insecure.
	insecureMX map[string]bool
}

func (f fakeDNS) status() dnsres.Status {
	if f.secure {
		return dnsres.Secure
	}

	return dnsres.Insecure
}

func (f fakeDNS) TXT(_ context.Context, name string) (dnsres.TXT, error) {
	return dnsres.TXT{Records: f.txt[name], Status: f.status()}, nil
}

func (f fakeDNS) TLSA(_ context.Context, name string) (dnsres.TLSA, error) {
	if f.tlsaFail[name] {
		return dnsres.TLSA{}, dnsres.ErrBogus
	}

	return dnsres.TLSA{Records: f.tlsa[name], Status: f.status()}, nil
}

func (f fakeDNS) MX(_ context.Context, domain string) (dnsres.MX, error) {
	if domain == "bogus.test" {
		return dnsres.MX{}, dnsres.ErrBogus
	}

	if m, ok := f.mx[domain]; ok {
		m.Status = f.status()
		if f.insecureMX[domain] {
			m.Status = dnsres.Insecure
		}

		return m, nil
	}

	return dnsres.MX{}, dnsres.ErrIndeterminate
}

func (f fakeDNS) Addrs(_ context.Context, host string) (dnsres.Addrs, error) {
	if host == "bogus.mx" {
		return dnsres.Addrs{}, dnsres.ErrBogus
	}

	if f.fail[host] {
		return dnsres.Addrs{}, dnsres.ErrIndeterminate
	}

	a := dnsres.Addrs{Partial: f.partial[host], Status: f.status(), Name: host}
	for _, s := range f.addrs[host] {
		a.IPs = append(a.IPs, netip.MustParseAddr(s))
	}

	return a, nil
}

func hosts(prefs ...any) []dnsres.MXHost {
	var out []dnsres.MXHost
	for i := 0; i < len(prefs); i += 2 {
		out = append(out, dnsres.MXHost{Pref: uint16(prefs[i].(int)), Host: prefs[i+1].(string)}) //nolint:forcetypeassert // test table
	}

	return out
}

func allowAll(netip.Addr) bool { return true }

func reverse(n int, swap func(i, j int)) {
	for i := range n / 2 {
		swap(i, n-1-i)
	}
}

// TestMXPlan (M3.4 WP-2b): preference order with shuffled ties, IPv6
// first per host, self-MX pruning by name and by address, the negative
// outcomes kept apart, duplicates dropped and the destination guard.
func TestMXPlan(t *testing.T) {
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"ties.test":          {Kind: dnsres.MXHosts, Hosts: hosts(10, "a.mx", 10, "b.mx", 20, "c.mx")},
			"self.test":          {Kind: dnsres.MXHosts, Hosts: hosts(10, "a.mx", 20, "me.example.test", 20, "b.mx", 30, "c.mx")},
			"selfaddr.test":      {Kind: dnsres.MXHosts, Hosts: hosts(10, "a.mx", 20, "alias.mx", 30, "c.mx")},
			"selfbest.test":      {Kind: dnsres.MXHosts, Hosts: hosts(10, "me.example.test", 20, "c.mx")},
			"selfwait.test":      {Kind: dnsres.MXHosts, Hosts: hosts(10, "down.mx", 20, "me.example.test")},
			"gone.test":          {Kind: dnsres.MXNoDomain},
			"null.test":          {Kind: dnsres.MXNull},
			"bare.test":          {Kind: dnsres.MXImplicit, Hosts: hosts(0, "bare.test")},
			"noaddr.test":        {Kind: dnsres.MXHosts, Hosts: hosts(10, "empty.mx")},
			"dup.test":           {Kind: dnsres.MXHosts, Hosts: hosts(10, "a.mx", 20, "a2.mx")},
			"private.test":       {Kind: dnsres.MXHosts, Hosts: hosts(10, "lan.mx")},
			"mixed.test":         {Kind: dnsres.MXHosts, Hosts: hosts(10, "lan.mx", 20, "a.mx")},
			"v6only.test":        {Kind: dnsres.MXImplicit, Hosts: hosts(0, "v6only.test")},
			"hidden.test":        {Kind: dnsres.MXHosts, Hosts: hosts(10, "down.mx", 20, "c.mx")},
			"selflow.test":       {Kind: dnsres.MXHosts, Hosts: hosts(10, "me.example.test", 20, "down.mx")},
			"xn--bcher-kva.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "c.mx")},
		},
		addrs: map[string][]string{
			"a.mx": {"2a00:1450::1", "8.8.8.1"}, "b.mx": {"8.8.8.2"}, "c.mx": {"8.8.8.3"},
			"alias.mx": {"9.9.9.9"}, "a2.mx": {"8.8.8.1", "8.8.8.4"}, "lan.mx": {"10.0.0.5", "::ffff:192.168.1.1"},
		},
		fail:    map[string]bool{"down.mx": true},
		partial: map[string]bool{"v6only.test": true},
	}

	m := MXConfig{
		Resolver: dns, Budget: time.Second, Shuffle: reverse,
		Self: Self{Names: map[string]bool{"me.example.test": true}, Addrs: map[netip.Addr]bool{netip.MustParseAddr("9.9.9.9"): true}},
	}

	for _, tc := range []struct {
		domain, want string
		fail         *planFailure
	}{
		{"ties.test", "b.mx/8.8.8.2 a.mx/2a00:1450::1 a.mx/8.8.8.1 c.mx/8.8.8.3", nil},
		{"self.test", "a.mx/2a00:1450::1 a.mx/8.8.8.1", nil},
		{"selfaddr.test", "a.mx/2a00:1450::1 a.mx/8.8.8.1", nil},
		{"selfbest.test", "", &planFailure{queuewire.OutcomeFailed, 554, "5.4.6", reasonSelfMX}},
		{"selfwait.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}},
		{"gone.test", "", &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonNoDomain}},
		{"null.test", "", &planFailure{queuewire.OutcomeFailed, 556, "5.1.10", reasonNullMX}},
		{"bare.test", "", &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonNoAddress}},
		{"noaddr.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonNoAddress}},
		{"unknown.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}},
		{"bogus.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonBogus}},
		{"dup.test", "a.mx/2a00:1450::1 a.mx/8.8.8.1 a2.mx/8.8.8.1 a2.mx/8.8.8.4", nil},
		{"private.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonBlocked}},
		{"mixed.test", "a.mx/2a00:1450::1 a.mx/8.8.8.1", nil},
		{"[8.8.4.4]", "[8.8.4.4]/8.8.4.4", nil},
		{"[127.0.0.1]", "", &planFailure{queuewire.OutcomeFailed, 554, "5.4.4", reasonBlocked}},
		// A lost address family defers; a self literal and an
		// unresolved better exchanger that may be self; a failure
		// below the own level does not matter; U-labels.
		{"v6only.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}},
		{"[9.9.9.9]", "", &planFailure{queuewire.OutcomeFailed, 554, "5.4.6", reasonSelfMX}},
		{"hidden.test", "", &planFailure{outcome: queuewire.OutcomeDeferred, reason: reasonUnresolved}},
		{"selflow.test", "", &planFailure{queuewire.OutcomeFailed, 554, "5.4.6", reasonSelfMX}},
		{"bücher.test", "c.mx/8.8.8.3", nil},
		{"bad_\u00fc.test", "", &planFailure{queuewire.OutcomeFailed, 550, "5.1.2", reasonInvalidDomain}},
	} {
		ts, fail := m.plan(t.Context(), tc.domain)

		var got []string
		for _, x := range ts {
			got = append(got, x.host+"/"+x.addr.String())
		}

		if strings.Join(got, " ") != tc.want || (fail == nil) != (tc.fail == nil) || (fail != nil && *fail != *tc.fail) {
			t.Errorf("%s: %v %+v", tc.domain, got, fail)
		}
	}
}

// TestMXPlanOwnInput (M10.1): an address only a listener on 0.0.0.0 or ::
// identifies prunes its preference and every worse one, for its family.
func TestMXPlanOwnInput(t *testing.T) {
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"best.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "alias.mx", 20, "c.mx")},
			"worse.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "a.mx", 20, "alias.mx", 20, "b.mx", 30, "c.mx")},
			"six.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "six.mx", 20, "c.mx")},
			"down.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "down.mx", 20, "c.mx")},
		},
		addrs: map[string][]string{"a.mx": {"8.8.8.1"}, "b.mx": {"8.8.8.2"}, "c.mx": {"8.8.8.3"}, "alias.mx": {"9.9.9.9"}, "six.mx": {"2a00:1450::9"}},
		fail:  map[string]bool{"down.mx": true},
	}
	local := func(a netip.Addr) bool {
		return a == netip.MustParseAddr("9.9.9.9") || a == netip.MustParseAddr("2a00:1450::9")
	}
	inputs := own{any: map[netip.AddrPort]bool{netip.MustParseAddrPort("0.0.0.0:25"): true}, local: local}
	m := MXConfig{Resolver: dns, Budget: time.Second, Shuffle: reverse, Port: 25}
	m.Self.Input = func(a netip.Addr) bool { return inputs.reaches(netip.AddrPortFrom(a, 25)) }

	for domain, want := range map[string]string{"best.test": reasonSelfMX, "worse.test": "8.8.8.1", "six.test": "2a00:1450::9 8.8.8.3", "down.test": reasonUnresolved, "[9.9.9.9]": reasonSelfMX} {
		ts, fail := m.plan(t.Context(), domain)

		var got []string
		for _, x := range ts {
			got = append(got, x.addr.String())
		}

		if fail != nil {
			got = append(got, fail.reason)
		}

		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", domain, got, want)
		}
	}
}

// TestPublicUnicast (M3.4 WP-2b): the destination guard of public routes.
func TestPublicUnicast(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450:4001::1": true, "1.1.1.1": true,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.0.1": false, "100.64.0.1": false, "169.254.169.254": false,
		"127.0.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false, "192.0.2.1": false,
		"198.18.0.1": false, "240.0.0.1": false, "::1": false, "::": false, "fe80::1": false, "fc00::1": false,
		"fd00::1": false, "2001:db8::1": false, "::10.0.0.1": false, "::7f00:1": false, "fec0::1": false,
		"64:ff9b::7f00:1": false, "64:ff9b::a00:1": false, "64:ff9b::808:808": true, "::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true, "ff02::1": false, "2002::1": false,
	} {
		if got := PublicUnicast(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %t", s, got)
		}
	}
}

// mxDial routes exchanger addresses to test peers; others are refused.
type mxDial struct {
	mu     sync.Mutex
	to     map[string]string
	dialed []string
}

func (d *mxDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	real, ok := d.to[addr]
	d.mu.Unlock()

	if network == "unix" {
		real, ok = addr, true
	}

	if !ok {
		return nil, errors.New("connection refused")
	}

	var nd net.Dialer

	return nd.DialContext(ctx, network, real)
}

// TestMXDelivery (M3.4 WP-2b): a refused address and a greeting refusal
// move to the next exchanger; a refusal after MAIL stands; the address
// budget ends the pass with a deferral that does not name the route; a
// domain that does not exist fails without a connection.
func TestMXDelivery(t *testing.T) {
	f := newFixture(t)
	busy := &peer{greeting: "421 4.3.2 busy"}
	good := &peer{rcpt: func(a string) string {
		if strings.HasPrefix(a, "no@") {
			return "550 5.1.1 unknown"
		}

		return "250 2.1.5 ok"
	}, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{
		"198.51.100.2:25": busy.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": good.listen(t, "tcp", "127.0.0.1:0"),
	}}

	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"remote.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "dead.mx", 20, "busy.mx", 30, "good.mx")},
			"gone.test":   {Kind: dnsres.MXNoDomain},
		},
		addrs: map[string][]string{"dead.mx": {"198.51.100.1"}, "busy.mx": {"198.51.100.2"}, "good.mx": {"198.51.100.3"}},
	}

	ok := f.publish("a@example.test", message, "internet", "x@remote.test")
	refused := f.publish("a@example.test", message, "internet", "no@remote.test")
	gone := f.publish("a@example.test", message, "internet", "y@gone.test")
	// Without the queue's one-domain trimming, as a defence in depth.
	mixed := f.publish("a@example.test", message, "internet", "m@remote.test", "m@gone.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(ok, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("fallback: %+v", j.Rcpts)
	}

	if j := f.waitFinal(refused, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateFailed {
		t.Fatalf("refusal after MAIL: %+v", j.Rcpts)
	}

	if j := f.waitFinal(mixed, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 && j.Rcpts[1].Attempts > 0 }); j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].Reason != reasonMixedDomains {
		t.Fatalf("mixed domains: %+v", j.Rcpts)
	}

	if j := f.waitFinal(gone, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonNoDomain {
		t.Fatalf("no domain: %+v", j.Rcpts)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if slices.ContainsFunc(d.dialed, func(a string) bool { return !strings.HasPrefix(a, "198.51.100.") }) {
		t.Fatalf("dialed %v", d.dialed)
	}
}

// TestMXBudget (M3.4 WP-2b): two addresses per pass; both fail before
// MAIL, so the third exchanger is not tried and the recipient is
// deferred as mx.unreachable, which does not pause the route.
func TestMXBudget(t *testing.T) {
	f := newFixture(t)
	busy := &peer{greeting: "421 4.3.2 busy"}
	good := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{
		"198.51.100.2:25": busy.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": good.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		mx:    map[string]dnsres.MX{"remote.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "dead.mx", 20, "busy.mx", 30, "good.mx")}},
		addrs: map[string][]string{"dead.mx": {"198.51.100.1"}, "busy.mx": {"198.51.100.2"}, "good.mx": {"198.51.100.3"}},
	}

	qid := f.publish("a@example.test", message, "internet", "x@remote.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 2, MaxSessions: 5}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reasonMXUnreachable {
		t.Fatalf("budget: %+v", j.Rcpts[0])
	}

	good.mu.Lock()
	defer good.mu.Unlock()

	if len(good.messages) != 0 {
		t.Fatal("the third exchanger was tried beyond the budget")
	}
}

// TestShuffleSpreads (ARCHITECTURE "Next hop and MX selection"): each exchanger of one
// preference comes first about equally often, and none passes a better one.
func TestShuffleSpreads(t *testing.T) {
	const rounds = 3000

	rnd := rand.New(rand.NewPCG(1, 2))
	m := MXConfig{Shuffle: rnd.Shuffle}
	hosts := []dnsres.MXHost{{Host: "best", Pref: 5}, {Host: "a", Pref: 10}, {Host: "b", Pref: 10}, {Host: "c", Pref: 10}, {Host: "last", Pref: 20}}
	second := map[string]int{}

	for range rounds {
		got := m.shuffled(hosts)
		if got[0].Host != "best" || got[4].Host != "last" {
			t.Fatalf("order %v", got)
		}

		second[got[1].Host]++
	}

	for _, h := range []string{"a", "b", "c"} {
		if n := second[h]; n < rounds/3-200 || n > rounds/3+200 {
			t.Errorf("%s led %d of %d times", h, n, rounds)
		}
	}
}
