package deliver

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

// senderInstance has the sender routes of ARCHITECTURE "Weighted route
// groups and limits per source IP" and a sender map before the group.
func senderInstance() config.Instance {
	ic := config.Instance{
		Maps: map[string]config.LookupMap{"senders": {Type: "static", Entries: map[string][]string{"rechnung@firma.example": {"books"}, "@firma.example": {"hub"}}}},
		RouteGroups: map[string]config.RouteGroup{"standard": {Members: []config.GroupMember{
			{RouteRef: "established", Weight: 95}, {RouteRef: "new", Weight: 5},
		}}},
		SenderRoutes: []config.SenderRoute{
			{EmptySender: true, RouteRef: "established"},
			{SenderDomain: "neuer-kunde.example", RouteRef: "established"},
			{SenderMap: "senders"},
			{GroupRef: "standard"},
		},
	}
	ic.RoutingDefaults.RelayHost = "relay"

	return ic
}

// TestSenderRoutes (M12.1): the sender routes choose for external
// recipients only, in order, by the envelope sender; the first match wins, a
// map miss goes on, and what route selection chose or bound stays.
func TestSenderRoutes(t *testing.T) {
	f := newFixture(t)
	routes := map[string]Route{}

	for _, name := range []string{"relay", "established", "new", "books", "hub", "chosen", "served"} {
		routes[name] = Route{NextHop: acceptAll().listen(t, "tcp", "127.0.0.1:0")}
	}

	type want struct {
		from, to, route, by string
	}

	cases := []want{
		{"", "x@any.test", "relay", "established"},
		{"a@Neuer-Kunde.example", "x@any.test", "relay", "established"},
		{"rechnung@firma.example", "x@any.test", "relay", "books"},
		{"info@firma.example", "x@any.test", "relay", "hub"},
		{"a@neuer-kunde.example", "x@picked.test", "relay", "chosen"},
		{"a@neuer-kunde.example", "x@any.test", "served", "served"}, // no external recipient
	}

	ids := make([]queue.QueueID, len(cases))
	for i, c := range cases {
		ids[i] = f.publish(c.from, message, c.route, c.to)
	}

	f.delivererCfg(routes, func(c *Config) {
		c.Selection = []Choice{{Domain: "picked.test", Route: "chosen"}}
		c.Senders = newSenderPlan(senderInstance())
	})

	for i, c := range cases {
		j := f.waitFinal(ids[i], func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
		if got := j.Env.Recipients[0].Route; got != c.by && j.Rcpts[0].Route != c.by || j.Rcpts[0].Attempts != 1 {
			t.Errorf("%s to %s: route %s/%s after %d attempts, want %s", c.from, c.to, got, j.Rcpts[0].Route, j.Rcpts[0].Attempts, c.by)
		}
	}
}

// TestRouteGroup: shares follow the weights, a choice repeats for the same
// job, recipient and group, other weights spread anew, and a paused or
// exhausted member is left out while another can send.
func TestRouteGroup(t *testing.T) {
	g := newSenderPlan(senderInstance()).groups["standard"]
	counts := map[string]int{}

	const n = 20000

	for i := range n {
		qid := "q" + strconv.Itoa(i/4)

		r := pickMember(g.members, "mx1", qid, i%4, g.version)
		if r != pickMember(g.members, "mx1", qid, i%4, g.version) {
			t.Fatal("the choice does not repeat")
		}

		counts[r]++
	}

	if share := float64(counts["new"]) / n; share < 0.04 || share > 0.06 {
		t.Errorf("new has %.3f of the recipients, want 0.05", share)
	}

	ic := senderInstance()
	ic.RouteGroups["standard"].Members[1].Weight = 6

	if newSenderPlan(ic).groups["standard"].version == g.version {
		t.Error("other weights keep the version")
	}

	a := &run{s: New(Config{Instance: "mx1"}), g: gen{senders: newSenderPlan(senderInstance()), routes: map[string]Route{"established": {}, "new": {}}}}
	a.l = queuewire.Lease{Paused: []string{"established"}, Recipients: []queuewire.LeaseRecipient{{Address: "x@any.test"}}}

	for i := range 50 {
		a.l.QueueID = strconv.Itoa(i)
		if r := a.memberFor(0, 0, "standard"); r != "new" {
			t.Fatalf("a paused member was chosen: %s", r)
		}
	}

	a.l.Paused = []string{"established", "new"}
	if a.memberFor(0, 0, "standard") == "" {
		t.Error("no member although all are paused")
	}
}

// TestRouteGroupPaused: the queue tells deliver which routes it pauses, so
// the group's failing member gets no new recipient.
func TestRouteGroupPaused(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.Outage = service.Outage{Threshold: 1, Pause: time.Hour, MaxProbes: 1}
	})

	ic := senderInstance()
	ic.SenderRoutes = []config.SenderRoute{{GroupRef: "standard"}}

	dead := f.publish("a@example.test", message, "established", "x@any.test")
	routes := map[string]Route{"relay": {NextHop: "127.0.0.1:1"}, "established": {NextHop: "127.0.0.1:1"}, "new": {NextHop: acceptAll().listen(t, "tcp", "127.0.0.1:0")}}

	f.delivererCfg(routes, func(c *Config) { c.Senders = newSenderPlan(ic) })
	f.waitFinal(dead, func(j filestore.Job) bool { return j.Rcpts[0].Attempts == 1 })

	for range 10 {
		f.relayed(f.publish("a@example.test", message, "relay", "x@any.test"))
	}
}

// TestExchangerOutage (M12.1): an exchanger that failed repeatedly is left
// out without an attempt until its pause ends, then probed; another one is
// tried as before.
func TestExchangerOutage(t *testing.T) {
	fast := queue.RetryPolicy{InitialInterval: 50 * time.Millisecond, MaxInterval: 100 * time.Millisecond, MaxAttempts: 50, MaxAge: time.Hour}
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fast })
	f.retry = &fast
	good := acceptAll()
	d := &mxDial{to: map[string]string{"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"both.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "dead.mx", 20, "good.mx")},
			"dead.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "dead.mx")},
		},
		addrs: map[string][]string{"dead.mx": {"198.51.100.1"}, "good.mx": {"198.51.100.2"}},
	}

	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Parallel, c.Dial = 1, d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 1, MaxSessions: 5,
			Outage: config.TargetOutage{FailureThreshold: 2, Pause: config.Duration(1500 * time.Millisecond), MaxProbes: 1, MaxTargets: 10}}
	})

	id := f.publish("a@example.test", message, "internet", "x@dead.test")
	j := f.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].Reason == reasonMXPaused })

	if j.Rcpts[0].Attempts != 2 || !j.Rcpts[0].Due.After(time.Now()) {
		t.Errorf("paused after %d attempts, due %v", j.Rcpts[0].Attempts, j.Rcpts[0].Due)
	}

	// One address per pass: only a skipped one leaves room for the other.
	f.relayed(f.publish("a@example.test", message, "internet", "x@both.test"))

	d.mu.Lock()
	d.to["198.51.100.1:25"] = d.to["198.51.100.2:25"]
	d.mu.Unlock()

	f.relayed(id)
}

func TestExchangers(t *testing.T) {
	o := config.TargetOutage{FailureThreshold: 2, Pause: config.Duration(time.Minute), MaxProbes: 1, MaxTargets: 2}
	e, now := newExchangers(), time.Now()
	k := linkKey{host: "a"}

	e.done(o, k, nil, hostFailed, now)
	e.done(o, k, nil, hostReached, now) // clears the count

	if e.done(o, k, nil, hostFailed, now) || !e.done(o, k, nil, hostFailed, now) {
		t.Fatal("the pause does not start at the threshold")
	}

	if e.done(o, k, nil, hostFailed, now) {
		t.Error("a late failure renews the pause")
	}

	if w, _ := e.enter(o, k, now); w.IsZero() {
		t.Error("a paused exchanger is open")
	}

	later := now.Add(2 * time.Minute)

	open, probe := e.enter(o, k, later)
	if !open.IsZero() || probe == nil {
		t.Error("no probe after the pause")
	}

	if w, _ := e.enter(o, k, later); w.IsZero() {
		t.Error("a second probe at once")
	}

	if !e.done(o, k, probe, hostFailed, later) {
		t.Error("a failed probe does not renew the pause")
	}

	// A full table drops what is not paused, never a pause.
	e.done(o, linkKey{host: "b"}, nil, hostFailed, now)
	e.done(o, linkKey{host: "c"}, nil, hostFailed, now)

	if len(e.hosts) != 2 || !e.hosts[k].paused || e.hosts[linkKey{host: "c"}] == nil {
		t.Errorf("table %v", e.hosts)
	}

	checkFullTable(t, o, now)

	// Pauses that ended without a probe make room as well.
	e.done(o, linkKey{host: "c"}, nil, hostFailed, later)

	if !e.hosts[linkKey{host: "c"}].paused {
		t.Fatal("the second pause is missing")
	}

	e.done(o, linkKey{host: "d"}, nil, hostFailed, later.Add(time.Hour))

	if e.hosts[linkKey{host: "d"}] == nil {
		t.Error("ended pauses keep the table full")
	}
}

// checkFullTable: while running pauses fill the table, others are tried one at a
// time.
func checkFullTable(t *testing.T, o config.TargetOutage, now time.Time) {
	t.Helper()

	full := newExchangers()
	for _, h := range []string{"p", "q"} {
		full.done(o, linkKey{host: h}, nil, hostFailed, now)
		full.done(o, linkKey{host: h}, nil, hostFailed, now)
	}

	w, spare := full.enter(o, linkKey{host: "r"}, now)
	if second, _ := full.enter(o, linkKey{host: "s"}, now); !w.IsZero() || second.IsZero() {
		t.Error("a full table does not bound new targets")
	}

	full.done(o, linkKey{host: "r"}, spare, hostReached, now)

	if w, spare := full.enter(o, linkKey{host: "s"}, now); !w.IsZero() || spare == nil {
		t.Error("the bound stays after the try")
	}
}

// TestExchangerLateProbe: a probe that ends after another one decided says
// nothing about what began since.
func TestExchangerLateProbe(t *testing.T) {
	o := config.TargetOutage{FailureThreshold: 2, Pause: config.Duration(time.Minute), MaxProbes: 2, MaxTargets: 2}
	e, k, now := newExchangers(), linkKey{host: "p"}, time.Now()
	later := now.Add(2 * time.Minute)

	e.done(o, k, nil, hostFailed, now)
	e.done(o, k, nil, hostFailed, now)

	_, one := e.enter(o, k, later)
	_, two := e.enter(o, k, later)
	e.done(o, k, one, hostReached, later)
	e.done(o, k, nil, hostFailed, later)

	if e.done(o, k, two, hostFailed, later) || e.hosts[k].probes != 0 || e.hosts[k].paused {
		t.Errorf("a late probe changed %+v", e.hosts[k])
	}
}

// TestAllowedNetworks: a fixed next hop outside the route's networks gets no
// connection and costs no attempt.
func TestAllowedNetworks(t *testing.T) {
	f := newFixture(t)
	p := acceptAll()
	hop := p.listen(t, "tcp", "127.0.0.1:0")

	in := f.publish("a@example.test", message, "in", "x@any.test")
	out := f.publish("a@example.test", message, "out", "x@any.test")
	f.deliverer(map[string]Route{
		"in":  {NextHop: strings.Replace(hop, "127.0.0.1", "localhost", 1), Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}},
		"out": {NextHop: hop, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	})
	f.relayed(in)

	if j := f.waitFinal(out, func(j filestore.Job) bool { return j.Rcpts[0].Reason == reasonOutsideNetworks }); j.Rcpts[0].Attempts != 0 {
		t.Errorf("%+v", j.Rcpts)
	}

	if err := within(context.WithValue(t.Context(), networksKey{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}), "tcp4", "[::ffff:10.1.1.1]:25"); err != nil {
		t.Errorf("a mapped address inside: %v", err)
	}

	if err := within(context.WithValue(t.Context(), networksKey{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}), "tcp", "nonsense"); !errors.Is(err, errOutsideNetworks) {
		t.Errorf("an unreadable address: %v", err)
	}
}

// TestPreviewSenderRoutes: the preview names the sender route, the members of
// a group, and for a job the member delivery chose.
func TestPreviewSenderRoutes(t *testing.T) {
	c := config.Config{Instances: map[string]config.Instance{"mx1": senderInstance()}, Routes: map[string]config.Route{}}
	for _, r := range []string{"relay", "established", "new", "books", "hub"} {
		c.Routes[r] = config.Route{Transport: "smtp", NextHop: r + ".test:25"}
	}

	for sender, want := range map[string]struct {
		rule  int
		route string
	}{"": {1, "established"}, "a@neuer-kunde.example": {2, "established"}, "x@firma.example": {3, "hub"}, "x@other.example": {4, ""}} {
		p, err := PreviewRoute(c, "mx1", sender, "x@any.test", "relay", PreviewJob{})
		if err != nil || p.SenderRule != want.rule || p.Route != want.route || (want.route != "") != (p.NextHop != "") {
			t.Errorf("%q: %+v %v", sender, p, err)
		}
	}

	g := newSenderPlan(senderInstance()).groups["standard"]
	want := pickMember(g.members, "mx1", "q17", 2, g.version)

	p, err := PreviewRoute(c, "mx1", "x@other.example", "x@any.test", "relay", PreviewJob{QueueID: "q17", Recipient: 2})
	if err != nil || p.Route != want || len(p.Members) != 2 {
		t.Errorf("%+v %v, want %s", p, err, want)
	}

	if p, _ := PreviewRoute(c, "mx1", "x@other.example", "x@any.test", "relay", PreviewJob{QueueID: "q17", Without: []string{"established"}}); p.Route != "new" {
		t.Errorf("without a member: %+v", p)
	}
}

// TestGroupLimits: members that share a destination map keep their own
// default profiles, whatever the order they are asked in.
func TestGroupLimits(t *testing.T) {
	a := &run{g: gen{limits: map[string]lookup.Map{"m": lookup.Static{}}}}
	one, two := Route{LimitMap: "m", DefaultLimits: []Limit{{Max: 1}}}, Route{LimitMap: "m", DefaultLimits: []Limit{{Max: 2}}}

	for _, r := range []Route{one, two, one} {
		if l, err := a.limitsFor(r, "any.test"); err != nil || l[0].Max != r.DefaultLimits[0].Max {
			t.Errorf("%+v %v, want %+v", l, err, r.DefaultLimits)
		}
	}
}

// TestOutageKey: another source or TLS policy is another endpoint; a reload
// alone is not.
func TestOutageKey(t *testing.T) {
	k := linkKey{gen: 1, route: "r", host: "h"}
	base := outageKey(k, Route{TLSVersion: "a"})
	k.gen = 2

	if outageKey(k, Route{TLSVersion: "a"}) != base {
		t.Error("a reload ends the pause")
	}

	if outageKey(k, Route{TLSVersion: "b"}) == base || outageKey(k, Route{TLSVersion: "a", Source: Source{V4: netip.MustParseAddr("192.0.2.1")}}) == base {
		t.Error("another endpoint shares the pause")
	}
}

// TestSenderRouteAfterDeferral: a scanner's deferral does not bind an
// external recipient to the relay host; its sender route is chosen once the
// scanner lets it go.
func TestSenderRouteAfterDeferral(t *testing.T) {
	fast := queue.RetryPolicy{InitialInterval: 50 * time.Millisecond, MaxInterval: 100 * time.Millisecond, MaxAttempts: 50, MaxAge: time.Hour}
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fast })
	f.retry = &fast

	var calls atomic.Int32

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" || calls.Add(1) > 1 {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@any.test": `status="deferred"`})
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: outboundGrants, OnFailure: "continue"})

	routes := map[string]Route{}
	for _, name := range []string{"relay", "established"} {
		routes[name] = Route{NextHop: acceptAll().listen(t, "tcp", "127.0.0.1:0")}
	}

	id := f.publish("a@neuer-kunde.example", message, "relay", "x@any.test")

	f.delivererCfg(routes, func(c *Config) {
		c.Senders, c.Hooks = newSenderPlan(senderInstance()), []*hookhost.Reg{reg}
		c.Log = slog.New(slog.DiscardHandler)
	})

	if j := f.waitFinal(id, settled(1)); j.RouteOf(0) != "established" || calls.Load() < 2 {
		t.Errorf("route %s after %d calls: %+v", j.RouteOf(0), calls.Load(), j.Rcpts[0])
	}
}
