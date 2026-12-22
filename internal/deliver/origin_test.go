package deliver

import (
	"slices"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// TestOriginDelivery (M11.3): a route hands the recorded origin on, XCLIENT
// once per connection with the client view and XFORWARD per message with the
// forwarded record first; a connection is reused only for the same client;
// a missing record is unknown, and a next hop that does not take a required
// origin gets no message.
func TestOriginDelivery(t *testing.T) {
	const all = "NAME ADDR PORT PROTO HELO IDENT SOURCE"

	client := func(addr string) *queuewire.Origin {
		return &queuewire.Origin{Name: "c.test", Addr: addr, Port: "4711", Proto: "ESMTP", Helo: "helo.test"}
	}
	forwarded := &queuewire.Origin{Name: "up.test", Addr: "IPV6:2001:db8::1", Ident: "THEIRS"}
	attrs := []string{"ADDR", "PROTO", "HELO", "IDENT", "SOURCE"}
	reuse := config.ConnectionReuse{Enabled: true, MaxTransactions: 50}

	f := newFixture(t)
	p := acceptAll()
	p.origins = all
	plain := acceptAll()

	pub := func(route string, rec queuewire.Provenance) queue.QueueID {
		return f.publishEnv(queue.Envelope{From: "a@example.test", Provenance: rec.Encode()}, message, route, "b@remote.test")
	}

	ids := []queue.QueueID{
		pub("x", queuewire.Provenance{Client: client("192.0.2.1"), Forwarded: forwarded}),
		pub("x", queuewire.Provenance{Client: client("192.0.2.1")}),
		pub("x", queuewire.Provenance{Client: client("192.0.2.2")}),
		pub("x", queuewire.Provenance{}),
		pub("optional", queuewire.Provenance{Client: client("192.0.2.1")}),
	}
	needed := pub("needed", queuewire.Provenance{Client: client("192.0.2.1")})

	hop, bare := p.listen(t, "tcp", "127.0.0.1:0"), plain.listen(t, "tcp", "127.0.0.1:0")
	f.delivererCfg(map[string]Route{
		"x":        {NextHop: hop, Reuse: reuse, Provenance: config.RouteProvenance{XClient: true, XForward: true, Attributes: attrs, Required: true}},
		"optional": {NextHop: bare, Provenance: config.RouteProvenance{XForward: true, Attributes: attrs}},
		"needed":   {NextHop: bare, Provenance: config.RouteProvenance{XForward: true, Attributes: attrs, Required: true}},
	}, func(c *Config) { c.Parallel = 1 })
	f.relayed(ids...)

	if j := f.waitFinal(needed, func(j filestore.Job) bool { return j.Rcpts[0].Attempts == 1 }); j.Rcpts[0].State != queue.StateDeferred {
		t.Errorf("required origin: %+v", j.Rcpts)
	}

	if _, _, n := plain.counts(); n != 1 {
		t.Errorf("%d messages at the next hop without the extensions", n)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	const unknown = "[UNAVAILABLE]"

	for _, want := range []string{
		"XFORWARD ADDR=IPV6:2001:db8::1 PROTO=" + unknown + " HELO=" + unknown + " IDENT=" + string(ids[0]) + " SOURCE=" + unknown,
		"XFORWARD ADDR=192.0.2.1 PROTO=ESMTP HELO=helo.test IDENT=" + string(ids[1]) + " SOURCE=REMOTE",
		"XFORWARD ADDR=192.0.2.2 PROTO=ESMTP HELO=helo.test IDENT=" + string(ids[2]) + " SOURCE=REMOTE",
		"XFORWARD ADDR=" + unknown + " PROTO=" + unknown + " HELO=" + unknown + " IDENT=" + string(ids[3]) + " SOURCE=" + unknown,
		"XCLIENT PROTO=ESMTP HELO=helo.test ADDR=192.0.2.1", "XCLIENT PROTO=ESMTP HELO=helo.test ADDR=192.0.2.2",
		"XCLIENT PROTO=" + unknown + " HELO=" + unknown + " ADDR=" + unknown,
	} {
		if !slices.Contains(p.origin, want) {
			t.Errorf("missing %s", want)
		}
	}

	views := 0

	for _, l := range p.origin {
		if strings.HasPrefix(l, "XCLIENT") {
			views++
		}
	}

	if views != p.conns || p.conns < 3 || p.conns > 4 {
		t.Errorf("%d views on %d connections: %q", views, p.conns, p.origin)
	}
}

// TestOriginSystem: a generated report and an automatic copy name no client
// to the next hop's access rules.
func TestOriginSystem(t *testing.T) {
	route := Route{Provenance: config.RouteProvenance{XClient: true, XForward: true, Attributes: []string{"ADDR", "SOURCE"}}}
	a := &run{l: queuewire.Lease{Report: "Q1", QueueID: "Q2"}}

	if x := a.xclient(route); len(x.Attrs) != 0 {
		t.Errorf("report with a client: %v", x)
	}

	if x := a.xforward(route); len(x.Attrs) != 2 || x.Attrs[1].Value != "LOCAL" {
		t.Errorf("report from %v", x)
	}
}
