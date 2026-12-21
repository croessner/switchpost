package deliver

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// fakeMap answers from fixed results and records the keys it was asked.
type fakeMap struct {
	mu   sync.Mutex
	res  map[string]lookup.Result
	keys []string
}

func (m *fakeMap) Lookup(_ context.Context, key string) lookup.Result {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.keys = append(m.keys, key)

	if r, ok := m.res[key]; ok {
		return r
	}

	return lookup.Result{Kind: lookup.Miss}
}

func (m *fakeMap) asked() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return slices.Clone(m.keys)
}

func hit(v string) lookup.Result { return lookup.Result{Kind: lookup.Hit, Value: []byte(v)} }

// TestRouteSelectionLookup (M5, Postfix transport_maps behind a
// socketmap): a transport map behind a lookup connection is searched in
// the transport(5) key order; a hit naming an allowed route, also as a
// Postfix transport without a next hop, binds the recipient there; a
// miss of every key goes on to the next entry; a failed lookup, a next
// hop and a route outside the allowlist hold the recipient unbound
// without an attempt (route.lookup).
func TestRouteSelectionLookup(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	m := &fakeMap{res: map[string]lookup.Result{
		".partner.test": hit("hub:"), "fail.test": {Kind: lookup.Unavailable},
		"x@hop.test": hit("hub:[192.0.2.1]:25"), "deny.test": hit("box"), "*": {Kind: lookup.Miss},
	}}

	qid := f.publish("a@example.test", message, "base", "x@sub.partner.test", "y@fail.test", "x@hop.test", "w@deny.test", "v@miss.test", "u@later.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}, "box": {NextHop: b}}, func(c *Config) {
		c.Selection = []Choice{{Lookup: "transport", Dyn: m, Allowed: map[string]bool{"hub": true, "base": true}}, {Domain: "later.test", Route: "hub"}}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[4].State.Final() && j.Rcpts[5].State.Final() &&
			j.Rcpts[1].State == queue.StateDeferred && j.Rcpts[2].State == queue.StateDeferred && j.Rcpts[3].State == queue.StateDeferred
	})

	if got := sentA(); !slices.Equal(got, []string{"v@miss.test"}) {
		t.Fatalf("base sent %v", got)
	}

	if got := sentB(); len(got) != 2 || !slices.Contains(got, "x@sub.partner.test") || !slices.Contains(got, "u@later.test") {
		t.Fatalf("hub sent %v", got)
	}

	checkMapRouted(t, j, m.asked())
}

func checkMapRouted(t *testing.T, j filestore.Job, asked []string) {
	t.Helper()

	for _, i := range []int{1, 2, 3} {
		if r := j.Rcpts[i]; r.Selected || r.Reason != reasonRouteLookup || r.Attempts != 0 {
			t.Fatalf("held recipient %d: %+v", i, r)
		}
	}

	for i, want := range map[int]string{0: "hub", 4: "base", 5: "hub"} {
		if r := j.Rcpts[i]; !r.Selected || j.RouteOf(i) != want || r.State != queue.StateRelayed {
			t.Fatalf("recipient %d: route %q, %+v", i, j.RouteOf(i), r)
		}
	}

	for _, k := range []string{"x@sub.partner.test", "sub.partner.test", ".partner.test", "v@miss.test", "miss.test", ".test", "*"} {
		if !slices.Contains(asked, k) {
			t.Fatalf("key %q not asked: %v", k, asked)
		}
	}

	if slices.Index(asked, "x@sub.partner.test") > slices.Index(asked, ".partner.test") {
		t.Fatalf("keys out of order: %v", asked)
	}
}

// TestRouteSelectionSender (M5, Postfix
// sender_dependent_default_transport_maps): a map searched by the
// envelope sender tries the address, then @domain, and <> for the null
// sender; static and dynamic maps both.
func TestRouteSelectionSender(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	m := &fakeMap{res: map[string]lookup.Result{"@tls.test": hit("hub")}}

	q1 := f.publish("Ops@TLS.test", message, "base", "x@one.test")
	q2 := f.publish("", message, "base", "y@two.test")
	q3 := f.publish("b@plain.test", message, "base", "z@three.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, func(c *Config) {
		c.Selection = []Choice{
			{Map: map[string]string{"<>": "hub"}, BySender: true},
			{Lookup: "tls", Dyn: m, Allowed: map[string]bool{"hub": true}, BySender: true},
		}
	})

	for qid, want := range map[queue.QueueID]string{q1: "hub", q2: "hub", q3: "base"} {
		if j := f.waitFinal(qid, settled(1)); j.RouteOf(0) != want {
			t.Fatalf("%s: route %q", qid, j.RouteOf(0))
		}
	}

	if got := sentA(); !slices.Equal(got, []string{"z@three.test"}) || len(sentB()) != 2 {
		t.Fatalf("base sent %v, hub sent %v", got, sentB())
	}

	if asked := m.asked(); !slices.Contains(asked, "ops@tls.test") || !slices.Contains(asked, "@plain.test") || slices.Contains(asked, "<>") {
		t.Fatalf("sender keys %v", asked)
	}
}

// TestTransportValue: a route name, with or without the colon of a
// Postfix transport, is a route; a next hop or an empty value is not.
func TestTransportValue(t *testing.T) {
	for v, want := range map[string]string{"hub": "hub", "smtp-enforced-tls:": "smtp-enforced-tls", " hub ": "hub", "hub:[h]": "", ":": "", "": "", "a b": "", "a\tb": ""} {
		got, ok := transportValue(v)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", v, got, ok)
		}
	}
}

// TestRouteRecipientCap (M5, Postfix
// transport_destination_recipient_limit): a route's smtp.max_recipients
// caps every transaction; recipients beyond it are due again at once and
// leave in later transactions without a failure.
func TestRouteRecipientCap(t *testing.T) {
	f := newFixture(t)

	var (
		mu    sync.Mutex
		sizes []int
	)

	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func(rcpts []string) []string {
		mu.Lock()
		defer mu.Unlock()

		sizes = append(sizes, len(rcpts))
		out := make([]string, len(rcpts))

		for i := range out {
			out[i] = "250 2.0.0 queued"
		}

		return out
	}}
	a := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "base", "x@one.test", "y@one.test", "z@one.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a, MaxRecipients: 2}}, nil)

	j := f.waitFinal(qid, settled(3))

	mu.Lock()
	defer mu.Unlock()

	if !slices.Equal(sizes, []int{2, 1}) {
		t.Fatalf("transaction sizes %v", sizes)
	}

	for i, r := range j.Rcpts {
		if r.State != queue.StateRelayed {
			t.Fatalf("recipient %d: %+v", i, r)
		}
	}
}

// TestMapKey: equivalent spellings of an address hit one key: the local
// part lower-cased in its canonical quoting, the domain as A-labels
// without a trailing dot.
func TestMapKey(t *testing.T) {
	for in, want := range map[string]string{
		`"Sales\ Team"@Example.TEST.`: `"sales team"@example.test`, `"ops"@tls.test`: "ops@tls.test", "Anna@bücher.test": "anna@xn--bcher-kva.test",
		".Example.": ".example", "*": "*", "Example.test": "example.test", "a@bücher.test。": "a@xn--bcher-kva.test",
	} {
		if got := mapKey(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// TestRouteSelectionRegexp (M5, Postfix pcre transport tables): a regexp
// transport map is searched once with the whole lower-cased address, by
// the recipient or the sender; a miss goes on to the next entry.
func TestRouteSelectionRegexp(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	re := regexpMap(config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^dsn-relay(\+[^@]*)?@`, Values: []string{"hub"}}}})
	bySender := regexpMap(config.LookupMap{Type: "regexp", Patterns: []config.MapPattern{{Expr: `^<>$`, Values: []string{"hub"}}}})

	q1 := f.publish("a@example.test", message, "base", "DSN-Relay+x@one.test", "dsn-relayed@two.test")
	q2 := f.publish("", message, "base", "z@three.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, func(c *Config) {
		c.Selection = []Choice{{Re: re}, {Re: bySender, BySender: true}}
	})

	j1 := f.waitFinal(q1, settled(2))
	j2 := f.waitFinal(q2, settled(1))

	if j1.RouteOf(0) != "hub" || j1.RouteOf(1) != "base" || j2.RouteOf(0) != "hub" {
		t.Fatalf("routes %q %q %q", j1.RouteOf(0), j1.RouteOf(1), j2.RouteOf(0))
	}

	if !slices.Equal(sentA(), []string{"dsn-relayed@two.test"}) || len(sentB()) != 2 {
		t.Fatalf("base sent %v, hub sent %v", sentA(), sentB())
	}
}
