package deliver

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dane"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

func acceptAll() *peer {
	return &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
}

// counts are the peer's connections, QUIT commands and messages.
func (p *peer) counts() (conns, quits, messages int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.conns, p.quits, len(p.messages)
}

func (f *fixture) relayed(ids ...queue.QueueID) {
	f.t.Helper()

	for _, id := range ids {
		if j := f.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
			f.t.Fatalf("%+v", j.Rcpts)
		}
	}
}

// eventuallyQuit waits for every connection's QUIT.
func eventuallyQuit(t *testing.T, p *peer, conns int) {
	t.Helper()

	for range 200 {
		if c, q, _ := p.counts(); c == conns && q == conns {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	c, q, m := p.counts()
	t.Errorf("%d connections, %d QUIT, %d messages; want %d connections, each ended", c, q, m, conns)
}

// TestConnectionReuse (M11.2): work that is ready at once takes the
// connection of the delivery before it, up to smtp.max_transactions and the
// peer's MAILMAX; the last one ends with QUIT without waiting.
func TestConnectionReuse(t *testing.T) {
	for name, tc := range map[string]struct {
		reuse  config.ConnectionReuse
		limits string
		conns  int
	}{
		"off":          {config.ConnectionReuse{MaxTransactions: 50}, "", 5},
		"on":           {config.ConnectionReuse{Enabled: true, MaxTransactions: 50}, "", 1},
		"own limit":    {config.ConnectionReuse{Enabled: true, MaxTransactions: 2}, "LIMITS MAILMAX=4", 3},
		"peer's limit": {config.ConnectionReuse{Enabled: true, MaxTransactions: 50}, "LIMITS MAILMAX=3", 2},
	} {
		f := newFixture(t)
		p := acceptAll()
		p.limits = tc.limits

		var ids []queue.QueueID
		for range 5 {
			ids = append(ids, f.publish("a@example.test", message, "relay", "b@remote.test"))
		}

		f.delivererCfg(map[string]Route{"relay": {NextHop: p.listen(t, "tcp", "127.0.0.1:0"), Reuse: tc.reuse}}, func(c *Config) { c.Parallel = 1 })
		f.relayed(ids...)
		t.Log(name)
		eventuallyQuit(t, p, tc.conns)
	}
}

// TestConnectionReuseIdle: with an idle time a connection waits for later
// work without a slot, and ends with QUIT when none came. A connection the
// peer closed meanwhile costs no attempt.
func TestConnectionReuseIdle(t *testing.T) {
	f := newFixture(t)
	p, other := acceptAll(), acceptAll()
	hop := p.listen(t, "tcp", "127.0.0.1:0")
	reuse := config.ConnectionReuse{Enabled: true, MaxTransactions: 50, IdleTimeout: config.Duration(time.Second)}

	// Two routes to one address never share: their policies may differ.
	f.delivererCfg(map[string]Route{"relay": {NextHop: hop, Reuse: reuse}, "twin": {NextHop: hop, Reuse: reuse}, "other": {NextHop: other.listen(t, "tcp", "127.0.0.1:0")}},
		func(c *Config) { c.Parallel = 1 })

	f.relayed(f.publish("a@example.test", message, "relay", "b@remote.test"))
	f.relayed(f.publish("a@example.test", message, "other", "b@remote.test")) // the one slot is free
	f.relayed(f.publish("a@example.test", message, "relay", "b@remote.test"))

	if c, q, m := p.counts(); c != 1 || q != 0 || m != 2 {
		t.Fatalf("%d connections, %d QUIT, %d messages", c, q, m)
	}

	f.relayed(f.publish("a@example.test", message, "twin", "b@remote.test"))

	if c, _, _ := p.counts(); c != 2 {
		t.Errorf("%d connections for two routes", c)
	}

	eventuallyQuit(t, p, 2)

	// Now one whose peer closes behind the first message.
	closing := &closingPeer{peer: acceptAll()}
	g := newFixture(t)
	g.delivererCfg(map[string]Route{"relay": {NextHop: closing.listen(t), Reuse: reuse}}, func(c *Config) { c.Parallel = 1 })
	g.relayed(g.publish("a@example.test", message, "relay", "b@remote.test"))
	time.Sleep(100 * time.Millisecond)

	id := g.publish("a@example.test", message, "relay", "b@remote.test")
	if j := g.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].Attempts != 1 {
		t.Errorf("after a closed connection: %+v", j.Rcpts)
	}
}

// closingPeer cuts every connection shortly after its first message.
type closingPeer struct{ *peer }

func (p *closingPeer) listen(t *testing.T) string {
	back := p.peer.listen(t, "tcp", "127.0.0.1:0")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	p.final = all("250 2.0.0 queued")

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			b, err := net.Dial("tcp", back)
			if err != nil {
				return
			}

			_, _, before := p.counts()

			go func() { pipe(c, b) }()
			go func() { pipe(b, c) }()
			go func() {
				for {
					if _, _, n := p.counts(); n > before {
						time.Sleep(50 * time.Millisecond)

						_ = c.Close()
						_ = b.Close()

						return
					}

					time.Sleep(5 * time.Millisecond)
				}
			}()
		}
	}()

	return l.Addr().String()
}

func pipe(dst, src net.Conn) {
	buf := make([]byte, 4096)

	for {
		n, err := src.Read(buf)
		if n > 0 {
			_, _ = dst.Write(buf[:n])
		}

		if err != nil {
			return
		}
	}
}

// TestConnectionReuseMX: domains behind one exchanger share its connection,
// also when an equally preferred one comes first; a new generation does not.
func TestConnectionReuseMX(t *testing.T) {
	f := newFixture(t)
	one, two := acceptAll(), acceptAll()
	d := &mxDial{to: map[string]string{"198.51.100.1:25": one.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.2:25": two.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"a.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "one.mx", 10, "two.mx")},
			"b.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "two.mx", 10, "one.mx")},
		},
		addrs: map[string][]string{"one.mx": {"198.51.100.1"}, "two.mx": {"198.51.100.2"}},
	}

	var ids []queue.QueueID
	for _, dom := range []string{"a.test", "b.test", "a.test", "b.test"} {
		ids = append(ids, f.publish("a@example.test", message, "internet", "x@"+dom))
	}

	f.delivererCfg(map[string]Route{"internet": {MX: true, Reuse: config.ConnectionReuse{Enabled: true, MaxTransactions: 50}}}, func(c *Config) {
		c.Parallel, c.Dial = 1, d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5, Shuffle: func(int, func(int, int)) {}}
	})
	f.relayed(ids...)

	c1, _, _ := one.counts()
	c2, _, _ := two.counts()

	if c1+c2 != 1 {
		t.Errorf("%d and %d connections, want one in all", c1, c2)
	}
}

// TestLinkKey: every difference in what a connection was opened for gives
// another key, and a connection-stage script rules reuse out.
func TestLinkKey(t *testing.T) {
	a := &run{gen: 1}
	a.l.Route = "internet"
	base := target{host: "mx.test", addr: netip.MustParseAddr("198.51.100.1")}
	key := a.exchangerKey(Route{MX: true}, base)

	if a.exchangerKey(Route{MX: true}, target{host: "mx.test", addr: base.addr, pref: 20, mxStatus: "secure"}) != key {
		t.Error("the preference changes the key")
	}

	for name, t2 := range map[string]target{
		"host":    {host: "other.test", addr: base.addr},
		"address": {host: base.host, addr: netip.MustParseAddr("198.51.100.2")},
		"MTA-STS": {host: base.host, addr: base.addr, dane: danePolicy{pkix: true}},
		"encrypt": {host: base.host, addr: base.addr, dane: danePolicy{encrypt: true}},
		"TLSA":    {host: base.host, addr: base.addr, dane: danePolicy{encrypt: true, records: []dane.Record{{Usage: 3, Selector: 1, MatchingType: 1, Data: []byte{1}}}}},
	} {
		if a.exchangerKey(Route{MX: true}, t2) == key {
			t.Errorf("%s: same key", name)
		}
	}

	next := &run{gen: 2}
	next.l.Route = "internet"

	if next.exchangerKey(Route{MX: true}, base) == key || a.exchangerKey(Route{MX: true, DANEOnly: true}, base) == key {
		t.Error("generation or policy without effect")
	}

	on := Route{Reuse: config.ConnectionReuse{Enabled: true}}
	if !a.reuses(on) {
		t.Error("no reuse without scripts")
	}

	for stage, want := range map[string]bool{"outbound.connect": false, "outbound.greeting": false, "outbound.tls": false, "outbound.auth": false, "outbound.mail_from": true} {
		a.g.lua = &luaStages{calls: map[string][]luaapi.Binding{stage: {{}}}}
		if a.reuses(on) != want {
			t.Errorf("%s: reuse %v", stage, !want)
		}
	}
}

// TestStartInterval (M11.2): smtp.min_transaction_interval spaces the
// deliveries of a route over all slots; another route does not wait, and
// waiting is no attempt.
func TestStartInterval(t *testing.T) {
	const gap = 400 * time.Millisecond

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.Limits.Interval = map[string]time.Duration{"paced": gap}
	})

	arrivals := make(chan time.Time, 8)
	paced := acceptAll()
	paced.rcpt = func(string) string {
		arrivals <- time.Now()

		return "250 2.1.5 ok"
	}

	var ids []queue.QueueID
	for range 3 {
		ids = append(ids, f.publish("a@example.test", message, "paced", "b@remote.test"))
	}

	free := f.publish("a@example.test", message, "free", "b@remote.test")
	start := time.Now()

	f.delivererCfg(map[string]Route{"paced": {NextHop: paced.listen(t, "tcp", "127.0.0.1:0")}, "free": {NextHop: acceptAll().listen(t, "tcp", "127.0.0.1:0")}}, func(c *Config) { c.Parallel = 4 })
	f.relayed(free)

	if d := time.Since(start); d > gap {
		t.Errorf("the other route waited %v", d)
	}

	f.relayed(ids...)

	last := <-arrivals

	for range 2 {
		next := <-arrivals
		if d := next.Sub(last); d < gap-50*time.Millisecond {
			t.Errorf("only %v between two starts", d)
		}

		last = next
	}

	for _, id := range ids {
		if j, _ := f.st.Job(id); j.Rcpts[0].Attempts != 1 {
			t.Errorf("%d attempts", j.Rcpts[0].Attempts)
		}
	}
}

// TestTimeouts: smtp.timeouts reach the client and the attempt's end.
func TestTimeouts(t *testing.T) {
	f := newFixture(t)

	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = stalled.Close() }()

	id := f.publish("a@example.test", message, "relay", "b@remote.test")
	start := time.Now()

	f.delivererCfg(map[string]Route{"relay": {NextHop: stalled.Addr().String()}}, func(c *Config) {
		c.Timeouts = config.SMTPTimeouts{Greeting: config.Duration(300 * time.Millisecond)}
	})
	f.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].Attempts == 1 })

	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the greeting timeout took %v", d)
	}

	g, now := gen{}, time.Now()
	if !g.attemptEnd(now).IsZero() {
		t.Error("smtp.attempt without a value ends the attempt")
	}

	g.timeouts.Attempt = config.Duration(time.Minute)
	if !g.attemptEnd(now).Equal(now.Add(time.Minute)) {
		t.Error("smtp.attempt without effect")
	}
}

// TestAttemptLimit: smtp.attempt ends a delivery before its terminator and
// never cuts the wait for the final reply.
func TestAttemptLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		rcpt, final time.Duration
		state       queue.State
	}{
		"slow final reply": {0, 1200 * time.Millisecond, queue.StateRelayed},
		"slow RCPT":        {1200 * time.Millisecond, 0, queue.StateDeferred},
	} {
		f := newFixture(t)
		p := acceptAll()
		p.rcpt = func(string) string {
			time.Sleep(tc.rcpt)

			return "250 2.1.5 ok"
		}
		p.final = func([]string) []string {
			time.Sleep(tc.final)

			return []string{"250 2.0.0 queued"}
		}
		id := f.publish("a@example.test", message, "relay", "b@remote.test")

		f.delivererCfg(map[string]Route{"relay": {NextHop: p.listen(t, "tcp", "127.0.0.1:0")}}, func(c *Config) {
			c.Timeouts.Attempt = config.Duration(600 * time.Millisecond)
		})

		if j := f.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].Attempts == 1 }); j.Rcpts[0].State != tc.state {
			t.Errorf("%s: %+v", name, j.Rcpts)
		}
	}
}

// TestLinksBound: neither waiting nor ending connections exceed the bound,
// and a shutdown while idle times run out leaves none behind.
func TestLinksBound(t *testing.T) {
	p := newLinks(2)

	var open, most atomic.Int32

	for i := range 40 {
		if n := open.Add(1); n > most.Load() {
			most.Store(n)
		}

		l := &link{conn: &slowClose{open: &open}, key: linkKey{gen: uint64(i)}}
		if i%2 == 0 {
			p.put(l, time.Duration(i%5)*time.Millisecond)
		} else {
			p.quit(l)
		}
	}

	// Many slots return connections at once.
	var wg sync.WaitGroup

	for i := range 20 {
		wg.Go(func() {
			open.Add(1)
			p.put(&link{conn: &slowClose{open: &open}, key: linkKey{gen: uint64(100 + i)}}, time.Minute)
		})
	}

	wg.Wait()

	if n := len(p.free); n > 2 {
		t.Errorf("%d connections wait", n)
	}

	p.shut()

	if open.Load() != 0 || most.Load() > 6 {
		t.Errorf("%d connections left, %d at once", open.Load(), most.Load())
	}
}

type slowClose struct {
	net.Conn

	open *atomic.Int32
}

func (c *slowClose) Close() error {
	time.Sleep(3 * time.Millisecond)
	c.open.Add(-1)

	return nil
}

// TestLinksResize (M16.3): fewer allowed connections end the longest waiting ones,
// more leave room for others.
func TestLinksResize(t *testing.T) {
	p := newLinks(3)

	var open atomic.Int32

	put := func(from, to uint64) {
		for i := from; i < to; i++ {
			open.Add(1)
			p.put(&link{conn: &slowClose{open: &open}, key: linkKey{gen: i}}, time.Minute)
		}
	}

	put(0, 3)
	p.resize(1)

	if len(p.free) != 1 || p.free[0].key.gen != 2 {
		t.Errorf("%d wait after fewer were allowed", len(p.free))
	}

	p.resize(4)
	put(10, 15)

	if len(p.free) != 4 {
		t.Errorf("%d wait after more were allowed", len(p.free))
	}

	p.shut()

	if n := open.Load(); n != 0 {
		t.Errorf("%d connections left", n)
	}
}
