package deliver

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// setTimeouts applies smtp.timeouts; an unset one keeps the client's
// default.
func (g gen) setTimeouts(cc *smtp.ClientConfig) {
	t := g.timeouts
	cc.GreetingTimeout, cc.HelloTimeout, cc.TLSTimeout, cc.AuthTimeout = t.Greeting.Std(), t.EHLO.Std(), t.TLSHandshake.Std(), t.Auth.Std()
	cc.MailTimeout, cc.RcptTimeout, cc.DataStartTimeout, cc.DataBlockTimeout = t.Mail.Std(), t.Rcpt.Std(), t.DataStart.Std(), t.DataBlock.Std()
	cc.DataFinalTimeout, cc.ResetTimeout, cc.QuitTimeout = t.DataFinal.Std(), t.Reset.Std(), t.Quit.Std()

	if cc.LMTP {
		cc.DataFinalTimeout = t.LMTPFinal.Std()
	}
}

// attemptEnd is the end of an attempt that starts now: smtp.attempt after
// it, at the latest when the lease must be reported.
func (g gen) attemptEnd(lease time.Time) time.Time {
	if d := g.timeouts.Attempt.Std(); d > 0 && time.Now().Add(d).Before(lease) {
		return time.Now().Add(d)
	}

	return lease
}

// link is an outbound connection with its session, nil before the first
// transaction.
type link struct {
	conn net.Conn
	sess *smtp.Session
	auth bool // the session logged in to the next hop
	key  linkKey
	idle *time.Timer // ends a waiting link
}

// linkKey is what a link was opened for. Another delivery takes the link
// only when all of it is the same: within one generation the route stands
// for the source binding, the EHLO name, the TLS profile and the login; an
// exchanger's name, address and domain policy add to it (ARCHITECTURE
// "Reusing outbound SMTP connections").
type linkKey struct {
	gen                      uint64
	route, host, addr, trust string
}

func (a *run) hopKey(route Route) linkKey {
	return linkKey{gen: a.gen, route: a.l.Route, addr: route.NextHop}
}

func (a *run) exchangerKey(route Route, t target) linkKey {
	k := linkKey{gen: a.gen, route: a.l.Route, host: t.host, addr: t.addr.String()}
	// Two domains share a link only under equal DANE and MTA-STS demands.
	k.trust = fmt.Sprintf("%v %t %t %q %v", route.DANEOnly, t.dane.encrypt, t.dane.pkix, t.dane.names, t.dane.records)

	return k
}

// links keeps connections between transactions and ends them with QUIT
// apart from the delivery slots. At most max wait; one more ends the one
// that waited longest.
type links struct {
	max int

	mu   sync.Mutex
	free []*link // the longest waiting one first
	down bool
	wg   sync.WaitGroup
}

func newLinks(n int) *links { return &links{max: max(n, 1)} }

// put lets l wait up to idle for a delivery with its key.
func (p *links) put(l *link, idle time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.down {
		p.quit(l)

		return
	}

	l.idle = time.AfterFunc(idle, func() {
		if p.remove(l) {
			p.quit(l)
		}
	})
	p.free = append(p.free, l)

	if len(p.free) > p.max {
		old := p.free[0]
		p.free = p.free[1:]

		old.idle.Stop()
		p.quit(old)
	}
}

func (p *links) remove(l *link) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	i := slices.Index(p.free, l)
	if i < 0 {
		return false
	}

	p.free = slices.Delete(p.free, i, i+1)

	return true
}

// take returns the waiting link with key k used last, nil without one.
func (p *links) take(k linkKey) *link {
	p.mu.Lock()
	defer p.mu.Unlock()

	for i, l := range slices.Backward(p.free) {
		if l.key == k {
			p.free = slices.Delete(p.free, i, i+1)

			l.idle.Stop()

			return l
		}
	}

	return nil
}

func (p *links) has(k linkKey) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.ContainsFunc(p.free, func(l *link) bool { return l.key == k })
}

// quit ends l without holding up the caller: its messages are decided, so a
// missing reply to QUIT changes nothing.
func (p *links) quit(l *link) {
	p.wg.Go(func() {
		defer func() { _ = l.conn.Close() }()

		if l.sess != nil {
			l.sess.Quit(context.Background())
		}
	})
}

// shut ends the waiting links and waits for every QUIT, each within its own
// timeout.
func (p *links) shut() {
	p.mu.Lock()
	p.down = true

	for _, l := range p.free {
		l.idle.Stop()
		p.quit(l)
	}

	p.free = nil
	p.mu.Unlock()
	p.wg.Wait()
}

// hand holds the link of one slot between two leases when the route allows
// no idle time: only the slot's next lease can take it.
type hand struct {
	links *links
	link  *link
}

func (h *hand) release() { h.expire(h.link) }

// expire ends l if the slot still holds it.
func (h *hand) expire(l *link) {
	if l != nil && h.link == l {
		h.link = nil
		h.links.quit(l)
	}
}

func (h *hand) has(k linkKey) bool { return h.link != nil && h.link.key == k || h.links.has(k) }

// take gives a link with key k to a delivery, as one of its own.
func (h *hand) take(k linkKey) *link {
	l := h.link
	if l != nil && l.key == k {
		h.link = nil
	} else if l = h.links.take(k); l == nil {
		return nil
	}

	return &link{conn: l.conn, sess: l.sess, auth: l.auth, key: l.key}
}

// reuses reports whether the route's connections may carry several
// transactions. A script that judges connections, greetings, TLS or the
// login sees each delivery's own.
func (a *run) reuses(route Route) bool {
	return route.Reuse.Enabled && !slices.ContainsFunc([]string{"outbound.connect", "outbound.greeting", "outbound.tls", "outbound.auth"}, a.g.lua.has)
}

// connect takes an open link for k or dials a new one. A waiting link that
// its peer ended meanwhile counts for nothing: no command of the message
// was sent on it.
func (a *run) connect(ctx context.Context, k linkKey, dial func(context.Context) (net.Conn, error)) (*link, error) {
	for l := a.hand.take(k); l != nil; l = a.hand.take(k) {
		stop := context.AfterFunc(ctx, func() { _ = l.conn.Close() })
		err := l.sess.Reset(ctx)

		if stop() && err == nil {
			return l, nil
		}

		_ = l.conn.Close()
	}

	// The attempt goes elsewhere: the slot's link is of no more use.
	a.hand.release()

	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}

	return &link{conn: c, key: k}, nil
}

// finish keeps lk after a transaction for the next one or ends it; open is
// false once the attempt's end closed the connection.
func (a *run) finish(route Route, lk *link, open bool) {
	switch {
	case !open || lk.sess == nil:
		_ = lk.conn.Close()
	case !a.reuses(route) || !lk.sess.Reusable() || int64(lk.sess.Mails()) >= route.Reuse.MaxTransactions:
		a.s.links.quit(lk)
	case route.Reuse.IdleTimeout > 0:
		a.s.links.put(lk, route.Reuse.IdleTimeout.Std())
	default:
		a.hand.release()
		a.hand.link = lk
	}
}

// preferOpen moves an exchanger with an open link to the front of the
// equally preferred ones: their order is free (RFC 5321 §5.1).
func (a *run) preferOpen(route Route, targets []target) []target {
	if !a.reuses(route) {
		return targets
	}

	for i, t := range targets {
		if t.pref != targets[0].pref {
			break
		}

		if a.hand.has(a.exchangerKey(route, t)) {
			out := slices.Clone(targets)

			return slices.Insert(slices.Delete(out, i, i+1), 0, t)
		}
	}

	return targets
}
