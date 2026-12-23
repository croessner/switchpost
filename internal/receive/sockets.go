package receive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// gate counts what may run at once; a reload may change its size (M16.3). One that
// shrinks lets what runs go on and admits nothing until enough has ended.
type gate struct {
	mu        sync.Mutex
	used, max int64
}

func newGate(n int64) *gate { return &gate{max: max(n, 1)} }

func (g *gate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.used >= g.max {
		return false
	}

	g.used++

	return true
}

func (g *gate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.used--
}

func (g *gate) resize(n int64) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.max = max(n, 1)
}

// listener is what a socket serves.
type listener struct {
	name string
	cfg  config.Listener
}

// socket is one bound address. A reload may give it to another listener, so one
// that is only renamed keeps its port open.
type socket struct {
	l     net.Listener
	slots *gate

	mu  sync.Mutex
	cur listener
}

func (s *socket) assign(name string, lc config.Listener, limit int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if lc.MaxConnections > 0 {
		limit = lc.MaxConnections
	}

	s.slots.resize(limit)
	s.cur = listener{name: name, cfg: lc}
}

func (s *socket) listener() *listener {
	s.mu.Lock()
	defer s.mu.Unlock()

	l := s.cur

	return &l
}

// address is where a listener is bound. The port 0 of a test stands for another
// port at each listener.
type address struct {
	host string
	port int64
	test string
}

// sockets are the open sockets of the role. Only its start and its control, one
// change at a time, touch them.
type sockets map[address]*socket

// plan is a set of sockets for a configuration, of which fresh were bound for it.
type plan struct {
	all   sockets
	fresh []*socket
}

// drop closes what the plan bound.
func (p plan) drop() {
	for _, s := range p.fresh {
		_ = s.l.Close()
	}
}

// bind binds every address of ic that is not open yet. On a failure nothing new
// stays bound.
func (open sockets) bind(o RoleOptions, ic config.Instance) (plan, error) {
	p := plan{all: sockets{}}

	for _, name := range sortedNames(ic.Listeners) {
		lc := ic.Listeners[name]

		for _, a := range lc.Addresses {
			at := address{host: a, port: lc.Port}
			if lc.Port == 0 {
				at.test = name
			}

			if p.all[at] != nil {
				p.drop()

				return plan{}, fmt.Errorf("listener %s: another listener has %s port %d", name, a, lc.Port)
			}

			if s := open[at]; s != nil {
				p.all[at] = s

				continue
			}

			l, err := o.Listen(listenNetwork(a), net.JoinHostPort(a, strconv.FormatInt(lc.Port, 10)))
			if err != nil {
				p.drop()

				return plan{}, fmt.Errorf("listener %s: %w", name, err)
			}

			if o.Bound != nil {
				o.Bound(name, l.Addr())
			}

			s := &socket{l: l, slots: newGate(1)}
			p.all[at] = s
			p.fresh = append(p.fresh, s)
		}
	}

	return p, nil
}

// use gives each socket its listener of ic and closes the ones no listener has any
// more. Their sessions go on.
func (r *role) use(p plan, ic config.Instance) {
	for _, name := range sortedNames(ic.Listeners) {
		lc := ic.Listeners[name]

		for _, a := range lc.Addresses {
			at := address{host: a, port: lc.Port}
			if lc.Port == 0 {
				at.test = name
			}

			p.all[at].assign(name, lc, ic.MaxConnections)
		}
	}

	for at, s := range r.open {
		if p.all[at] != s {
			_ = s.l.Close()
		}
	}

	r.instance.resize(ic.MaxConnections)
	r.handshakes.resize(ic.MaxHandshakes)
	r.open = p.all
}

// accept admits connections within the listener and instance limits; one over a
// limit gets 421 and is closed.
func (r *role) accept(ctx context.Context, s *socket, wg *sync.WaitGroup) {
	for {
		c, err := s.l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}

			r.o.Log.Warn("accept failed", "listener", s.listener().name, "error", err)
			time.Sleep(100 * time.Millisecond)

			continue
		}

		l := s.listener()

		if !s.slots.enter() {
			r.refuse(l, c)

			continue
		}

		if !r.instance.enter() {
			s.slots.leave()

			r.refuse(l, c)

			continue
		}

		wg.Go(func() {
			defer func() { r.instance.leave(); s.slots.leave() }()
			defer c.Close()

			r.serve(ctx, l, c)
		})
	}
}

// moved reports that a reload took the session's listener away or gave it another
// protocol, security or client identity: the session was admitted for what it was,
// so its next transaction starts on a new connection.
func (s *session) moved(ic config.Instance) bool {
	n, ok := ic.Listeners[s.listener]
	o := s.admitted

	return !ok || n.Protocol != o.Protocol || n.TLSMode != o.TLSMode || n.Prepared != o.Prepared || n.MilterService != o.MilterService ||
		!reflect.DeepEqual(n.ProxyProtocol, o.ProxyProtocol) || !reflect.DeepEqual(n.RedirectAccounts, o.RedirectAccounts)
}
