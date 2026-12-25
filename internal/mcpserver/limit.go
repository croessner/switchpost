//go:build unix

package mcpserver

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// gate bounds the requests in work, all together and per holder: a person, or a
// client address before the person is known.
type gate struct {
	slots chan struct{}
	wait  time.Duration
	limit int

	mu     sync.Mutex
	shares map[string]*share
}

// share are the places of one holder; users counts who holds or awaits one.
type share struct {
	slots chan struct{}
	users int
}

func newGate(all, perHolder int, wait time.Duration) *gate {
	return &gate{slots: make(chan struct{}, max(all, 1)), limit: max(perHolder, 1), wait: wait, shares: map[string]*share{}}
}

// acquire takes a slot for holder and returns its release. It refuses after the
// wait when the holder uses its whole share or every slot is taken.
func (g *gate) acquire(ctx context.Context, holder string) (func(), bool) {
	own := g.join(holder)

	timer := time.NewTimer(g.wait)
	defer timer.Stop()

	taken := 0

	for _, slots := range []chan struct{}{own.slots, g.slots} {
		select {
		case slots <- struct{}{}:
			taken++

			continue
		case <-timer.C:
		case <-ctx.Done():
		}

		if taken > 0 {
			<-own.slots
		}

		g.leave(holder)

		return nil, false
	}

	return sync.OnceFunc(func() {
		<-g.slots
		<-own.slots
		g.leave(holder)
	}), true
}

func (g *gate) join(holder string) *share {
	g.mu.Lock()
	defer g.mu.Unlock()

	own := g.shares[holder]
	if own == nil {
		own = &share{slots: make(chan struct{}, g.limit)}
		g.shares[holder] = own
	}

	own.users++

	return own
}

func (g *gate) leave(holder string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if own := g.shares[holder]; own.users > 1 {
		own.users--
	} else {
		delete(g.shares, holder)
	}
}

const (
	failureWindow = time.Minute
	// maxTracked bounds the failure table. A table full of live windows
	// tracks no further client rather than refuse it, so that a flood of
	// addresses never locks out valid tokens.
	maxTracked = 10000
	// ipv6Client is the prefix one IPv6 client counts under.
	ipv6Client = 64
)

// failures bounds the invalid tokens of a client address in fixed windows.
type failures struct {
	limit int
	now   func() time.Time

	mu      sync.Mutex
	clients map[netip.Prefix]*window
}

type window struct {
	start time.Time
	count int
}

func newFailures(limit int, now func() time.Time) *failures {
	return &failures{limit: limit, now: now, clients: map[netip.Prefix]*window{}}
}

func clientKey(a netip.Addr) netip.Prefix {
	bits := a.BitLen()
	if a.Is6() {
		bits = ipv6Client
	}

	p, _ := a.Prefix(bits)

	return p
}

// blocked reports whether the client used up its failures.
func (f *failures) blocked(client netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	w := f.clients[clientKey(client)]

	return w != nil && f.now().Sub(w.start) < failureWindow && w.count >= f.limit
}

// add counts one failure of the client.
func (f *failures) add(client netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()

	now, key := f.now(), clientKey(client)

	w := f.clients[key]
	if w != nil && now.Sub(w.start) < failureWindow {
		w.count++

		return
	}

	if w == nil && len(f.clients) >= maxTracked {
		for k, old := range f.clients {
			if now.Sub(old.start) >= failureWindow {
				delete(f.clients, k)
			}
		}

		if len(f.clients) >= maxTracked {
			return
		}
	}

	f.clients[key] = &window{start: now, count: 1}
}
