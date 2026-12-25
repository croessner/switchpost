//go:build unix

package mcpserver

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// gate bounds the requests in work, all together and per person.
type gate struct {
	slots chan struct{}
	wait  time.Duration
	limit int

	mu        sync.Mutex
	perPerson map[string]int
}

func newGate(all, perPerson int, wait time.Duration) *gate {
	return &gate{slots: make(chan struct{}, max(all, 1)), limit: max(perPerson, 1), wait: wait, perPerson: map[string]int{}}
}

// acquire takes a slot for person and returns its release. It refuses at once
// when the person holds its share, and after the wait when every slot is
// taken.
func (g *gate) acquire(ctx context.Context, person string) (func(), bool) {
	g.mu.Lock()
	if g.perPerson[person] >= g.limit {
		g.mu.Unlock()

		return nil, false
	}

	g.perPerson[person]++
	g.mu.Unlock()

	timer := time.NewTimer(g.wait)
	defer timer.Stop()

	select {
	case g.slots <- struct{}{}:
		return sync.OnceFunc(func() {
			<-g.slots
			g.leave(person)
		}), true
	case <-timer.C:
	case <-ctx.Done():
	}

	g.leave(person)

	return nil, false
}

func (g *gate) leave(person string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.perPerson[person]--; g.perPerson[person] <= 0 {
		delete(g.perPerson, person)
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
