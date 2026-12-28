// Package gate bounds the work a server does at once, all together and for each
// holder, so that nobody takes every place.
package gate

import (
	"context"
	"sync"
	"time"
)

// Gate bounds the requests in work, all together and per holder: a person, or a
// client address before the person is known.
type Gate struct {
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

// New returns a gate with all places, at most perHolder for one holder.
func New(all, perHolder int, wait time.Duration) *Gate {
	return &Gate{slots: make(chan struct{}, max(all, 1)), limit: max(perHolder, 1), wait: wait, shares: map[string]*share{}}
}

// Acquire takes a slot for holder and returns its release. It refuses after the
// wait when the holder uses its whole share or every slot is taken.
func (g *Gate) Acquire(ctx context.Context, holder string) (func(), bool) {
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

func (g *Gate) join(holder string) *share {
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

func (g *Gate) leave(holder string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if own := g.shares[holder]; own.users > 1 {
		own.users--
	} else {
		delete(g.shares, holder)
	}
}
