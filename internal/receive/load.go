package receive

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// queueLoad is what the queue last said about its room (M15.1; ARCHITECTURE
// "Delivery slots and overload control"). New transactions wait or are refused
// at MAIL, before any work for them, for as long as that word is fresh; the next
// one then asks again, by going on to DATA.
type queueLoad struct {
	throttle atomic.Int64 // time.Duration
	until    atomic.Int64 // UnixNano: throttle holds
	full     atomic.Int64 // UnixNano: refused
}

const (
	throttleFresh = 10 * time.Second
	fullFresh     = 2 * time.Second
)

// ready notes the queue's answer to an accepted message.
func (l *queueLoad) ready(throttle time.Duration, now time.Time) {
	if l == nil {
		return
	}

	l.full.Store(0)
	l.throttle.Store(int64(throttle))
	l.until.Store(now.Add(throttleFresh).UnixNano())
}

// refused notes a queue or staging area without room.
func (l *queueLoad) refused(now time.Time) {
	if l != nil {
		l.full.Store(now.Add(fullFresh).UnixNano())
	}
}

// admit lets a new transaction go on, after the wait a throttled queue asks for.
func (l *queueLoad) admit(ctx context.Context, now time.Time) smtp.Reply {
	if l == nil {
		return smtp.Reply{}
	}

	// When the refusal has aged, one transaction finds out; the others wait for
	// what it learns, or for the next one's turn.
	if full := l.full.Load(); full != 0 && (now.UnixNano() < full || !l.full.CompareAndSwap(full, now.Add(fullFresh).UnixNano())) {
		return replyStorageFull
	}

	d := time.Duration(l.throttle.Load())
	if d <= 0 || now.UnixNano() >= l.until.Load() {
		return smtp.Reply{}
	}

	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return replyUnavailable
	case <-t.C:
		return smtp.Reply{}
	}
}
