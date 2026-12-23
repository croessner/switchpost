package receive

import (
	"context"
	"testing"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// TestQueueLoad (M15.1): what the queue said holds for the next transactions for
// a while, then one of them asks again; a session that ends does not wait on.
func TestQueueLoad(t *testing.T) {
	var (
		l   queueLoad
		now = time.Now()
	)

	admit := func(at time.Time) (smtp.Reply, time.Duration) {
		start := time.Now()

		return l.admit(t.Context(), at), time.Since(start)
	}

	if rp, d := admit(now); rp.Code != 0 || d > 20*time.Millisecond {
		t.Errorf("unknown load: %v after %v", rp, d)
	}

	l.ready(50*time.Millisecond, now)

	if rp, d := admit(now); rp.Code != 0 || d < 50*time.Millisecond {
		t.Errorf("throttled: %v after %v", rp, d)
	}

	if _, d := admit(now.Add(throttleFresh)); d > 20*time.Millisecond {
		t.Errorf("throttled by an old word for %v", d)
	}

	l.refused(now)

	if rp, d := admit(now); rp.Code != 452 || d > 20*time.Millisecond {
		t.Errorf("full: %v after %v", rp, d)
	}

	if rp, _ := admit(now.Add(fullFresh)); rp.Code != 0 {
		t.Errorf("nobody asks again: %v", rp)
	}

	if rp, _ := admit(now.Add(fullFresh + time.Second)); rp.Code != 452 {
		t.Errorf("a second one asks beside the first: %v", rp)
	}

	if rp, _ := admit(now.Add(2 * fullFresh)); rp.Code != 0 {
		t.Errorf("nobody asks after one that never got to it: %v", rp)
	}

	l.ready(time.Hour, now)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if rp := l.admit(ctx, now); rp.Code != 451 {
		t.Errorf("ended while waiting: %v", rp)
	}

	if rp := (*queueLoad)(nil).admit(t.Context(), now); rp.Code != 0 {
		t.Errorf("no gate: %v", rp)
	}
}
