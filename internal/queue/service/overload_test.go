package service

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestOverloadStates (M15.1): each threshold closes admission a step, and only
// an occupancy below the release threshold opens it again.
func TestOverloadStates(t *testing.T) {
	o := Overload{Throttle: 60, Refuse: 90, Release: 40}

	for _, tc := range []struct {
		o       Overload
		percent []int64
		want    []Admission
	}{
		{o, []int64{0, 59, 60, 89, 90, 100, 89, 60, 40, 39, 59}, []Admission{0, 0, 1, 1, 2, 2, 2, 2, 2, 0, 0}},
		{o, []int64{70, 45, 39}, []Admission{1, 1, 0}},
		{Overload{Refuse: 90, Release: 40}, []int64{70, 90, 70, 10}, []Admission{0, 2, 2, 0}},
		{Overload{Throttle: 60, Release: 40}, []int64{100, 41, 39}, []Admission{1, 1, 0}},
		{Overload{Release: 40}, []int64{100}, []Admission{0}},
	} {
		now := AdmissionOpen

		for i, p := range tc.percent {
			if now = tc.o.next(now, p); now != tc.want[i] {
				t.Errorf("%+v step %d at %d %%: %v, want %v", tc.o, i, p, now, tc.want[i])
			}
		}
	}

	// Switched off by a reload, a step ends at once.
	if now := (Overload{Throttle: 80, Release: 70}).next(AdmissionRefused, 75); now != AdmissionThrottled {
		t.Errorf("refusing after refuse_percent went: %v", now)
	}

	if now := (Overload{Refuse: 95, Release: 70}).next(AdmissionThrottled, 85); now != AdmissionOpen {
		t.Errorf("throttling after throttle_percent went: %v", now)
	}

	limits := Overload{MaxMessages: 10, MaxBytes: 1000}
	if p := limits.percent(queue.Occupancy{Messages: 5, Bytes: 990}); p != 99 {
		t.Errorf("the fuller limit: %d", p)
	}

	if p := (Overload{}).percent(queue.Occupancy{Messages: 5, Bytes: 990}); p != 0 {
		t.Errorf("without limits: %d", p)
	}
}

// loadStore reports the occupancy a test sets.
type loadStore struct {
	queue.Store

	messages atomic.Int64
}

func (s *loadStore) Occupancy(context.Context) (queue.Occupancy, error) {
	return queue.Occupancy{Messages: s.messages.Load()}, nil
}

// TestOverloadAdmission: a throttled queue asks receive to slow down, a refusing
// one takes reports only, and it says so once per change.
func TestOverloadAdmission(t *testing.T) {
	load := &loadStore{}
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store {
		load.Store = s

		return load
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	// The service watches the load on its own, too.
	var (
		mu      sync.Mutex
		changes []string
	)

	live := *f.svc.live()
	live.Overload = Overload{Throttle: 50, Refuse: 80, Release: 30, Delay: time.Second, MaxMessages: 100, OnChange: func(a Admission, _ int64) {
		mu.Lock()
		defer mu.Unlock()

		changes = append(changes, a.String())
	}}
	f.svc.Reload(live)

	ask := func(messages int64, report bool) (time.Duration, string) {
		load.messages.Store(messages)

		f.svc.watchLoad()

		var p queuewire.Prepared

		_, code := in.call(queuewire.OpPrepare, queuewire.Prepare{Acceptance: queuewire.NewID(), Deadline: start.Add(time.Hour), Report: report}, &p)

		return p.Throttle, code
	}

	for i, tc := range []struct {
		messages int64
		report   bool
		wait     time.Duration
		code     string
	}{{10, false, 0, ""}, {50, false, time.Second, ""}, {80, false, 0, queuewire.CodeFull}, {80, true, 0, ""}, {40, false, 0, queuewire.CodeFull}, {29, false, 0, ""}} {
		if d, code := ask(tc.messages, tc.report); d != tc.wait || code != tc.code {
			t.Errorf("step %d: wait %v, code %q", i, d, code)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if len(changes) != 3 || changes[0] != "throttled" || changes[1] != "refused" || changes[2] != "open" {
		t.Errorf("changes %v", changes)
	}
}
