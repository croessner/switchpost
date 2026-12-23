package service

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// Overload control (M15.1; ARCHITECTURE "Delivery slots and overload control"):
// the fuller of the store's messages and bytes decides, in percent of their
// limits. From Throttle on receive slows new transactions down, from Refuse on
// the queue takes none, and either ends only below Release. Reports and alerts
// always pass: they are what empties a queue full of failures.
type Overload struct {
	Throttle, Refuse, Release int64
	// Delay is how long a throttled transaction waits.
	Delay time.Duration
	// MaxMessages and MaxBytes are the store's limits.
	MaxMessages, MaxBytes int64
	// OnChange learns of a new state with the occupancy that caused it.
	OnChange func(state Admission, percent int64)
}

// Admission is what new transactions meet.
type Admission int32

// The admission states, in their order.
const (
	AdmissionOpen Admission = iota
	AdmissionThrottled
	AdmissionRefused
)

func (a Admission) String() string { return [...]string{"open", "throttled", "refused"}[a] }

// percent is the occupancy of the fuller limit; a limit of 0 is none.
func (o Overload) percent(u queue.Occupancy) int64 {
	share := func(n, limit int64) int64 {
		if limit <= 0 {
			return 0
		}

		return int64(float64(n) * 100 / float64(limit))
	}

	return max(share(u.Messages, o.MaxMessages), share(u.Bytes, o.MaxBytes))
}

// next is the state that follows now at an occupancy.
func (o Overload) next(now Admission, percent int64) Admission {
	// A reload may have switched off the step it is in.
	if now == AdmissionRefused && o.Refuse <= 0 {
		now = AdmissionThrottled
	}

	if now == AdmissionThrottled && o.Throttle <= 0 {
		now = AdmissionOpen
	}

	switch {
	case o.Refuse > 0 && percent >= o.Refuse:
		return AdmissionRefused
	case percent < o.Release || o.Refuse <= 0 && o.Throttle <= 0:
		return AdmissionOpen
	case o.Throttle > 0 && percent >= o.Throttle:
		return max(now, AdmissionThrottled)
	}

	return now
}

// watchLoad moves the admission state, once per maintenance tick.
func (s *Service) watchLoad() {
	o := s.live().Overload

	ctx, cancel := s.decide()
	defer cancel()

	u, err := s.cfg.Store.Occupancy(ctx)
	if err != nil {
		s.failed(err)

		return
	}

	p := o.percent(u)
	now := Admission(s.admission.Load())

	if next := o.next(now, p); next != now {
		s.admission.Store(int32(next))

		if o.OnChange != nil {
			o.OnChange(next, p)
		}
	}
}

// throttle is how long a new transaction waits in the present state.
func (s *Service) throttle() time.Duration {
	if Admission(s.admission.Load()) == AdmissionThrottled {
		return s.live().Overload.Delay
	}

	return 0
}
