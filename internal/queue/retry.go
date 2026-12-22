package queue

import (
	"errors"
	"math/rand/v2"
	"time"
)

// ErrPolicy reports a retry policy that would replay immediately or never
// expire.
var ErrPolicy = errors.New("queue: invalid retry policy")

// RetryPolicy is the retry configuration of an instance (queue.retry).
type RetryPolicy struct {
	InitialInterval time.Duration
	MaxInterval     time.Duration
	JitterPercent   int64
	MaxAttempts     int64
	MaxAge          time.Duration
}

// Validate refuses a policy without a positive initial interval, a maximum
// below it, jitter outside 0-100 % or a non-positive lifetime. MaxAttempts
// zero means no attempt limit.
func (p RetryPolicy) Validate() error {
	if p.InitialInterval <= 0 || p.MaxInterval < p.InitialInterval || p.JitterPercent < 0 || p.JitterPercent > 100 || p.MaxAge <= 0 || p.MaxAttempts < 0 {
		return ErrPolicy
	}

	return nil
}

// Base returns the base interval after the given number of consecutive
// temporary failures (1 for the first): the initial interval doubled per
// further failure, saturating at the maximum (ARCHITECTURE §5 "Fixed
// algorithm").
func (p RetryPolicy) Base(failures int64) time.Duration {
	base := p.InitialInterval
	for i := int64(1); i < failures && base < p.MaxInterval; i++ {
		if base > p.MaxInterval/2 {
			base = p.MaxInterval

			break
		}

		base *= 2
	}

	return min(base, p.MaxInterval)
}

// Delay returns the scheduled delay: the base interval plus a random share
// of up to JitterPercent percent of it, never below the base and never above
// MaxInterval. rnd returns a value in [0, 1); nil means no jitter.
func (p RetryPolicy) Delay(failures int64, rnd func() float64) (delay, base time.Duration) {
	base = p.Base(failures)
	delay = base

	if rnd != nil && p.JitterPercent > 0 {
		j := time.Duration(float64(base) * float64(p.JitterPercent) / 100 * rnd())
		delay = base + j
	}

	return min(max(delay, base), p.MaxInterval), base
}

// RetryProfile is a named, wider spacing of attempts
// (queue.retry_profiles).
type RetryProfile struct {
	InitialInterval, MaxInterval time.Duration
	JitterPercent                int64
}

// Spacing is the profile that applies to a deferral: none without a real
// attempt or with a known next time.
func (r Result) Spacing() *RetryProfile {
	if r.Outcome != OutcomeDeferred || !r.NotBefore.IsZero() || NoAttempt(r.Reason) {
		return nil
	}

	return r.Profile
}

// Advised is Delay under an accepted profile: the later of the policy's
// own delay and the profile's, for the same jitter draw, so a profile
// never shortens one.
func (p RetryPolicy) Advised(prof *RetryProfile, failures int64, rnd func() float64) (delay, base time.Duration) {
	if prof == nil {
		return p.Delay(failures, rnd)
	}

	if rnd != nil {
		draw := rnd()
		rnd = func() float64 { return draw }
	}

	delay, base = p.Delay(failures, rnd)
	wide, wideBase := RetryPolicy{InitialInterval: prof.InitialInterval, MaxInterval: prof.MaxInterval, JitterPercent: prof.JitterPercent}.Delay(failures, rnd)

	return max(delay, wide), max(base, wideBase)
}

// DefaultRand is the jitter source of production stores.
func DefaultRand() float64 { return rand.Float64() } //nolint:gosec // jitter, not security

// Termination reasons end a recipient after temporary failures; the
// last reply stays in its code fields (docs/status.md, M3.5 WP-6a).
const (
	ReasonExpired  = "expired"
	ReasonAttempts = "attempts.exhausted"
	// ReasonUncertain ends a possible handoff that was never confirmed:
	// the message may have been delivered.
	ReasonUncertain = "handoff.uncertain"
)

// Termination is the local reason that ends a recipient whose temporary
// failure leaves its lifetime passed or its attempt cap reached, the
// lifetime first; empty while it may be retried.
func Termination(expired, capped bool) string {
	switch {
	case expired:
		return ReasonExpired
	case capped:
		return ReasonAttempts
	}

	return ""
}
