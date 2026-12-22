package queue

import (
	"slices"
	"time"
)

// QuotaHorizon is the longest admission window; older charges never
// count again and are dropped.
const QuotaHorizon = 744 * time.Hour

// Quota key types (ARCHITECTURE "Key and counting").
const (
	QuotaAccount  = "authenticated_account"
	QuotaClientIP = "client_ip"
	// QuotaService counts what a source service hands over, over SMTP and
	// gRPC together (routing.per_service, M8.1).
	QuotaService = "service"
)

// QuotaProfile is an admission quota of an instance: what accepted
// messages contribute per key value within each sliding window. All
// limits apply together; a zero limit is not checked.
type QuotaProfile struct {
	Key    string
	Limits []QuotaLimit
}

// QuotaLimit bounds one window.
type QuotaLimit struct {
	Window   time.Duration
	Messages int64
	Accepted int64
	Final    int64
	Bytes    int64
}

// Charge is the contribution of one publication to one key value.
type Charge struct {
	// Key is the counter: "account <id>", "ip <address>" or
	// "service <id>".
	Key      string `json:"k"`
	Messages int64  `json:"m"`
	Accepted int64  `json:"a"`
	Final    int64  `json:"f"`
	Bytes    int64  `json:"o,omitempty"`
	// Bucket is how close in time charges of the key merge into one
	// event: a thousandth of the profile's shortest window, at least a
	// millisecond. It travels with the charge, so a
	// replay merges as the release did.
	Bucket time.Duration `json:"b,omitempty"`
}

// MinBucket is the finest merge interval of charges.
const MinBucket = time.Millisecond

// bucketOf is a thousandth of p's shortest window, at least MinBucket.
func bucketOf(p QuotaProfile) time.Duration {
	b := time.Duration(0)

	for _, l := range p.Limits {
		if w := l.Window / 1000; b == 0 || w < b {
			b = w
		}
	}

	return max(b, MinBucket)
}

// Usage is what a key's charges add up to within one window.
type Usage struct {
	Messages, Accepted, Final, Bytes int64
}

// Charges is the contribution of env to each active profile: one message,
// the accepted RCPT commands it carries (the distinct received origins of
// its visible recipients) and its visible final recipients. Automatic
// copies are not the submitter's. A message a service hands over charges the
// service's quota alone: its submission was charged where it was accepted.
// A profile whose key the envelope lacks
// charges nothing.
func Charges(profiles []QuotaProfile, env Envelope) []Charge {
	accepted, final := counted(env)

	var out []Charge

	for _, p := range profiles {
		key, size := "", int64(0)

		switch {
		case p.Key == QuotaService && env.Service != "":
			key, size = "service "+env.Service, env.ServiceBytes
		case env.Service != "":
		case p.Key == QuotaAccount && env.Account != "":
			key = "account " + env.Account
		case p.Key == QuotaClientIP && env.Client != "":
			key = "ip " + env.Client
		}

		if key != "" && !slices.ContainsFunc(out, func(c Charge) bool { return c.Key == key }) {
			out = append(out, Charge{Key: key, Messages: 1, Accepted: accepted, Final: final, Bytes: size, Bucket: bucketOf(p)})
		}
	}

	return out
}

// counted returns env's accepted RCPT commands and visible final
// recipients.
func counted(env Envelope) (accepted, final int64) {
	origins := map[int]bool{}

	for i, r := range env.Recipients {
		if r.Hidden() {
			continue
		}

		final++

		if len(r.Via) == 0 {
			origins[-1-i] = true
		}

		for _, v := range r.Via {
			// A recipient an envelope change added is no accepted RCPT.
			if !v.Hidden && v.Origin != NoOrigin {
				origins[v.Origin] = true
			}
		}
	}

	return int64(len(origins)), final
}

// Admits reports whether every limit of the profile for c's key has room
// for c, given the key's usage per window.
func Admits(profiles []QuotaProfile, c Charge, usage func(window time.Duration) Usage) bool {
	for _, p := range profiles {
		if !p.keyOf(c.Key) {
			continue
		}

		for _, l := range p.Limits {
			u := usage(l.Window)

			if over(l.Messages, u.Messages, c.Messages) || over(l.Accepted, u.Accepted, c.Accepted) || over(l.Final, u.Final, c.Final) || over(l.Bytes, u.Bytes, c.Bytes) {
				return false
			}
		}
	}

	return true
}

// Exceeds reports whether c alone exceeds a limit of its profile, so
// that no amount of waiting admits it.
func Exceeds(profiles []QuotaProfile, c Charge) bool {
	return !Admits(profiles, c, func(time.Duration) Usage { return Usage{} })
}

func over(limit, used, add int64) bool { return limit > 0 && used+add > limit }

func (p QuotaProfile) keyOf(key string) bool {
	switch p.Key {
	case QuotaAccount:
		return len(key) > 8 && key[:8] == "account "
	case QuotaClientIP:
		return len(key) > 3 && key[:3] == "ip "
	case QuotaService:
		return len(key) > 8 && key[:8] == "service "
	default:
		return false
	}
}

// QuotaEvent is one recorded charge of a key.
type QuotaEvent struct {
	At       time.Time `json:"t"`
	Messages int64     `json:"m"`
	Accepted int64     `json:"a"`
	Final    int64     `json:"f"`
	Bytes    int64     `json:"o,omitempty"`
	// From is the first merged charge's time, so that a bucket ends one
	// bucket after it; zero for a single charge.
	From time.Time `json:"s,omitzero"`
}

func (e QuotaEvent) first() time.Time {
	if e.From.IsZero() {
		return e.At
	}

	return e.From
}

// UsageOf sums the events after now - window.
func UsageOf(events []QuotaEvent, window time.Duration, now time.Time) Usage {
	var u Usage

	start := now.Add(-window)

	for _, e := range events {
		if e.At.After(start) {
			u.Messages += e.Messages
			u.Accepted += e.Accepted
			u.Final += e.Final
			u.Bytes += e.Bytes
		}
	}

	return u
}

// Record appends c at the time at and drops what is beyond QuotaHorizon
// of it.
// A charge within c.Bucket after the last event joins it and moves it to
// at, which bounds a busy key to one event per bucket. The
// earlier charges then count up to one bucket, a thousandth of the
// shortest window, longer than their own time: never less.
func Record(events []QuotaEvent, c Charge, at time.Time) []QuotaEvent {
	cut := at.Add(-QuotaHorizon)
	events = slices.DeleteFunc(events, func(e QuotaEvent) bool { return !e.At.After(cut) })

	bucket := max(c.Bucket, MinBucket)

	if n := len(events); n > 0 && !at.Before(events[n-1].At) && at.Sub(events[n-1].first()) < bucket {
		e := &events[n-1]
		e.From = e.first()
		e.At, e.Messages, e.Accepted, e.Final, e.Bytes = at, e.Messages+c.Messages, e.Accepted+c.Accepted, e.Final+c.Final, e.Bytes+c.Bytes

		return events
	}

	return append(events, QuotaEvent{At: at, Messages: c.Messages, Accepted: c.Accepted, Final: c.Final, Bytes: c.Bytes})
}
