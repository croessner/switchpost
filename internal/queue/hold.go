package queue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Hold locks (ARCHITECTURE §5 "Confirmed hold rule"). A recipient is held
// while it has at least one lock; the lock set, the pause start and the
// frozen remaining budget are stored per recipient. The store keeps the
// recipient's underlying state, so a release can never restore a wrong one.
const (
	// LockIntegrity is set when the stored content failed its checksum.
	LockIntegrity = "integrity"
	// LockQuarantine is set at acceptance (AcceptHold).
	LockQuarantine = "quarantine"
	// MaxLocks bounds the locks of one recipient.
	MaxLocks   = 8
	maxLockLen = 64
)

// AcceptHold says who held a message at its acceptance and why.
type AcceptHold struct {
	// Source is the rule or filter, such as "milter:rspamd".
	Source string `json:"source"`
	// Reason is the filter's or operator's text, for people only.
	Reason string `json:"reason,omitempty"`
}

// MaxHoldText bounds each text of an AcceptHold.
const MaxHoldText = 256

// Valid reports printable texts within the bounds and a named source.
func (h *AcceptHold) Valid() bool {
	if h == nil {
		return true
	}

	bad := func(s string) bool {
		return len(s) > MaxHoldText || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
	}

	return h.Source != "" && !bad(h.Source) && !bad(h.Reason)
}

// HoldLimits bound what is held at acceptance; zero values bound nothing. A
// hold of mail already accepted is never refused.
type HoldLimits struct {
	MaxMessages, MaxBytes int64
}

// Admits reports room for one more message of size bytes beside those held.
func (l HoldLimits) Admits(messages, bytes, size int64) bool {
	return (l.MaxMessages <= 0 || messages < l.MaxMessages) && (l.MaxBytes <= 0 || bytes+size <= l.MaxBytes)
}

// ReasonHeld is the result reason of an attempt that stopped before the
// terminator because its recipient was held. For a held recipient the store
// keeps it deferred and does not count the attempt, so a hold never ends a
// recipient through the attempt cap.
const ReasonHeld = "queue.held"

// ReasonHookSkipped is the reason of a deferral whose transaction an
// outbound hook with onFailure tempfail prevented: the attempt does not
// count against the attempt cap, while the retry delay and the lifetime
// apply (MTA Hooks -03 §7.3; M3.3 WP-7).
const ReasonHookSkipped = "hook.skipped"

// ReasonLuaDeferred is the reason of a recipient an outbound Lua plan
// deferred before its command reached the peer (M4.4 WP-3).
const ReasonLuaDeferred = "lua.deferred"

// ReasonRouteLookup is the reason of a recipient whose transport map
// lookup failed or named a route outside its allowlist: it stays
// unbound, and its selection runs again at the next attempt (M5).
const ReasonRouteLookup = "route.lookup"

// ReasonRouteSelected is the result reason of a recipient whose route
// selection chose another route than the lease's: it is bound to that
// route and due again at once, without an attempt or a failure (M3.4
// WP-9a).
const ReasonRouteSelected = "route.selected"

// ReasonLimited is the result reason of a recipient the peer's LIMITS
// (RFC 9422 RCPTMAX or RCPTDOMAINMAX) left out of the transaction: it was
// not sent and is due again at once, without an attempt or a failure,
// while the recipients sent with it make progress (M3.6 WP-3a). With a
// NotBefore (the transaction made no progress) it waits as a deferral
// without an attempt or a failure instead. Like a reroute, a due-at-once
// deferral skips the retry schedule; the expiry sweep still ends it at
// its lifetime.
const ReasonLimited = "limits.recipients"

// DueAtOnce reports a deferral that is due again at once without an
// attempt or a failure: a reroute to the route the lease may rebind to,
// or a recipient LIMITS left out of a transaction that made progress.
func DueAtOnce(res Result, rebind bool) bool {
	return (rebind && res.Reason == ReasonRouteSelected) || (res.Reason == ReasonLimited && res.NotBefore.IsZero())
}

// NoAttempt reports a deferral reason that made no attempt at the peer:
// a skipping scanner, or a local condition of the egress (a bound
// identity the route no longer has, a source address that is missing, a
// next hop only in a disabled family, an srsmail route whose setting
// changed since admission, a full srsmail working set). Such a deferral does not count
// against the attempt cap; the retry delay and the lifetime apply.
func NoAttempt(reason string) bool {
	switch reason {
	case ReasonHookSkipped, ReasonRouteSelected, ReasonLimited, "route.binding_changed", "connect.bind", "connect.family_disabled", "budget.wait", "budget.unavailable", ReasonLuaDeferred, ReasonRouteLookup,
		"relay.call_limit", "relay.busy", "route.own_endpoint", "route.outside_networks", "route.tls_policy_lookup", "route.tls_policy_unknown", "mx.paused", "srsmail.route_changed", "srsmail.marker_changed", "srsmail.busy", "srsmail.skipped":
		return true
	}

	return false
}

// ValidLock reports a lock name of 1 to 64 characters from a-z, 0-9 and
// ":._-".
func ValidLock(lock string) bool {
	if lock == "" || len(lock) > maxLockLen {
		return false
	}

	for _, c := range lock {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == ':', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}

	return true
}

// Held reports an open recipient with a hold lock: no new attempt starts and
// its lifetime is paused.
func (r RecipientInfo) Held() bool {
	return len(r.Locks) > 0 && !r.State.Final()
}

// Hold adds lock to an open recipient. The first lock freezes the remaining
// lifetime: Expires becomes zero and Remaining holds what was left at now.
// A final recipient and a lock already set change nothing. It reports
// whether the recipient changed.
func (r *RecipientInfo) Hold(lock string, now time.Time) (bool, error) {
	if r.State.Final() || slices.Contains(r.Locks, lock) {
		return false, nil
	}

	if len(r.Locks) >= MaxLocks {
		return false, ErrFull
	}

	if len(r.Locks) == 0 {
		r.Remaining = max(r.Expires.Sub(now), 0)
		r.PausedAt, r.Expires = now, time.Time{}
	}

	r.Locks = append(r.Locks, lock)
	slices.Sort(r.Locks)

	return true, nil
}

// Release removes lock. When the last lock goes, the lifetime resumes:
// Expires is now plus the frozen remainder, and an open recipient whose due
// time passed during the hold becomes due now, never earlier than its
// stored due time. Attempts, failures and results are untouched. It reports
// whether the recipient changed.
func (r *RecipientInfo) Release(lock string, now time.Time) bool {
	i := slices.Index(r.Locks, lock)
	if i < 0 {
		return false
	}

	r.Locks = slices.Delete(r.Locks, i, i+1)
	if len(r.Locks) > 0 {
		return true
	}

	r.Locks = nil
	r.Expires = now.Add(r.Remaining)
	r.Remaining, r.PausedAt = 0, time.Time{}

	if !r.State.Final() && r.State != StateActive && r.Due.Before(now) {
		r.Due = now
	}

	return true
}

// Lifetime reports whether the recipient's lifetime has ended at now. A
// held recipient's lifetime is paused and never ends.
func (r RecipientInfo) Lifetime(now time.Time) (ended bool) {
	return len(r.Locks) == 0 && !now.Before(r.Expires)
}

// ScheduleBefore caps a next attempt at the recipient's lifetime; while held
// the lifetime is paused and the time is not capped.
func (r RecipientInfo) ScheduleBefore(t time.Time) time.Time {
	if len(r.Locks) > 0 || !r.Expires.Before(t) {
		return t
	}

	return r.Expires
}

// HoldPlan validates a hold (or, with release, an unhold) of lock on the
// recipients rcpts, all when empty, and returns those it would change, in
// index order. A recipient index out of range or repeated is ErrInvalid; a
// recipient at MaxLocks is ErrFull. Nothing is changed.
func HoldPlan(all []RecipientInfo, rcpts []int, lock string, release bool, now time.Time) ([]int, error) {
	if len(rcpts) == 0 {
		rcpts = make([]int, len(all))
		for i := range rcpts {
			rcpts[i] = i
		}
	}

	seen := map[int]bool{}

	var changed []int

	for _, i := range rcpts {
		if i < 0 || i >= len(all) || seen[i] {
			return nil, ErrInvalid
		}

		seen[i] = true
		r := all[i]
		r.Locks = slices.Clone(r.Locks)

		var ok bool

		if release {
			ok = r.Release(lock, now)
		} else {
			var err error
			if ok, err = r.Hold(lock, now); err != nil {
				return nil, err
			}
		}

		if ok {
			changed = append(changed, i)
		}
	}

	slices.Sort(changed)

	return changed, nil
}

// HoldVersion is the state version of a job's recipients for a checked
// hold or release (M4.5 WP-2): a digest of every recipient's state, due
// time, lifetime and hold. A report, a lease, a hold and a release change
// it; a store computes it from the same fields it locks for the write, so
// the check and the change are one step.
func HoldVersion(all []RecipientInfo) string {
	type view struct {
		S State         `json:"s"`
		D time.Time     `json:"d"`
		E time.Time     `json:"e"`
		L []string      `json:"l"`
		P time.Time     `json:"p"`
		R time.Duration `json:"r"`
	}

	v := make([]view, len(all))
	for i, r := range all {
		v[i] = view{S: r.State, D: r.Due.UTC().Truncate(time.Microsecond), E: r.Expires.UTC().Truncate(time.Microsecond), L: r.Locks, P: r.PausedAt.UTC().Truncate(time.Microsecond), R: r.Remaining}
		if len(v[i].L) == 0 {
			v[i].L = nil
		}
	}

	b, _ := json.Marshal(v) //nolint:errchkjson // plain data always marshals
	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:8])
}
