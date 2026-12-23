package deliver

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// reasonMXPaused: every exchanger of the domain is paused; the recipient
// waits for the first one without an attempt (M12.1).
const reasonMXPaused = "mx.paused"

// exchangers is the target outage control for mail exchangers (ARCHITECTURE
// "Target outage control"): after so many failed connections or handshakes
// in a row an exchanger is left out for a while, then a few deliveries probe
// it. The queue does the same for fixed next hops; it does not know a
// domain's exchangers. The table lives in the deliver process, so a restart
// only opens exchangers early.
type exchangers struct {
	mu    sync.Mutex
	hosts map[linkKey]*hostState
	// spare counts the tries of exchangers a table full of running pauses has no
	// room for: they are bounded like probes.
	spare hostState
}

type hostState struct {
	fails, probes int
	paused        bool
	until, used   time.Time
}

func newExchangers() *exchangers { return &exchangers{hosts: map[linkKey]*hostState{}} }

// outageKey is what a pause covers: the route with its source and TLS
// policy, and the exchanger's name, address and own TLS demands. A reload
// that changes none of these keeps the pause.
func outageKey(k linkKey, route Route) linkKey {
	k.gen = 0
	k.client = fmt.Sprintf("%v %s", route.Source, route.TLSVersion)

	return k
}

// enter asks to try exchanger k. It returns when a paused one opens again,
// or the state this try probes, which done must get.
func (e *exchangers) enter(o config.TargetOutage, k linkKey, now time.Time) (wait time.Time, probe *hostState) {
	e.mu.Lock()
	defer e.mu.Unlock()

	h := e.hosts[k]

	if h == nil && o.FailureThreshold > 0 && e.full(o, now) {
		if int64(e.spare.probes) >= max(o.MaxProbes, 1) {
			return now.Add(probeWait), nil
		}

		e.spare.probes++

		return time.Time{}, &e.spare
	}

	switch {
	case o.FailureThreshold <= 0 || h == nil || !h.paused:
		return time.Time{}, nil
	case now.Before(h.until):
		return h.until, nil
	case int64(h.probes) >= max(o.MaxProbes, 1):
		// The probes decide soon.
		return now.Add(probeWait), nil
	}

	h.probes++

	return time.Time{}, h
}

// probeWait is how long a delivery waits while others probe.
const probeWait = 10 * time.Second

// done records a try: whether it reached the exchanger past the handshake,
// failed to, or says nothing about it. It reports a pause that starts.
func (e *exchangers) done(o config.TargetOutage, k linkKey, probe *hostState, v hostVerdict, now time.Time) (paused bool) {
	if o.FailureThreshold <= 0 {
		return false
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	h := e.hosts[k]

	if probe == &e.spare {
		e.spare.probes--
		probe = nil
	}

	if probe != nil {
		probe.probes--

		if probe != h {
			// Another probe decided meanwhile, and what is there now began
			// after this one.
			return false
		}
	}

	switch v {
	case hostReached:
		delete(e.hosts, k)
	case hostFailed:
		if h == nil {
			if h = e.add(o, k, now); h == nil {
				return false
			}
		}

		h.fails++
		h.used = now

		// A late failure of a try from before the pause changes nothing.
		if probe != nil || !h.paused && int64(h.fails) >= o.FailureThreshold {
			h.paused, h.until = true, now.Add(o.Pause.Std())

			return true
		}
	}

	return false
}

// full reports a table that has only running pauses and no room.
func (e *exchangers) full(o config.TargetOutage, now time.Time) bool {
	if limit := int(o.MaxTargets); limit <= 0 || len(e.hosts) < limit {
		return false
	}

	_, found := e.idle(now)

	return !found
}

// idle is the least recently used entry that is not paused, or whose pause ended
// without a probe since.
func (e *exchangers) idle(now time.Time) (linkKey, bool) {
	var (
		old   linkKey
		found *hostState
	)

	for key, h := range e.hosts {
		idle := !h.paused || h.probes == 0 && !now.Before(h.until)
		if idle && (found == nil || h.used.Before(found.used)) {
			old, found = key, h
		}
	}

	return old, found != nil
}

// add makes room for a new entry in place of an idle one. A table full of running
// pauses takes none.
func (e *exchangers) add(o config.TargetOutage, k linkKey, now time.Time) *hostState {
	if limit := int(o.MaxTargets); limit > 0 && len(e.hosts) >= limit {
		old, found := e.idle(now)
		if !found {
			return nil
		}

		delete(e.hosts, old)
	}

	h := &hostState{}
	e.hosts[k] = h

	return h
}

type hostVerdict int

const (
	hostNeutral hostVerdict = iota
	hostFailed
	hostReached
)

// dialVerdict judges a failed dial: a local binding, an own address or the
// attempt's own end says nothing about the exchanger.
func dialVerdict(cancelled bool, err error) hostVerdict {
	var bind *bindError

	if cancelled || errors.As(err, &bind) || errors.Is(err, errOwnEndpoint) || errors.Is(err, errFamilyDisabled) {
		return hostNeutral
	}

	return hostFailed
}

// sessionVerdict judges a session: it failed when the peer ended it before
// the transaction, and not a local decision.
func sessionVerdict(cancelled bool, res smtp.Result) hostVerdict {
	if len(res.Recipients) == 0 {
		return hostNeutral
	}

	if !beforeMail(res) {
		return hostReached
	}

	for _, r := range res.Recipients {
		if cancelled || r.Hooked || r.Limited || r.Local && smtp.TLSFailure(res.Err) == "" {
			return hostNeutral
		}
	}

	return hostFailed
}
