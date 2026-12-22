package service

import (
	"slices"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// Outage configures the target outage control (ARCHITECTURE "Target
// outage control"). A zero Threshold disables it. Until MX routing (M3.4)
// an endpoint is a route's fixed next hop, so the table is keyed by route
// and holds at most one entry per configured route. The table lives in the
// queue process: a restart, which a configuration change needs until live
// reload exists, starts it empty and only reopens endpoints early.
type Outage struct {
	Threshold int
	Pause     time.Duration
	MaxProbes int
	// OnPause and OnProbe feed metrics; the probe result is one of
	// ProbeSuccess, ProbeFailure or ProbeLost.
	OnPause func(route string, until time.Time)
	OnProbe func(route, result string)
}

// Probe results.
const (
	ProbeSuccess = "success"
	ProbeFailure = "failure"
	ProbeLost    = "lost" // neutral result, lease expiry or worker crash
)

// verdict classifies one report for the endpoint.
type verdict int

const (
	neutral verdict = iota
	endpointFailure
	endpointSuccess
)

// classify reads a report. Failure: every sent recipient
// failed at the dial, the greeting or EHLO/LHLO. Success: positive evidence
// that the dialogue got past the handshake. Everything else, including
// unknown reasons, a resolution failure, a cancelled dial, a held stop and
// an unreachable queue, says nothing about the endpoint.
func classify(res []queue.Result) verdict {
	failures, sent := 0, 0

	for _, r := range res {
		// A recipient refused locally was never sent.
		// Neither was a recipient waiting for the egress budget.
		if r.Reason == "client.address" || r.Reason == "client.local" || queue.NoAttempt(r.Reason) {
			continue
		}

		sent++

		switch {
		case r.Outcome == queue.OutcomeDelivered || r.Outcome == queue.OutcomeRelayed:
			return endpointSuccess
		case r.Reason == queuewire.ReasonConnect || r.Reason == queuewire.ReasonGreeting || r.Reason == queuewire.ReasonHello || queuewire.TLSHandshakeReason(r.Reason):
			failures++
		case pastHandshake(r.Reason):
			return endpointSuccess
		}
	}

	if failures > 0 && failures == sent {
		return endpointFailure
	}

	return neutral
}

// pastHandshake reports whether a reason shows the peer answered beyond
// the handshake: MAIL, RCPT, DATA, the content or the final reply.
func pastHandshake(reason string) bool {
	switch reason {
	case "smtp.mail", "smtp.rcpt", "smtp.data", "smtp.content", "smtp.final":
		return true
	}

	return false
}

type target struct {
	fails  int
	paused bool
	until  time.Time
	probes map[queue.Token]bool
}

// outages is the table; reserve reads it under the service's pick lock,
// reports update it concurrently.
type outages struct {
	cfg Outage

	mu      sync.Mutex
	targets map[string]*target
}

func newOutages(cfg Outage) *outages {
	return &outages{cfg: cfg, targets: map[string]*target{}}
}

func (o *outages) enabled() bool { return o.cfg.Threshold > 0 }

// allow reports whether a candidate of route may be leased now: closed
// endpoints always, paused ones not before the pause ends, then as many
// probes as configured.
func (o *outages) allow(route string, now time.Time) bool {
	if !o.enabled() {
		return true
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	t := o.targets[route]

	switch {
	case t == nil || !t.paused:
		return true
	case now.Before(t.until):
		return false
	default:
		return len(t.probes) < o.cfg.MaxProbes
	}
}

// pausedRoutes lists the routes no lease goes to now.
func (o *outages) pausedRoutes(now time.Time) []string {
	o.mu.Lock()
	defer o.mu.Unlock()

	var out []string

	for route, t := range o.targets {
		if t.paused && (now.Before(t.until) || len(t.probes) >= o.cfg.MaxProbes) {
			out = append(out, route)
		}
	}

	slices.Sort(out)

	return out
}

// probing lists the probe tokens in flight, for reclaiming lost ones.
func (o *outages) probing() map[queue.Token]string {
	o.mu.Lock()
	defer o.mu.Unlock()

	out := map[queue.Token]string{}

	for route, t := range o.targets {
		for tok := range t.probes {
			out[tok] = route
		}
	}

	return out
}

// granted records a lease of route; after a pause it is a probe.
func (o *outages) granted(route string, tok queue.Token, now time.Time) {
	if !o.enabled() {
		return
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if t := o.targets[route]; t != nil && t.paused && !now.Before(t.until) {
		t.probes[tok] = true
	}
}

// lost frees the slot of a probe whose lease ended without a report.
func (o *outages) lost(route string, tok queue.Token) {
	o.mu.Lock()
	t := o.targets[route]
	found := t != nil && t.probes[tok]

	if found {
		delete(t.probes, tok)
	}
	o.mu.Unlock()

	if found && o.cfg.OnProbe != nil {
		o.cfg.OnProbe(route, ProbeLost)
	}
}

// report applies one durable report of route. Only a
// probe failure renews a pause; a late failure of an attempt that started
// before the pause changes nothing; any success clears the endpoint.
func (o *outages) report(route string, tok queue.Token, res []queue.Result, now time.Time) {
	if !o.enabled() {
		return
	}

	v := classify(res)

	o.mu.Lock()
	paused, probed, until := o.apply(route, tok, v, now)
	o.mu.Unlock()

	if paused && o.cfg.OnPause != nil {
		o.cfg.OnPause(route, until)
	}

	if probed != "" && o.cfg.OnProbe != nil {
		o.cfg.OnProbe(route, probed)
	}
}

// apply changes the table under o.mu; it reports a new pause and a probe's
// result.
func (o *outages) apply(route string, tok queue.Token, v verdict, now time.Time) (paused bool, probed string, until time.Time) {
	t := o.targets[route]

	probe := t != nil && t.probes[tok]
	if probe {
		delete(t.probes, tok)
	}

	switch v {
	case endpointSuccess:
		delete(o.targets, route)

		if probe {
			probed = ProbeSuccess
		}

		return false, probed, time.Time{}
	case endpointFailure:
		if probe {
			t.until = now.Add(o.cfg.Pause)

			return false, ProbeFailure, t.until
		}

		if t == nil {
			t = &target{probes: map[queue.Token]bool{}}
			o.targets[route] = t
		}

		if t.paused {
			return false, "", t.until // a late failure: unchanged
		}

		t.fails++
		if t.fails >= o.cfg.Threshold {
			t.paused, t.until = true, now.Add(o.cfg.Pause)

			return true, "", t.until
		}

		return false, "", time.Time{}
	default:
		if probe {
			probed = ProbeLost
		}

		return false, probed, time.Time{}
	}
}
