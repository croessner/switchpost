package service

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestOneRecipient (M4.1 WP-1): a route with per-recipient delivery
// headers is leased one recipient at a time, whatever its cap; a route
// with smtp.max_recipients (M5) at most that many; other routes keep
// bundles.
func TestOneRecipient(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()
	f.oneRecipient = map[string]bool{"mbox": true}
	f.recipientCaps = map[string]int{"capped": 2, "mbox": 5}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	f.publishOn("mbox", "a@example.test", "b@example.test")
	f.publishOn("hub", "c@example.test", "d@example.test")
	f.publishOn("capped", "e@example.test", "f@example.test", "g@example.test")

	sizes := map[string][]int{}

	for range 5 {
		l, ok := de.reserve()
		if !ok {
			t.Fatalf("leases %v", sizes)
		}

		sizes[l.Route] = append(sizes[l.Route], len(l.Recipients))
	}

	if len(sizes["mbox"]) != 2 || sizes["mbox"][0] != 1 || sizes["mbox"][1] != 1 || len(sizes["hub"]) != 1 || sizes["hub"][0] != 2 ||
		len(sizes["capped"]) != 2 || sizes["capped"][0]+sizes["capped"][1] != 3 || max(sizes["capped"][0], sizes["capped"][1]) != 2 {
		t.Fatalf("lease sizes %v", sizes)
	}
}

// TestBindingWait (ARCHITECTURE "Required stable mapping"): the first lease binds the recipient to its route's identity;
// a local egress failure costs no attempt; after a configuration change
// the bound recipient waits without a lease, an attempt or a cursor step,
// however often it falls due, and is leased again with its own identity
// once the route has it again.
func TestBindingWait(t *testing.T) {
	f := newFixture(t, Limits{})
	f.stop()
	f.bindings = map[string]string{"hub": "route=hub ehlo=a v4=auto v6=auto"}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	qid := f.publishOn("hub", "r@example.test")

	l, ok := de.reserve()
	if !ok || l.Recipients[0].Binding != f.bindings["hub"] {
		t.Fatalf("first lease: %v %+v", ok, l)
	}

	de.reportAll(l, queuewire.OutcomeDeferred, "connect.bind")

	if r := job(t, f, qid).Rcpts[0]; r.Attempts != 0 || r.Binding != f.bindings["hub"] || r.State != queue.StateDeferred {
		t.Fatalf("after a local bind failure: %+v", r)
	}

	f.stop()
	f.bindings = map[string]string{"hub": "route=hub ehlo=b v4=auto v6=auto"}
	f.start()

	de = f.dial(f.deliveP, queuewire.RoleDeliver)
	cursor := f.store.Cursor()

	for range 5 { // more due times than the attempt cap of 3
		f.clk.Advance(12 * time.Hour) // within the 5-day lifetime

		if l, ok := de.reserve(); ok {
			t.Fatalf("bound recipient leased with another identity: %+v", l)
		}
	}

	if r := job(t, f, qid).Rcpts[0]; r.Attempts != 0 || r.State.Final() || f.store.Cursor() != cursor {
		t.Fatalf("waiting spent: %+v, cursor %d -> %d", r, cursor, f.store.Cursor())
	}

	f.waitMu.Lock()
	waits := len(f.waits)
	f.waitMu.Unlock()

	if waits != 1 {
		t.Fatalf("binding waits reported %d times, want once", waits)
	}

	f.stop()
	f.bindings = map[string]string{"hub": "route=hub ehlo=a v4=auto v6=auto"}
	f.start()

	de = f.dial(f.deliveP, queuewire.RoleDeliver)

	if l, ok := de.reserve(); !ok || l.Recipients[0].Binding != "route=hub ehlo=a v4=auto v6=auto" {
		t.Fatalf("identity restored: %v %+v", ok, l)
	}
}

func job(t *testing.T, f *fixture, qid queue.QueueID) queue.Job {
	t.Helper()

	j, ok := f.store.Job(qid)
	if !ok {
		t.Fatalf("job %s missing", qid)
	}

	return j
}

// TestRouteConcurrency (M5, Postfix
// transport_destination_concurrency_limit): a route's smtp.max_concurrency
// replaces queue.max_per_next_hop for it.
func TestRouteConcurrency(t *testing.T) {
	f := newFixture(t, Limits{MaxActive: 10, PerRoute: 5, Route: map[string]int{"single": 1}})
	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	f.publishOn("single", "a@one.test")
	f.publishOn("single", "b@two.test")
	f.publishOn("hub", "c@three.test")
	f.publishOn("hub", "d@four.test")

	routes := map[string]int{}

	for range 3 {
		l, ok := de.reserve()
		if !ok {
			t.Fatalf("leases %v", routes)
		}

		routes[l.Route]++
	}

	if routes["single"] != 1 || routes["hub"] != 2 {
		t.Fatalf("leases %v", routes)
	}

	if op, _ := de.call(queuewire.OpReserve, queuewire.Reserve{}, nil); op != queuewire.OpIdle {
		t.Fatalf("route limit: %s", op)
	}
}

// TestAdmissionBinding (M6.1): a recipient whose route no longer
// matches its admission (marker field, srsmail mode) gets no first
// binding, so restoring the setting lets it go; a matching one is bound.
func TestAdmissionBinding(t *testing.T) {
	marker := func(m string) string {
		return "route=fwd srsmail=unix:/s instance=mx-1 mode=redirect marker=" + strings.ToLower(m)
	}

	f := newFixture(t, Limits{})
	f.stop()
	f.bindings, f.srsModes, f.srsMarkers = map[string]string{"fwd": marker("X-B")}, map[string]string{"fwd": "redirect"}, map[string]string{"fwd": "X-B"}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)
	qid := f.publishEnvOn(queue.Envelope{From: "a@x.test", RedirectInput: true, RedirectMarker: "X-A", RedirectRoute: "fwd"}, "fwd", "r@example.test")
	ret := f.publishEnvOn(queue.Envelope{From: "", ReturnRoutes: []string{"fwd"}}, "fwd", "s@example.test")

	for range 2 {
		l, ok := de.reserve()
		if !ok || l.Recipients[0].Binding != "" {
			t.Fatalf("mismatched lease: %v %+v", ok, l)
		}

		de.reportAll(l, queuewire.OutcomeDeferred, "srsmail.marker_changed")
	}

	for _, q := range []queue.QueueID{qid, ret} {
		if r := job(t, f, q).Rcpts[0]; r.Binding != "" {
			t.Fatalf("%s bound: %+v", q, r)
		}
	}

	// The marker field returns: the redirect is leased and bound now.
	f.stop()
	f.bindings, f.srsMarkers = map[string]string{"fwd": marker("x-a")}, map[string]string{"fwd": "x-a"}
	f.start()

	de = f.dial(f.deliveP, queuewire.RoleDeliver)
	f.clk.Advance(12 * time.Hour)

	for range 2 {
		l, ok := de.reserve()
		if !ok {
			t.Fatal("no lease after the setting returned")
		}

		de.reportAll(l, queuewire.OutcomeDeferred, "x")
	}

	if r := job(t, f, qid).Rcpts[0]; r.Binding != marker("x-a") {
		t.Fatalf("redirect not bound: %+v", r)
	}

	if r := job(t, f, ret).Rcpts[0]; r.Binding != "" {
		t.Fatalf("return bound on a redirect route: %+v", r)
	}
}

// TestReturnProvider (M6.1): publication records a return route's
// egress identity; once the route names another srsmail provider, which
// never issued the address, the lease is unadmitted and unbound.
func TestReturnProvider(t *testing.T) {
	a, b := "route=relay srsmail=unix:/a instance=mx-1 mode=return marker=x", "route=relay srsmail=unix:/b instance=mx-1 mode=return marker=x"

	f := newFixture(t, Limits{})
	f.stop()
	f.bindings, f.srsModes = map[string]string{"relay": a}, map[string]string{"relay": "return"}
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	_, qid := in.accept("x\r\n", "b@y.test")

	if j := job(t, f, queue.QueueID(qid)); !slices.Equal(j.Env.ReturnBindings, []string{a}) {
		t.Fatalf("return bindings %v", j.Env.ReturnBindings)
	}

	f.stop()
	f.bindings = map[string]string{"relay": b}
	f.start()

	de := f.dial(f.deliveP, queuewire.RoleDeliver)

	l, ok := de.reserve()
	if !ok || !l.Unadmitted || l.Recipients[0].Binding != "" {
		t.Fatalf("other provider: %v %+v", ok, l)
	}
}
