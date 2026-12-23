package deliver

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

// countingPeer accepts everything and records the RCPT addresses.
func countingPeer(t *testing.T) (*peer, string, func() []string) {
	t.Helper()

	var (
		mu    sync.Mutex
		rcpts []string
	)

	p := &peer{rcpt: func(a string) string {
		mu.Lock()
		defer mu.Unlock()

		rcpts = append(rcpts, a)

		return "250 2.1.5 ok"
	}, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}

	return p, p.listen(t, "tcp", "127.0.0.1:0"), func() []string {
		mu.Lock()
		defer mu.Unlock()

		return slices.Clone(rcpts)
	}
}

func (f *fixture) delivererSel(routes map[string]Route, sel []Choice, regs ...*hookhost.Reg) {
	f.t.Helper()

	svc := New(Config{
		Instance: "mx1", QueueSocket: f.qsock, QueueUID: ipc.ServerUID(-1), LocalName: "out.example.test", Parallel: 2, Routes: routes,
		Client: func(c *smtp.ClientConfig) { c.DataFinalTimeout = 2 * time.Second }, Hooks: regs, Selection: sel,
		Log:     slog.New(slog.NewTextHandler(testWriter{f.t}, nil)),
		OnError: func(c string, err error) { f.t.Logf("deliver %s: %v", c, err) },
	})

	serve(f.t, func(ctx context.Context) { _ = svc.Run(ctx, ctx) })
}

func settled(n int) func(filestore.Job) bool {
	return func(j filestore.Job) bool {
		for i := range n {
			if !j.Rcpts[i].State.Final() {
				return false
			}
		}

		return true
	}
}

// TestRouteSelectionMap (ARCHITECTURE "Recipient and sender routing
// sequence"; M3.4 WP-9a): a transport map hit moves a recipient to its
// route, bound for good and without an attempt on the first; a miss and
// a false condition keep the base route, which is bound too; the first
// concrete choice wins over a later condition.
func TestRouteSelectionMap(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	qid := f.publish("billing@example.test", message, "base", "x@partner.test", "y@other.test", "z@sub.partner.test", "w@cond.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{
		{Map: map[string]string{"partner.test": "hub", ".partner.test": "hub"}},
		{Sender: "billing@EXAMPLE.test", Domain: "cond.test", Route: "hub"},
		{Domain: "partner.test", Route: "base"},
	})

	j := f.waitFinal(qid, settled(4))

	if got := sentA(); !slices.Equal(got, []string{"y@other.test"}) {
		t.Fatalf("base route sent %v", got)
	}

	if got := sentB(); len(got) != 3 || !slices.Contains(got, "x@partner.test") || !slices.Contains(got, "z@sub.partner.test") || !slices.Contains(got, "w@cond.test") {
		t.Fatalf("hub sent %v", got)
	}

	for i, want := range []string{"hub", "base", "hub", "hub"} {
		r := j.Rcpts[i]
		if !r.Selected || j.RouteOf(i) != want || r.State != queue.StateRelayed || r.Attempts != 1 {
			t.Fatalf("recipient %d: route %q, %+v", i, j.RouteOf(i), r)
		}
	}
}

// TestRouteSelectionFixed: a final delivery route and a recipient bound
// before are never selected again.
func TestRouteSelectionFixed(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "mailbox", "x@partner.test")
	f.delivererSel(map[string]Route{"mailbox": {NextHop: a, FinalDelivery: true}, "hub": {NextHop: b}}, []Choice{{Map: map[string]string{"partner.test": "hub"}}})

	j := f.waitFinal(qid, settled(1))

	if len(sentB()) != 0 || len(sentA()) != 1 || j.RouteOf(0) != "mailbox" {
		t.Fatalf("a final delivery route was selected again: %v %v %+v", sentA(), sentB(), j.Rcpts[0])
	}
}

// TestRouteSelectionFinalRecipients (M5.3, Postfix transport_maps for
// every recipient): an entry with smtp.final_recipients moves a
// recipient on a final delivery route to another final route, here a
// discard route; its choice of a route that is not final is ignored, and
// an entry without the flag never applies to such a recipient, also when
// it names a final route.
func TestRouteSelectionFinalRecipients(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "mailbox", "trap@example.test", "out@example.test", "plain@example.test")
	f.delivererSel(map[string]Route{"mailbox": {NextHop: a, FinalDelivery: true}, "hub": {NextHop: b}, "trash": {Discard: true}}, []Choice{
		{Map: map[string]string{"plain@example.test": "trash"}},
		{Map: map[string]string{"trap@example.test": "trash", "out@example.test": "hub"}, Final: true},
	})

	j := f.waitFinal(qid, settled(3))

	if got := sentA(); !slices.Equal(got, []string{"out@example.test", "plain@example.test"}) && !slices.Equal(got, []string{"plain@example.test", "out@example.test"}) {
		t.Fatalf("mailbox sent %v", got)
	}

	if got := sentB(); len(got) != 0 {
		t.Fatalf("a recipient on a final route left for a relay: %v", got)
	}

	if j.RouteOf(0) != "trash" || j.Rcpts[0].State != queue.StateDelivered || j.RouteOf(1) != "mailbox" || j.RouteOf(2) != "mailbox" {
		t.Fatalf("routes %q %q %q, %+v", j.RouteOf(0), j.RouteOf(1), j.RouteOf(2), j.Rcpts)
	}
}

// TestRouteSelectionOriginalTo (M4.1 WP-3): a choice
// that would move a recipient onto a route with X-Original-To from one
// without it is ignored, because receive split received addresses by the
// admission route; a move between two such routes stays possible.
func TestRouteSelectionOriginalTo(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "box": {NextHop: b, Headers: config.DeliveryHeaders{XOriginalTo: true}}},
		[]Choice{{Map: map[string]string{"partner.test": "box"}}})

	j := f.waitFinal(qid, settled(1))
	if len(sentB()) != 0 || len(sentA()) != 1 || j.RouteOf(0) != "base" {
		t.Fatalf("moved onto an X-Original-To route: %v %v %+v", sentA(), sentB(), j.Rcpts[0])
	}
}

// TestRouteSelectionArchive (M4.3 WP-2): a choice of a route reserved
// for archive copies, which only a map or hook can make, is ignored.
func TestRouteSelectionArchive(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "vault": {NextHop: b, Archive: true}},
		[]Choice{{Map: map[string]string{"partner.test": "vault"}}})

	j := f.waitFinal(qid, settled(1))
	if len(sentB()) != 0 || len(sentA()) != 1 || j.RouteOf(0) != "base" {
		t.Fatalf("moved onto an archive route: %v %v %+v", sentA(), sentB(), j.Rcpts[0])
	}
}

// TestRouteSelectionArchiveDeferred: after an ignored
// archive choice, a deferral binds the recipient to its own route, never
// to the archive route.
func TestRouteSelectionArchiveDeferred(t *testing.T) {
	f := newFixture(t)
	later := &peer{rcpt: func(string) string { return "451 4.3.0 later" }, final: all("250 2.0.0 queued")}
	a := later.listen(t, "tcp", "127.0.0.1:0")
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "vault": {NextHop: b, Archive: true}},
		[]Choice{{Map: map[string]string{"partner.test": "vault"}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if len(sentB()) != 0 || j.RouteOf(0) != "base" || j.Rcpts[0].State != queue.StateDeferred {
		t.Fatalf("deferred onto the archive route: %v %+v route %s", sentB(), j.Rcpts[0], j.RouteOf(0))
	}
}

// TestRouteSelectionOriginalToDeferred: after an
// ignored choice of a route with X-Original-To, a deferral binds the
// recipient to its own route.
func TestRouteSelectionOriginalToDeferred(t *testing.T) {
	f := newFixture(t)
	later := &peer{rcpt: func(string) string { return "451 4.3.0 later" }, final: all("250 2.0.0 queued")}
	a := later.listen(t, "tcp", "127.0.0.1:0")
	_, b, sentB := countingPeer(t)

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "box": {NextHop: b, Headers: config.DeliveryHeaders{XOriginalTo: true}}},
		[]Choice{{Map: map[string]string{"partner.test": "box"}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if len(sentB()) != 0 || j.RouteOf(0) != "base" {
		t.Fatalf("deferred onto the X-Original-To route: %v %+v route %s", sentB(), j.Rcpts[0], j.RouteOf(0))
	}
}

// TestArchiveRouteVisibleLease: visible recipients
// queued on a route that now serves archive copies wait unbound, while
// an archive copy on it is delivered.
func TestArchiveRouteVisibleLease(t *testing.T) {
	f := newFixture(t)
	_, b, sentB := countingPeer(t)

	visible := f.publish("a@example.test", message, "vault", "x@partner.test")
	hidden := f.publishEnv(queue.Envelope{Recipients: []queue.Recipient{{Original: "box@archive.test", Effective: "box@archive.test", Route: "vault",
		Via: []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "archive", Hidden: true}}}}}, message, "vault")
	f.delivererSel(map[string]Route{"vault": {NextHop: b, Archive: true}}, nil)

	if j := f.waitFinal(hidden, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("archive copy: %+v", j.Rcpts[0])
	}

	j := f.waitFinal(visible, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonArchiveReserved || j.Rcpts[0].Selected || len(sentB()) != 1 {
		t.Fatalf("visible lease: %+v sent %v", j.Rcpts[0], sentB())
	}
}

func TestGainsOriginalTo(t *testing.T) {
	routes := map[string]Route{"plain": {}, "o1": {Headers: config.DeliveryHeaders{XOriginalTo: true}}, "o2": {Headers: config.DeliveryHeaders{XOriginalTo: true}}}

	if !gainsOriginalTo(routes, "plain", "o1") || gainsOriginalTo(routes, "o1", "o2") || gainsOriginalTo(routes, "o1", "plain") {
		t.Fatal("gainsOriginalTo")
	}
}

// TestRouteSelectionHook (MTA Hooks -03 §6.6): a scanner names a route
// for an open recipient; for one an earlier entry decided, its route
// change makes the whole patch invalid, so its other change is dropped
// too and onFailure continue lets the mail go out unchanged.
func TestRouteSelectionHook(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		set := map[string]string{"y@other.test": `route={"name":"hub"}`}

		for _, r := range recipients(body) {
			if r == "x@partner.test" {
				// Decided by the map before the hook.
				return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `route={"name":"base"}`, "y@other.test": `route={"name":"hub"}`})
			}
		}

		return http.StatusOK, patchFor(body, set)
	})

	grants := append(slices.Clone(outboundGrants), config.HookGrant{Path: "/envelope/to/*/route/name", Values: []string{"base", "hub"}, Max: -1})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: grants, OnFailure: "continue"})
	sel := []Choice{{Map: map[string]string{"partner.test": "hub"}}, {Hook: "audit"}}

	// The open recipient alone: the scanner moves it to the hub.
	q1 := f.publish("a@example.test", message, "base", "y@other.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, sel, reg)

	j := f.waitFinal(q1, settled(1))
	if !j.Rcpts[0].Selected || j.RouteOf(0) != "hub" || !slices.Equal(sentB(), []string{"y@other.test"}) {
		t.Fatalf("scanner choice not taken: %q %+v, hub sent %v", j.RouteOf(0), j.Rcpts[0], sentB())
	}

	// With a recipient the map decided, the patch is refused whole: y
	// stays on the base route.
	q2 := f.publish("a@example.test", message, "base", "x@partner.test", "y@other.test")

	j = f.waitFinal(q2, settled(2))
	if j.RouteOf(0) != "hub" || j.RouteOf(1) != "base" || !slices.Contains(sentA(), "y@other.test") {
		t.Fatalf("refused patch applied: %q %q, base sent %v", j.RouteOf(0), j.RouteOf(1), sentA())
	}

	// At the bound recipient's own lease on the hub, the scanner sees
	// the hub as its route and cannot replace it.
	for _, req := range s.requests("route") {
		for i, r := range recipients(req) {
			if r == "x@partner.test" && routeOf(req["envelope"].(map[string]any)["to"].([]any)[i]) == "" {
				t.Fatalf("route not shown: %v", req)
			}
		}
	}
}

// routeGrants are the outbound grants with the route name grant.
func routeGrants() []config.HookGrant {
	return append(slices.Clone(outboundGrants), config.HookGrant{Path: "/envelope/to/*/route/name", Values: []string{"base", "hub"}, Max: -1})
}

// shownRoute is the route name a hook request shows for addr, or "".
func shownRoute(req map[string]any, addr string) string {
	for i, r := range recipients(req) {
		if r == addr {
			return routeOf(req["envelope"].(map[string]any)["to"].([]any)[i])
		}
	}

	return ""
}

// TestRouteSelectionScannerDefer: a recipient the
// map moved to the hub that a scanner defers is bound to the hub, not
// to the lease's route, and the base route never sees it.
func TestRouteSelectionScannerDefer(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, _ := countingPeer(t)

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `status="deferred"`})
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: outboundGrants, OnFailure: "continue"})

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Map: map[string]string{"partner.test": "hub"}}}, reg)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Selected })
	if j.RouteOf(0) != "hub" || j.Rcpts[0].State != queue.StateDeferred || len(sentA()) != 0 {
		t.Fatalf("deferred recipient bound to %q: %+v, base sent %v", j.RouteOf(0), j.Rcpts[0], sentA())
	}
}

// TestRouteSelectionConfirm: a scanner that sets
// the route shown, the base route, chooses it: a later map entry does
// not move the recipient.
func TestRouteSelectionConfirm(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `route={"name":"base"}`})
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: routeGrants(), OnFailure: "continue"})

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Hook: "audit"}, {Map: map[string]string{"partner.test": "hub"}}}, reg)

	j := f.waitFinal(qid, settled(1))
	if j.RouteOf(0) != "base" || !j.Rcpts[0].Selected || len(sentB()) != 0 || len(sentA()) != 1 {
		t.Fatalf("confirmed route replaced: %q %+v, base %v, hub %v", j.RouteOf(0), j.Rcpts[0], sentA(), sentB())
	}
}

// TestRouteSelectionConfirmGrant: a confirmation
// of a route outside the grant's values makes the whole patch invalid,
// so the later map entry still chooses.
func TestRouteSelectionConfirmGrant(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `route={"name":"base"}`})
	})

	grants := append(slices.Clone(outboundGrants), config.HookGrant{Path: "/envelope/to/*/route/name", Values: []string{"hub"}, Max: -1})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: grants, OnFailure: "continue"})

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Hook: "audit"}, {Map: map[string]string{"partner.test": "hub"}}}, reg)

	j := f.waitFinal(qid, settled(1))
	if j.RouteOf(0) != "hub" || len(sentA()) != 0 || len(sentB()) != 1 {
		t.Fatalf("confirmation outside the grant taken: %q %+v, base %v, hub %v", j.RouteOf(0), j.Rcpts[0], sentA(), sentB())
	}
}

// TestRouteSelectionConfirmClosed: for a recipient an earlier entry
// decided, naming the route shown again changes nothing and the rest of
// the patch applies; naming another route makes the
// whole patch invalid, so its other change is dropped too.
func TestRouteSelectionConfirmClosed(t *testing.T) {
	for _, tc := range []struct {
		route string
		want  queue.State
		sent  int
	}{{"hub", queue.StateFailed, 0}, {"base", queue.StateRelayed, 1}} {
		f := newFixture(t)
		_, a, _ := countingPeer(t)
		_, b, sentB := countingPeer(t)

		s := startScanner(t, func(body map[string]any) (int, string) {
			if body["stage"] != "route" {
				return http.StatusNoContent, ""
			}

			return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `route={"name":"` + tc.route + `"}|status="failed"`})
		})
		reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: routeGrants(), OnFailure: "continue"})

		qid := f.publish("a@example.test", message, "base", "x@partner.test")
		f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Map: map[string]string{"partner.test": "hub"}}, {Hook: "audit"}}, reg)

		j := f.waitFinal(qid, settled(1))
		if j.Rcpts[0].State != tc.want || (tc.sent > 0 && j.RouteOf(0) != "hub") || len(sentB()) != tc.sent {
			t.Fatalf("%s: %q %+v, %d sent", tc.route, j.RouteOf(0), j.Rcpts[0], len(sentB()))
		}
	}
}

// TestRouteSelectionStatelessTempfail: a scanner that
// always names hub under on_failure tempfail moves the recipient to hub
// and lets it be delivered there.
func TestRouteSelectionStatelessTempfail(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@partner.test": `route={"name":"hub"}`})
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: routeGrants(), OnFailure: "tempfail"})

	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Hook: "audit"}}, reg)

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "hub" || len(sentB()) != 1 || len(sentA()) != 0 {
		t.Fatalf("stateless scanner: %q %+v", j.RouteOf(0), j.Rcpts[0])
	}
}

// TestRouteSelectionTwoScanners: after the first
// registration chose, the second sees the chosen route, and its own
// route change makes its whole patch invalid, so its other change is
// dropped too.
func TestRouteSelectionTwoScanners(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	first := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"y@other.test": `route={"name":"hub"}`})
	})
	second := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"y@other.test": `route={"name":"base"}|status="failed"`})
	})
	sub := config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: routeGrants(), OnFailure: "continue"}
	r1, r2 := first.regAs(t, "first", sub), second.regAs(t, "second", sub)

	qid := f.publish("a@example.test", message, "base", "y@other.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, []Choice{{Hook: "first"}, {Hook: "second"}}, r1, r2)

	j := f.waitFinal(qid, settled(1))
	if j.RouteOf(0) != "hub" || j.Rcpts[0].State != queue.StateRelayed || len(sentA()) != 0 || !slices.Equal(sentB(), []string{"y@other.test"}) {
		t.Fatalf("second scanner replaced the choice: %q %+v, base %v, hub %v", j.RouteOf(0), j.Rcpts[0], sentA(), sentB())
	}

	if reqs := second.requests("route"); len(reqs) == 0 || shownRoute(reqs[0], "y@other.test") != "hub" {
		t.Fatalf("second scanner did not see the chosen route: %v", reqs)
	}
}

// TestRouteSelectionEligible: a recipient whose
// lease was lost before a result or risk marker is selected again, a
// bound one and an automatic copy never.
func TestRouteSelectionEligible(t *testing.T) {
	s := New(Config{Selection: []Choice{{Route: "hub"}}, Routes: map[string]Route{"base": {}, "hub": {}}})
	_, g := s.gens.Current()
	a := &run{s: s, g: g, l: queuewire.Lease{Route: "base", Recipients: []queuewire.LeaseRecipient{{Index: 0}, {Index: 1, Attempts: 1}, {Index: 2, Selected: true}, {Index: 3, Hidden: true}}}}

	for k, want := range []bool{true, true, false, false} {
		if got := a.eligible(k); got != want {
			t.Fatalf("recipient %d eligible %v", k, got)
		}
	}
}

// TestRouteBindWithoutSelection: without a
// selection configured, a result still binds the recipient, so a
// selection configured later never moves it.
func TestRouteBindWithoutSelection(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "450 4.2.0 busy" }}
	a := p.listen(t, "tcp", "127.0.0.1:0")

	// A deferral before DATA: no risk marker binds it, the result must.
	qid := f.publish("a@example.test", message, "base", "x@partner.test")
	f.delivererSel(map[string]Route{"base": {NextHop: a}}, nil)

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 && j.Rcpts[0].State == queue.StateDeferred }); !j.Rcpts[0].Selected || j.RouteOf(0) != "base" {
		t.Fatalf("result without selection not bound: %q %+v", j.RouteOf(0), j.Rcpts[0])
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))

	return len(p), nil
}

// TestDiscardRoute: a discard route (M5.3) reports every recipient
// delivered without a connection, while another route of the same
// deliverer still sends.
func TestDiscardRoute(t *testing.T) {
	f := newFixture(t)
	_, b, sentB := countingPeer(t)

	gone := f.publish("a@example.test", message, "void", "x@example.com", "y@example.com")
	kept := f.publish("a@example.test", message, "out", "z@partner.test")
	f.delivererSel(map[string]Route{"void": {Discard: true, NextHop: b}, "out": {NextHop: b}}, nil)

	j := f.waitFinal(gone, settled(2))
	for _, r := range j.Rcpts {
		if r.State != queue.StateDelivered || r.Reason != reasonDiscarded {
			t.Fatalf("discarded: %+v", r)
		}
	}

	if j := f.waitFinal(kept, settled(1)); j.Rcpts[0].State != queue.StateRelayed || !slices.Equal(sentB(), []string{"z@partner.test"}) {
		t.Fatalf("kept: %+v sent %v", j.Rcpts[0], sentB())
	}

	routes, err := buildRoutes(config.Config{Routes: map[string]config.Route{"void": {Transport: "discard"}, "out": {Transport: "smtp", NextHop: b, TLSPolicy: "none"}}}, config.Instance{}, nil)
	if err != nil || !routes["void"].Discard || routes["out"].Discard {
		t.Fatalf("routes %+v %v", routes, err)
	}
}

// TestDirectRoute (M14.3, draft-03 §6.6): a scanner chooses next hop, port and TLS
// beside a route. The recipient is bound to them across attempts, others keep
// the route's own, and a hop outside the network boundary, a requirement below
// the route's without relax and a login route refuse.
func TestDirectRoute(t *testing.T) {
	_, a, sentA := countingPeer(t)
	ca := testpki.NewCA(t, "direct CA")
	secure := tlsPeer(ca.Server(t, "secure.test"))
	port := secure.listen(t, "tcp", "127.0.0.1:0")
	port = port[strings.LastIndexByte(port, ':')+1:]

	var tries atomic.Int32

	secure.rcpt = func(a string) string {
		if a == "direct@x.test" && tries.Add(1) == 1 {
			return "451 4.3.0 later"
		}

		return "250 2.1.5 ok"
	}

	route := func(name, nextHop, tls string) string {
		return `route={"name":"` + name + `","nextHop":"` + nextHop + `","port":` + port + `,"mxLookup":false,"tls":` + tls + `}`
	}

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		if p := patchFor(body, map[string]string{
			"direct@x.test": route("base", "secure.test", `"verified"`), "literal@x.test": route("base", "127.0.0.1", "null"), "away@x.test": route("base", "away.test", "null"),
			"clear@x.test": `route/tls="none"`, "again@x.test": route("login", "secure.test", `"required"`),
		}); p != "" {
			return http.StatusOK, p
		}

		return http.StatusNoContent, ""
	})

	var gs []config.HookGrant
	for _, k := range []string{"name", "nextHop", "port", "mxLookup", "tls"} {
		gs = append(gs, config.HookGrant{Path: "/envelope/to/*/route/" + k, Max: -1})
	}

	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, Grants: gs, OnFailure: "continue"})

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.Retry = queue.RetryPolicy{InitialInterval: 50 * time.Millisecond, MaxInterval: time.Second, MaxAttempts: 5, MaxAge: time.Hour}
	})

	ids := map[string]queue.QueueID{}
	for _, u := range []string{"direct", "literal", "away", "plain"} {
		ids[u] = f.publish("a@example.test", message, "base", u+"@x.test")
	}

	ids["clear"] = f.publish("a@example.test", message, "strict", "clear@x.test")
	ids["again"] = f.publish("a@example.test", message, "login", "again@x.test")

	local := netip.MustParsePrefix("127.0.0.0/8")
	strict := &smtp.ClientTLS{Config: &tls.Config{RootCAs: ca.Pool(), ServerName: "secure.test", MinVersion: tls.VersionTLS12}, Required: true}

	f.delivererCfg(map[string]Route{
		"base": {NextHop: a, Networks: []netip.Prefix{local, netip.MustParsePrefix("10.0.0.0/8")}}, "strict": {NextHop: "127.0.0.1:" + port, TLS: strict}, "login": {NextHop: a, Networks: []netip.Prefix{local}, Auth: &smtp.ClientAuth{Username: "u"}},
	}, func(c *Config) {
		c.Selection, c.Hooks = []Choice{{Hook: "audit"}}, []*hookhost.Reg{reg}
		c.MX = MXConfig{Allow: func(a netip.Addr) bool { return local.Contains(a) }, Resolver: fakeDNS{addrs: map[string][]string{"secure.test": {"127.0.0.1"}, "away.test": {"10.0.0.1"}}}, Budget: time.Second, MaxAddresses: 10, MaxSessions: 5, Port: 25, STSRoots: ca.Pool()}
	})

	job := func(u string, done func(filestore.Job) bool) filestore.Job {
		t.Helper()

		return f.waitFinal(ids[u], done)
	}

	relayed := func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }

	checkDirect(t, f, ids["direct"], port, job("direct", relayed))
	job("literal", relayed)

	if j := job("away", func(j filestore.Job) bool { return j.Rcpts[0].Reason == reasonBlocked }); j.Rcpts[0].State.Final() {
		t.Errorf("a private address: %+v", j.Rcpts[0])
	}

	// The refused patches leave the routes as they are.
	job("plain", relayed)

	if j := job("clear", relayed); j.Rcpts[0].Override != "" {
		t.Errorf("below the route's requirement: %+v", j.Rcpts[0])
	}

	if j := job("again", func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" || j.Rcpts[0].State.Final() }); j.Rcpts[0].Override != "" {
		t.Errorf("a login route: %+v", j.Rcpts[0])
	}

	if got := sentA(); slices.Contains(got, "direct@x.test") || !slices.Contains(got, "plain@x.test") {
		t.Errorf("the route's own next hop got %v", got)
	}
}

// checkDirect: the recipient stays bound to the choice, and its last attempt went
// to the chosen host with a verified certificate.
func checkDirect(t *testing.T, f *fixture, id queue.QueueID, port string, j filestore.Job) {
	t.Helper()

	if want := `{"nextHop":"secure.test","port":` + port + `,"mxLookup":false,"tls":"verified"}`; j.Rcpts[0].Override != want || j.RouteOf(0) != "base" || !j.Rcpts[0].Selected {
		t.Errorf("bound to %s: %+v", j.RouteOf(0), j.Rcpts[0])
	}

	ev, _ := f.st.Contract().Events(t.Context(), id, 0, 1)
	if n := len(ev); n < 3 || !strings.Contains(ev[n-1].Evidence, "host=secure.test addr=127.0.0.1") || !strings.Contains(ev[n-1].Evidence, "auth=pkix") || !strings.Contains(ev[n-1].Evidence, "port="+port) {
		t.Errorf("history %+v", ev)
	}
}

// TestOverridden: how each property changes a route.
func TestOverridden(t *testing.T) {
	yes, no := true, false
	mx, fixed := Route{MX: true, NextHop: "mx", TLS: unverifiedTLS("", false)}, Route{NextHop: "hub.test:2525", TLS: unverifiedTLS("hub.test", true), Auth: nil}

	for name, tc := range map[string]struct {
		base Route
		o    queuewire.RouteOverride
		hop  *chosenHop
		rank string
	}{
		"domain on mx":     {mx, queuewire.RouteOverride{NextHop: "a.test"}, &chosenHop{"a.test", true, 25, false}, "opportunistic"},
		"host on mx":       {mx, queuewire.RouteOverride{NextHop: "a.test", MXLookup: &no}, &chosenHop{"a.test", false, 25, false}, "opportunistic"},
		"port on mx":       {mx, queuewire.RouteOverride{Port: 26}, &chosenHop{"", true, 26, false}, "opportunistic"},
		"host on fixed":    {fixed, queuewire.RouteOverride{NextHop: "a.test"}, &chosenHop{"a.test", false, 2525, true}, "required"},
		"lookup on fixed":  {fixed, queuewire.RouteOverride{MXLookup: &yes}, &chosenHop{"hub.test", true, 2525, true}, "required"},
		"stricter":         {fixed, queuewire.RouteOverride{TLS: "verified"}, nil, "verified"},
		"relaxed":          {fixed, queuewire.RouteOverride{TLS: "none", Relaxed: true}, nil, "none"},
		"source alone":     {fixed, queuewire.RouteOverride{SourceIP: "192.0.2.7"}, nil, "required"},
		"nothing but same": {fixed, queuewire.RouteOverride{TLS: "required"}, nil, "required"},
	} {
		if why := checkOverride(tc.base, tc.o); why != "" {
			t.Errorf("%s refused: %s", name, why)
		}

		r := overridden(tc.base, tc.o, nil)
		if (r.Hop == nil) != (tc.hop == nil) || r.Hop != nil && *r.Hop != *tc.hop || tlsRank(r) != queuewire.TLSRank(tc.rank) || r.Unpublished != tc.o.Relaxed {
			t.Errorf("%s: %+v hop %+v rank %d", name, r, r.Hop, tlsRank(r))
		}

		if tc.o.SourceIP != "" && (r.Source.V4.String() != tc.o.SourceIP || !r.Source.NoV6) {
			t.Errorf("%s: %+v", name, r.Source)
		}
	}

	for name, r := range map[string]Route{"lmtp": {NextHop: "a:24", LMTP: true}, "final": {NextHop: "a:25", FinalDelivery: true}, "socket": {NextHop: "unix:/s"}, "srsmail": {NextHop: "unix:/s", SRSMail: &SRSMail{}}, "relay": {NextHop: "a:1", Relay: &Relay{}}} {
		if checkOverride(r, queuewire.RouteOverride{Port: 26}) == "" {
			t.Errorf("%s takes direct properties", name)
		}
	}
}

// TestOverrideKeeps: a changed next hop takes neither the exception for private
// networks nor the way around the route's TLS policy map along.
func TestOverrideKeeps(t *testing.T) {
	yes := true
	r := Route{NextHop: "hub.test:2525", PolicyMap: "partners", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}

	for name, tc := range map[string]struct {
		o    queuewire.RouteOverride
		nets int
		key  string
	}{
		"port":   {queuewire.RouteOverride{Port: 26}, 1, "hub.test:26"},
		"same":   {queuewire.RouteOverride{NextHop: "HUB.test"}, 1, "HUB.test:2525"},
		"host":   {queuewire.RouteOverride{NextHop: "a.test"}, 0, "a.test:2525"},
		"lookup": {queuewire.RouteOverride{MXLookup: &yes}, 0, "hub.test:2525"},
	} {
		got := overridden(r, tc.o, nil)
		if len(got.Networks) != tc.nets || got.PolicyMap != "partners" || got.Hop.policyKey("x.test") != tc.key {
			t.Errorf("%s: networks %v, map %q asked for %q", name, got.Networks, got.PolicyMap, got.Hop.policyKey("x.test"))
		}
	}

	if checkOverride(r, queuewire.RouteOverride{TLS: "verified"}) == "" {
		t.Error("a TLS requirement beside the policy map")
	}

	mx := overridden(Route{MX: true, NextHop: "mx", PolicyMap: "partners"}, queuewire.RouteOverride{Port: 26}, nil)
	if got := mx.Hop.policyKey("x.test"); got != "x.test" {
		t.Errorf("the exchangers of the domain are asked for as %q", got)
	}

	// A partner the map does not know waits also with another next hop.
	a := &run{s: New(Config{}), g: gen{policies: map[string]lookup.Map{"partners": lookup.Static{}}}}
	if _, why := a.withPolicy(t.Context(), overridden(r, queuewire.RouteOverride{NextHop: "a.test"}, nil), "a.test:2525"); why != reasonPolicyMissing {
		t.Errorf("an unknown partner: %q", why)
	}

	if _, why := a.withPolicy(t.Context(), mx, "x.test"); why != "" {
		t.Errorf("an unknown domain: %q", why)
	}
}

// TestTransportKeys: the order of Postfix transport(5), with the address without
// its extension, and no parent domains of an address literal.
func TestTransportKeys(t *testing.T) {
	for addr, want := range map[string]string{
		"A+x@b.c.test": "a+x@b.c.test a@b.c.test b.c.test .c.test .test *", "a@c.test": "a@c.test c.test .test *",
		"a@[192.0.2.1]": "a@[192.0.2.1] [192.0.2.1] *", `"a+x y"@c.test`: `"a+x y"@c.test c.test .test *`,
	} {
		if got := strings.Join(transportKeys(addr, "+"), " "); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}

	if got := strings.Join(transportKeys("a+x@c.test", ""), " "); got != "a+x@c.test c.test .test *" {
		t.Errorf("without a delimiter: %s", got)
	}

	if got := strings.Join(senderKeys("a+x@c.test", "+"), " "); got != "a+x@c.test a@c.test @c.test" {
		t.Errorf("sender: %s", got)
	}

	for _, tc := range []struct {
		a, b string
		same bool
	}{{`"a"@c.test`, "a@C.test.", true}, {"A@c.test", "a@c.test", false}, {`"a@b"@c.test`, `"a@b"@c.test`, true}, {"a@xn--bcher-kva.test", "a@bücher.test", true}} {
		if sameMailbox(tc.a, tc.b) != tc.same {
			t.Errorf("%s and %s: same %t", tc.a, tc.b, !tc.same)
		}
	}
}

// TestOverrideBounds (M14.3): REQUIRETLS stands above a scanner's right to relax,
// and connections made for one choice serve no other.
func TestOverrideBounds(t *testing.T) {
	o := queuewire.RouteOverride{TLS: "none", Relaxed: true}

	for _, require := range []bool{false, true} {
		a := &run{l: queuewire.Lease{Route: "r", Override: o.Encode(), RequireTLS: require}, g: gen{routes: map[string]Route{"r": {NextHop: "a:25", TLS: unverifiedTLS("a", true)}}}, s: &Service{}}
		if !a.applyOverride() {
			t.Fatal("refused")
		}

		if r := a.g.routes["r"]; (r.TLS != nil) != require || r.Unpublished == require {
			t.Errorf("REQUIRETLS %t: %+v", require, r)
		}
	}

	one, two := &run{l: queuewire.Lease{Override: `{"tls":"none"}`}}, &run{l: queuewire.Lease{Override: `{"tls":"verified"}`}}
	if one.hopKey(Route{}) == two.hopKey(Route{}) || one.exchangerKey(Route{}, target{}) == two.exchangerKey(Route{}, target{}) {
		t.Error("two choices share connections")
	}
}
