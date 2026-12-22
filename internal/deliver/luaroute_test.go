//go:build unix

package deliver

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// routePolicy selects, defers, names an ungranted route or moves on by
// the recipient domain, and checks the facts it sees.
const routePolicy = `
local p = { outbound = {} }
function p.outbound.route(ctx, params)
  if ctx.binding.bound ~= false or ctx.route.name ~= "base" or ctx.sender ~= "billing@example.test" or type(ctx.attempts) ~= "number" then
    error("route facts")
  end
  local d = ctx.recipient_domain
  if d == "partner.test" then return { action = "select", route_ref = "hub", reason = "ok" } end
  if d == "held.test" then return { action = "defer", reason = "ok" } end
  if d == "bad.test" then return { action = "select", route_ref = "nowhere", reason = "ok" } end
  if d == "own.test" then return { action = "select", route_ref = "base", reason = "ok" } end
  if d == "box.test" then return { action = "select", route_ref = "box", reason = "ok" } end
  if d == "rejected.test" and ctx.meta.binding_id == "late" then error("must not run") end
  return { action = "continue", reason = "ok" }
end
return p
`

func routeLuaInstance(t *testing.T, observe bool) config.Instance {
	t.Helper()

	ic := luaInstance(t, "route.lua", routePolicy, false)
	mode := "enforce"

	if observe {
		mode = "observe"
	}

	ic.LuaBindings["late"] = config.LuaBinding{
		APIVersion: 1, Language: "lua51", File: "route.lua", Stage: "outbound.route", Mode: mode, OnError: "defer",
		Read:    []string{"sender", "recipient", "recipient_domain", "route", "binding", "attempts", "last_result"},
		Actions: []string{"select", "defer"}, Routes: []string{"hub", "base", "box"}, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
	}
	ic.LuaBindings["pick"] = config.LuaBinding{
		APIVersion: 1, Language: "lua51", File: "route.lua", Stage: "outbound.route", Mode: mode, OnError: "defer",
		Read:    []string{"sender", "recipient", "recipient_domain", "route", "binding", "attempts", "last_result"},
		Actions: []string{"select", "defer"}, Routes: []string{"hub", "base", "box"}, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
	}

	return ic
}

// TestOutboundLuaRoute (M4.4 WP-3b): a Lua entry of smtp.route_selection
// selects a granted route for an unbound recipient, which binds it there
// without an attempt; the first concrete choice wins over a later entry;
// continue moves on to the next entry; a defer and a select of a route
// outside the grant (an invalid result, on_error defer) hold the
// recipient unbound without an attempt.
func TestOutboundLuaRoute(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	lua, err := openLua(nil, "mx1", routeLuaInstance(t, false), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	qid := f.publish("billing@example.test", message, "base", "x@partner.test", "y@other.test", "z@held.test", "w@bad.test", "v@later.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, func(c *Config) {
		c.Lua, c.Selection = lua, []Choice{{Lua: "pick"}, {Domain: "later.test", Route: "hub"}, {Domain: "partner.test", Route: "base"}}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[4].State.Final() && j.Rcpts[2].State == queue.StateDeferred && j.Rcpts[3].State == queue.StateDeferred
	})

	if got := sentA(); !slices.Equal(got, []string{"y@other.test"}) {
		t.Fatalf("base sent %v", got)
	}

	if got := sentB(); len(got) != 2 || !slices.Contains(got, "x@partner.test") || !slices.Contains(got, "v@later.test") {
		t.Fatalf("hub sent %v", got)
	}

	checkLuaRouted(t, j)
}

func checkLuaRouted(t *testing.T, j filestore.Job) {
	t.Helper()

	for _, i := range []int{2, 3} {
		r := j.Rcpts[i]
		if r.Selected || r.Reason != reasonLuaDeferred || r.Attempts != 0 {
			t.Fatalf("held recipient %d: %+v", i, r)
		}
	}

	for i, want := range map[int]string{0: "hub", 1: "base", 4: "hub"} {
		if r := j.Rcpts[i]; !r.Selected || j.RouteOf(i) != want || r.State != queue.StateRelayed {
			t.Fatalf("recipient %d: route %q, %+v", i, j.RouteOf(i), r)
		}
	}
}

// TestOutboundLuaRouteObserved: an observed binding never decides; the
// walk goes on as without it.
func TestOutboundLuaRouteObserved(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	lua, err := openLua(nil, "mx1", routeLuaInstance(t, true), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	qid := f.publish("billing@example.test", message, "base", "x@partner.test", "z@held.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, func(c *Config) {
		c.Lua, c.Selection = lua, []Choice{{Lua: "pick"}}
	})

	j := f.waitFinal(qid, settled(2))

	if len(sentB()) != 0 || len(sentA()) != 2 || j.RouteOf(0) != "base" || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("observed binding decided: %v %v %+v", sentA(), sentB(), j.Rcpts)
	}
}

// TestOutboundLuaRouteRules: a
// select of the lease's route binds it there and ends the walk; a select
// of a route gaining X-Original-To is ignored with a warning and the
// recipient stays on its route; a recipient a route-stage scanner failed
// never reaches the script behind the hook entry.
func TestOutboundLuaRouteRules(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, sentB := countingPeer(t)

	var logs syncBuffer

	log := slog.New(slog.NewTextHandler(&logs, nil))

	lua, err := openLua(nil, "mx1", routeLuaInstance(t, false), log)
	if err != nil {
		t.Fatal(err)
	}

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		if pt := patchFor(body, map[string]string{"r@rejected.test": `status="failed"|response={"code":554,"enhancedCode":"5.7.0","message":"policy"}`, "d@box.test": `status="deferred"`,
			"s@other.test": `status="deferred"`, "b@scan.test": `route={"name":"box"}|status="deferred"`}); pt != "" {
			return http.StatusOK, pt
		}

		return http.StatusNoContent, ""
	})

	grants := append(slices.Clone(outboundGrants), config.HookGrant{Path: "/envelope/to/*/route/name", Values: []string{"base", "hub", "box"}, Max: -1})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: grants, OnFailure: "tempfail"})

	qid := f.publish("billing@example.test", message, "base", "o@own.test", "x@box.test", "r@rejected.test", "d@box.test", "s@other.test", "b@scan.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}, "box": {NextHop: b, Headers: config.DeliveryHeaders{XOriginalTo: true}}}, func(c *Config) {
		c.Lua, c.Log, c.Hooks = lua, log, []*hookhost.Reg{reg}
		c.Selection = []Choice{{Lua: "pick"}, {Hook: "audit"}, {Lua: "late"}, {Domain: "own.test", Route: "hub"}}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return settled(3)(j) && j.Rcpts[3].State == queue.StateDeferred && j.Rcpts[4].State == queue.StateDeferred && j.Rcpts[5].State == queue.StateDeferred
	})

	checkLuaRouteScanned(t, j)

	if got := sentA(); len(got) != 2 || !slices.Contains(got, "o@own.test") || !slices.Contains(got, "x@box.test") || len(sentB()) != 0 {
		t.Fatalf("base sent %v, hub/box sent %v", got, sentB())
	}

	// The scanner deferred d after the ignored choice: it is bound to its
	// own route, never to the one gaining X-Original-To.
	if j.RouteOf(0) != "base" || j.RouteOf(1) != "base" || j.Rcpts[2].State != queue.StateFailed || j.RouteOf(3) != "base" {
		t.Fatalf("routes %q %q %q, rejected %+v", j.RouteOf(0), j.RouteOf(1), j.RouteOf(3), j.Rcpts[2])
	}

	checkLuaRouteLog(t, logs.String())
}

// checkLuaRouteScanned: a scanner deferred s before the Lua entry behind
// its hook, so s stays unbound for the script's next run; b's scanner
// choice of a route gaining X-Original-To is refused, so b is bound to
// its own route.
func checkLuaRouteScanned(t *testing.T, j filestore.Job) {
	t.Helper()

	if j.Rcpts[4].Selected || j.RouteOf(5) != "base" {
		t.Fatalf("s %+v, b on %q", j.Rcpts[4], j.RouteOf(5))
	}
}

func checkLuaRouteLog(t *testing.T, out string) {
	t.Helper()

	if strings.Contains(out, "must not run") || strings.Contains(out, "stage entry failed") || !strings.Contains(out, "route choice ignored: the chosen route writes X-Original-To") {
		t.Fatalf("log:\n%s", out)
	}
}

// TestOutboundLuaRouteBudget: the route calls share
// the attempt's Lua budget; a recipient past it is held by on_error
// defer and the others go on.
func TestOutboundLuaRouteBudget(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)

	ic := routeLuaInstance(t, false)
	ic.LuaPlatform.MaxMessageCalls = 2

	lua, err := openLua(nil, "mx1", ic, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	qid := f.publish("billing@example.test", message, "base", "a@one.test", "b@two.test", "c@three.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}}, func(c *Config) {
		c.Lua, c.Selection = lua, []Choice{{Lua: "pick"}}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[2].State == queue.StateDeferred
	})

	if got := sentA(); len(got) != 2 || j.Rcpts[2].Reason != reasonLuaDeferred || j.Rcpts[2].Selected {
		t.Fatalf("sent %v, third %+v", got, j.Rcpts[2])
	}
}

// TestOutboundLuaRouteHeld: a recipient the binding
// held before the first hook entry is closed: a scanner naming a route
// for it makes its whole patch invalid, so its other change is dropped
// and onFailure continue sends the mail unchanged.
func TestOutboundLuaRouteHeld(t *testing.T) {
	f := newFixture(t)
	_, a, sentA := countingPeer(t)
	_, b, _ := countingPeer(t)

	lua, err := openLua(nil, "mx1", routeLuaInstance(t, false), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "route" {
			return http.StatusNoContent, ""
		}

		if pt := patchFor(body, map[string]string{"z@held.test": `route={"name":"hub"}`, "q@other.test": `status="failed"|response={"code":554,"enhancedCode":"5.7.0","message":"policy"}`}); pt != "" {
			return http.StatusOK, pt
		}

		return http.StatusNoContent, ""
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/queue", "/envelope"}, Grants: routeGrants(), OnFailure: "continue"})

	qid := f.publish("billing@example.test", message, "base", "z@held.test", "q@other.test")
	f.delivererCfg(map[string]Route{"base": {NextHop: a}, "hub": {NextHop: b}}, func(c *Config) {
		c.Lua, c.Hooks, c.Selection = lua, []*hookhost.Reg{reg}, []Choice{{Lua: "pick"}, {Hook: "audit"}}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[1].State.Final() && j.Rcpts[0].State == queue.StateDeferred })

	if j.Rcpts[1].State != queue.StateRelayed || !slices.Equal(sentA(), []string{"q@other.test"}) || j.Rcpts[0].Reason != reasonLuaDeferred {
		t.Fatalf("patch for a held recipient applied: %+v %+v sent %v", j.Rcpts[0], j.Rcpts[1], sentA())
	}
}
