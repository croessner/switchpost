//go:build unix

package deliver

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// resolvePolicy keeps the backup exchanger of remote.test, defers
// held.test and names an ID it was not offered for odd.test.
const resolvePolicy = `
local p = { outbound = {} }
function p.outbound.resolve(ctx, params)
  if type(ctx.dns_status) ~= "string" or ctx.route.name ~= "internet" then error("resolve facts") end
  local d = ctx.recipient_domain
  if d == "held.test" then return { action = "defer", reason = "ok" } end
  if d == "odd.test" then return { action = "restrict", candidate_ids = { "c2", "c99" }, reason = "ok" } end
  local keep = {}
  local last = -1
  for _, c in ipairs(ctx.candidates) do
    if c.preference < last then error("order") end
    last = c.preference
    if c.host == "second.mx" then keep[#keep + 1] = c.id end
  end
  return { action = "restrict", candidate_ids = keep, reason = "ok" }
end
return p
`

// TestOutboundLuaResolve (M4.4 WP-3b): outbound.resolve sees the
// candidates in MX order and narrows them to a subset: only the backup
// exchanger is dialed. A defer and a restrict naming an ID it was not
// offered (on_error defer) defer without a connection.
func TestOutboundLuaResolve(t *testing.T) {
	for _, tc := range []struct {
		domain string
		state  queue.State
		dialed []string
	}{
		{"remote.test", queue.StateRelayed, []string{"198.51.100.3:25"}},
		{"held.test", queue.StateDeferred, nil},
		{"odd.test", queue.StateDeferred, nil},
	} {
		f := newFixture(t)
		good := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
		d := &mxDial{to: map[string]string{"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.3:25": good.listen(t, "tcp", "127.0.0.1:0")}}
		dns := fakeDNS{
			mx:    map[string]dnsres.MX{tc.domain: {Kind: dnsres.MXHosts, Hosts: hosts(10, "first.mx", 20, "second.mx")}},
			addrs: map[string][]string{"first.mx": {"198.51.100.2"}, "second.mx": {"198.51.100.3"}},
		}

		lua, err := openLua(nil, "mx1", luaInstance(t, "resolve.lua", resolvePolicy, false, "outbound.resolve"), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}

		qid := f.publish("a@example.test", message, "internet", "x@"+tc.domain)
		f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
			c.Dial, c.Lua = d.dial, lua
			c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5, Port: 25}
		})

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State == tc.state })

		d.mu.Lock()
		dialed := slices.Clone(d.dialed)
		d.mu.Unlock()

		if !slices.Equal(dialed, tc.dialed) || (tc.state == queue.StateDeferred && (j.Rcpts[0].Reason != reasonLuaDeferred || j.Rcpts[0].Attempts != 0)) {
			t.Errorf("%s: dialed %v, %+v", tc.domain, dialed, j.Rcpts[0])
		}
	}
}
