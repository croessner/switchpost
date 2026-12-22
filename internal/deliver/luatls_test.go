//go:build unix

package deliver

import (
	"crypto/tls"
	"log/slog"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

// tlsPlan returns a policy that answers outbound.tls with action and
// checks the facts it sees; want is the requirement count expected.
func tlsPlan(action, want string) string {
	return `
local p = { outbound = {} }
function p.outbound.tls(ctx, params)
  if ctx.reused ~= false or ctx.tls.encrypted ~= false or ctx.policy_sources[1] ~= "route" or #ctx.tls.requirements ~= ` + want + ` then
    error("tls facts")
  end
  return { action = "` + action + `", reason = "ok" }
end
return p
`
}

// TestOutboundLuaTLS (M4.4 WP-3b): require_tls makes STARTTLS mandatory
// on an opportunistic route: a peer without it defers as tls.unavailable
// and never gets MAIL, one with it gets the mail inside TLS; on a route
// without TLS the recipients defer as lua.deferred; a defer stops the
// session before EHLO.
func TestOutboundLuaTLS(t *testing.T) {
	ca := testpki.NewCA(t, "route CA")
	leaf := ca.Server(t, "localhost")
	may := &smtp.ClientTLS{Config: &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}

	for name, tc := range map[string]struct {
		peerTLS bool
		ct      *smtp.ClientTLS
		action  string
		want    string
		state   queue.State
		reason  string
		mails   int
	}{
		"no STARTTLS offered": {false, may, "require_tls", "0", queue.StateDeferred, "tls.unavailable", 0},
		"STARTTLS offered":    {true, may, "require_tls", "0", queue.StateRelayed, "", 1},
		"cleartext route":     {false, nil, "require_tls", "0", queue.StateDeferred, reasonLuaDeferred, 0},
		"continue":            {false, may, "continue", "0", queue.StateRelayed, "", 1},
		"defer":               {true, may, "defer", "0", queue.StateDeferred, reasonLuaDeferred, 0},
	} {
		f := newFixture(t)
		p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}

		if tc.peerTLS {
			p.tls = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}
		}

		_, port, _ := net.SplitHostPort(p.listen(t, "tcp", "127.0.0.1:0"))
		f.luaDeliverer(map[string]Route{"relay": {NextHop: "localhost:" + port, TLS: tc.ct}}, luaInstance(t, "tls.lua", tlsPlan(tc.action, tc.want), false, "outbound.tls"), slog.New(slog.DiscardHandler))

		qid := f.publish("a@example.test", message, "relay", "x@remote.test")
		r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]

		p.mu.Lock()
		mails := len(p.mails)
		p.mu.Unlock()

		if r.State != tc.state || (tc.reason != "" && r.Reason != tc.reason) || mails != tc.mails {
			t.Errorf("%s: %+v mails %d", name, r, mails)
		}
	}
}

// TestOutboundLuaTLSFacts: a verified route reports both requirements.
func TestOutboundLuaTLSFacts(t *testing.T) {
	ca := testpki.NewCA(t, "route CA")
	leaf := ca.Server(t, "localhost")

	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued"),
		tls: &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}}
	_, port, _ := net.SplitHostPort(p.listen(t, "tcp", "127.0.0.1:0"))

	ct := &smtp.ClientTLS{Config: &tls.Config{ServerName: "localhost", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
	f.luaDeliverer(map[string]Route{"secure": {NextHop: "localhost:" + port, TLS: ct}}, luaInstance(t, "tls.lua", tlsPlan("require_tls", "2"), false, "outbound.tls"), slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "secure", "a@remote.test")
	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("%+v", j.Rcpts[0])
	}
}

// mxTLSPolicy requires TLS everywhere, insists that an exchanger with a
// TLSA set names DANE as a source, and defers at stop.mx.
const mxTLSPolicy = `
local p = { outbound = {} }
function p.outbound.tls(ctx, params)
  local h = ctx.endpoint.host
  if (h == "plain.mx" or h == "bad.mx") and ctx.policy_sources[2] ~= "dane" then error("sources") end
  if h == "stop.mx" then return { action = "defer", reason = "ok" } end
  return { action = "require_tls", reason = "ok" }
end
return p
`

// TestOutboundLuaTLSMX: at an
// exchanger require_tls leaves DANE verification intact (a wrong key
// still fails), an unusable TLSA set is named as a DANE source, and a
// defer at the first exchanger ends the search without an attempt.
func TestOutboundLuaTLSMX(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "dane test CA")
	wrong, right := ca.Server(t, "bad.mx"), ca.Server(t, "good.mx")

	accept := func(string) string { return "250 2.1.5 ok" }
	bad := &peer{tls: &tls.Config{Certificates: []tls.Certificate{wrong.Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	plain := &peer{rcpt: accept, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{
		"198.51.100.1:25": bad.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.3:25": plain.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.4:25": plain.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.5:25": plain.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		secure: true,
		mx: map[string]dnsres.MX{
			"mismatch.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "bad.mx")},
			"unusable.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
			"held.test":     {Kind: dnsres.MXHosts, Hosts: hosts(10, "stop.mx", 20, "after.mx")},
		},
		addrs: map[string][]string{"bad.mx": {"198.51.100.1"}, "plain.mx": {"198.51.100.3"}, "stop.mx": {"198.51.100.4"}, "after.mx": {"198.51.100.5"}},
		tlsa: map[string][]dnsres.TLSARecord{
			"_25._tcp.bad.mx":   {eeRecord(t, right.Cert)},
			"_25._tcp.plain.mx": {{Usage: 1, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}},
		},
	}

	lua, err := openLua(nil, "mx1", luaInstance(t, "tls.lua", mxTLSPolicy, false, "outbound.tls"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	mismatch := f.publish("a@example.test", message, "internet", "x@mismatch.test")
	unusable := f.publish("a@example.test", message, "internet", "x@unusable.test")
	held := f.publish("a@example.test", message, "internet", "x@held.test")

	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial, c.Lua = d.dial, lua
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(mismatch, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].Reason != "mx.tls.dane" {
		t.Errorf("mismatch under require_tls: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(unusable, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 }); j.Rcpts[0].Reason != reasonDANEStartTLS {
		t.Errorf("unusable set: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(held, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred || j.Rcpts[0].Attempts != 0 {
		t.Errorf("held: %+v", j.Rcpts[0])
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if slices.Contains(d.dialed, "198.51.100.5:25") {
		t.Errorf("search went on after a tls defer: %v", d.dialed)
	}
}

// TestPolicySources: a secure TLSA set, usable or not, names DANE; an
// enforced MTA-STS policy names mta-sts.
func TestPolicySources(t *testing.T) {
	for _, tc := range []struct {
		p    danePolicy
		want []any
	}{
		{danePolicy{}, []any{"route"}},
		{danePolicy{encrypt: true}, []any{"route", "dane"}},
		{danePolicy{pkix: true}, []any{"route", "mta-sts"}},
	} {
		if got := (target{dane: tc.p}).policySources(); !slices.Equal(got, tc.want) {
			t.Errorf("%+v: %v", tc.p, got)
		}
	}

	if got := luaPolicySources(nil); !slices.Equal(got, []any{"route"}) {
		t.Errorf("fixed hop: %v", got)
	}
}

// TestOutboundLuaTLSBudgetWaits: the first exchanger's
// session failed before MAIL on a route with egress limits; a tls defer
// at the next exchanger defers all three as lua.deferred without an
// attempt. The reset of an earlier session's budget waits is judged by
// reading: this setup does not leave a wait behind.
func TestOutboundLuaTLSBudgetWaits(t *testing.T) {
	f := newFixture(t)
	busy := &peer{greeting: "421 4.3.2 busy"}
	plain := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}

	d := &mxDial{to: map[string]string{"198.51.100.2:25": busy.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.4:25": plain.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx:    map[string]dnsres.MX{"remote.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "busy.mx", 20, "stop.mx")}},
		addrs: map[string][]string{"busy.mx": {"198.51.100.2"}, "stop.mx": {"198.51.100.4"}},
	}

	b, err := OpenBudgets(budgetDir(t), nil, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = b.Close() })

	lua, err := openLua(nil, "mx1", luaInstance(t, "tls.lua", mxTLSPolicy, false, "outbound.tls"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	qid := f.publish("a@example.test", message, "internet", "x@remote.test", "y@remote.test", "z@remote.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true, DefaultLimits: perMinute(2)}}, func(c *Config) {
		c.Dial, c.Lua, c.Budgets = d.dial, lua, b
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[2].State == queue.StateDeferred })

	for i, r := range j.Rcpts {
		if r.Reason != reasonLuaDeferred || r.Attempts != 0 {
			t.Errorf("recipient %d: %+v", i, r)
		}
	}
}
