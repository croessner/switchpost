//go:build unix

package deliver

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

// buildLuaWorker builds cmd/switchpost-lua once and points luahost at it.
var buildLuaWorker = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "deliver-lua")
	if err != nil {
		return err
	}

	bin := filepath.Join(dir, "switchpost-lua")

	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/switchpost-lua").CombinedOutput(); err != nil {
		return &os.PathError{Op: "build", Path: string(out), Err: err}
	}

	luahost.Program = func() (string, error) { return bin, nil }

	return nil
})

// outboundPolicy defers by synthetic markers and checks the facts each
// stage sees; a wrong fact is a script error, which defers.
const outboundPolicy = `
local p = { outbound = {} }

local function ok() return { action = "continue", reason = "ok" } end
local function later() return { action = "defer", reason = "ok" } end

function p.outbound.connect(ctx, params)
  if ctx.route.name == "blocked" then return later() end
  if ctx.endpoint.port == nil or ctx.reused ~= false or ctx.binding.bound ~= false then error("connect facts") end
  return ok()
end

function p.outbound.greeting(ctx, params)
  if ctx.reply.code ~= 220 or ctx.reply.class ~= "positive" or ctx.protocol ~= "smtp" then error("greeting facts") end
  return ok()
end

function p.outbound.capabilities(ctx, params)
  return { action = "require", reason = "ok", extensions = { "PIPELINING" } }
end

function p.outbound.mail_from(ctx, params)
  if ctx.sender == "held@example.test" then return later() end
  if ctx.route.name ~= "relay" and ctx.route.name ~= "strict" then error("mail facts") end
  return ok()
end

function p.outbound.rcpt(ctx, params)
  if ctx.recipient == "b@remote.test" then return later() end
  if ctx.recipient_domain ~= "remote.test" then error("rcpt facts") end
  return ok()
end

function p.outbound.before_data(ctx, params)
  for _, r in ipairs(ctx.recipients) do
    if r.address == "late@remote.test" then return later() end
  end
  if ctx.message_bytes < 1 then error("data facts") end
  return ok()
end

function p.outbound.reply(ctx, params)
  if ctx.reply.code == nil or ctx.command == nil then error("reply facts") end
  return ok()
end

function p.outbound.delivery(ctx, params)
  if ctx.route.name == nil or #ctx.results < 1 or ctx.results[1].class == nil then error("delivery facts") end
  return ok()
end

return p
`

// strictPolicy requires DSN of the peer.
const strictPolicy = `
local p = { outbound = {} }
function p.outbound.capabilities(ctx, params)
  return { action = "require", reason = "ok", extensions = { "DSN" } }
end
return p
`

// luaInstance binds every outbound stage of file; observe binds the
// plans in observe mode.
func luaInstance(t *testing.T, file, source string, observe bool, stages ...string) config.Instance {
	t.Helper()

	if err := buildLuaWorker(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, file), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	read := map[string][]string{
		"outbound.connect": {"route", "binding", "endpoint", "reused"}, "outbound.greeting": {"endpoint", "reply", "protocol"},
		"outbound.capabilities": {"endpoint", "protocol", "capabilities", "tls"}, "outbound.mail_from": {"sender", "mail_options", "route", "protocol", "tls"},
		"outbound.rcpt": {"recipient", "recipient_domain", "rcpt_options", "route", "protocol"}, "outbound.before_data": {"recipients", "protocol", "message_bytes", "capabilities"},
		"outbound.auth":     {"endpoint", "tls", "mechanism", "reused"},
		"outbound.resolve":  {"route", "binding", "recipient_domain", "candidates", "dns_status"},
		"outbound.tls":      {"endpoint", "tls", "policy_sources", "reused"},
		"outbound.transmit": {"route", "sender", "recipients", "headers", "message_bytes", "protocol"},
		"dsn.transmit":      {"report_kind", "original_queue_id", "route", "recipient", "return_mode", "tls"},
		"outbound.reply":    {"protocol", "command", "recipient", "reply", "final"}, "outbound.delivery": {"route", "results", "elapsed_ms"},
	}

	ic := config.Instance{
		LuaRoot: root,
		LuaPlatform: config.LuaPlatform{
			JIT:         os.Getenv("SWITCHPOST_LUA_JIT") != "",
			WorkerGrace: config.Duration(50 * time.Millisecond), StackFrames: 128, Registers: 4096, MaxIPCBytes: 131072, MaxCodeBytes: 1 << 20,
			MaxMessageCalls: 64, CPUTimeout: config.Duration(time.Second), MaxMessageCPU: config.Duration(5 * time.Second),
		},
		LuaWorker:   config.LuaWorker{Processes: 1, MaxWaiting: 16, MemoryBytes: 128 << 20, MaxSourceBytes: 256 << 10, CompileTimeout: config.Duration(time.Second), MaxRestarts: 3, RestartWindow: config.Duration(time.Minute)},
		LuaBudget:   config.LuaBudget{Timeout: config.Duration(500 * time.Millisecond), MaxInputBytes: 65536, MaxOutputBytes: 8192, MaxDepth: 8, MaxLookups: 4},
		LuaBindings: map[string]config.LuaBinding{},
	}

	for _, st := range stages {
		mode, onError, actions := "enforce", "defer", []string{"defer"}

		switch {
		case st == "outbound.reply" || st == "outbound.delivery":
			mode, onError, actions = "observe", "continue", nil
		case observe:
			mode, onError = "observe", "continue"
		}

		switch st {
		case "outbound.capabilities":
			actions = append(actions, "require")
		case "outbound.resolve":
			actions = append(actions, "restrict")
		case "outbound.tls":
			actions = append(actions, "require_tls")
		}

		b := config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: file, Stage: st, Mode: mode, OnError: onError,
			Read: read[st], Actions: actions, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
		if st == "outbound.transmit" {
			b.Actions = append(b.Actions, "edit")
			b.Operations = []string{"add_header", "replace_header", "remove_header"}
			b.HeaderNames = []string{"X-Policy", "Subject", "X-Trace", "X-Sieve-Redirected-From"}
		}

		ic.LuaBindings[st] = b
		ic.LuaCalls = append(ic.LuaCalls, config.LuaCall{Stage: st, BindingRef: st})
	}

	return ic
}

var allOutbound = []string{"outbound.connect", "outbound.greeting", "outbound.capabilities", "outbound.mail_from", "outbound.rcpt", "outbound.before_data", "outbound.reply", "outbound.delivery"}

// luaDeliverer runs the deliver service with the Lua stages of ic.
func (f *fixture) luaDeliverer(routes map[string]Route, ic config.Instance, log *slog.Logger) {
	f.t.Helper()

	lua, err := openLua(nil, "mx1", ic, log)
	if err != nil {
		f.t.Fatal(err)
	}

	f.delivererCfg(routes, func(c *Config) { c.Lua, c.Log = lua, log })
}

// syncBuffer is a log sink for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.String()
}

// TestOutboundLua (M4.4 WP-3): the outbound plans defer by recipient,
// by transaction and before a connection, nothing deferred reaches the
// peer, the facts each stage sees are right, and the notices run.
func TestOutboundLua(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	var logs syncBuffer

	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}, "blocked": {NextHop: addr}}, luaInstance(t, "policy.lua", outboundPolicy, false, allOutbound...), log)

	split := f.publish("a@example.test", message, "relay", "a@remote.test", "b@remote.test")
	held := f.publish("held@example.test", message, "relay", "c@remote.test")
	late := f.publish("a@example.test", message, "relay", "late@remote.test", "d@remote.test")
	blocked := f.publish("a@example.test", message, "blocked", "e@remote.test")

	j := f.waitFinal(split, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State == queue.StateDeferred })
	if r := j.Rcpts[0]; r.State != queue.StateRelayed {
		t.Errorf("sent recipient: %+v", r)
	}

	deferred := func(name string, qid queue.QueueID, n int) {
		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[n-1].State == queue.StateDeferred })

		for k := range n {
			if r := j.Rcpts[k]; r.State != queue.StateDeferred || r.Reason != reasonLuaDeferred || r.Attempts != 0 {
				t.Errorf("%s recipient %d: %+v", name, k, r)
			}
		}
	}

	deferred("held", held, 1)
	deferred("late", late, 2)
	deferred("blocked", blocked, 1)

	if r := j.Rcpts[1]; r.Reason != reasonLuaDeferred || r.Attempts != 0 {
		t.Errorf("deferred at rcpt: %+v", r)
	}

	checkNothingDeferredSent(t, p)
	checkNotices(t, &logs)
}

// checkNothingDeferredSent: no deferred recipient or transaction
// reached the peer; one message went out.
func checkNothingDeferredSent(t *testing.T, p *peer) {
	t.Helper()

	p.mu.Lock()
	rcpts, mails, dots := slices.Clone(p.rcpts), slices.Clone(p.mails), p.dots
	p.mu.Unlock()

	for _, r := range rcpts {
		if strings.Contains(r, "<b@remote.test>") || strings.Contains(r, "<c@remote.test>") || strings.Contains(r, "<e@remote.test>") {
			t.Errorf("a deferred recipient reached the peer: %s", r)
		}
	}

	for _, m := range mails {
		if strings.Contains(m, "held@") {
			t.Errorf("a deferred transaction reached the peer: %s", m)
		}
	}

	if dots != 1 {
		t.Errorf("%d messages sent, want 1", dots)
	}
}

// checkNotices: the reply and delivery notices ran, without a failure
// and without an address in the log.
func checkNotices(t *testing.T, logs *syncBuffer) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "stage=outbound.delivery") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	out := logs.String()
	for _, want := range []string{`msg="stage entry noticed" stage=outbound.reply`, `msg="stage entry noticed" stage=outbound.delivery`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}

	// The scripts' own lines name nobody.
	var scripts strings.Builder

	for line := range strings.Lines(out) {
		if !strings.Contains(line, `msg="delivery attempt"`) {
			scripts.WriteString(line)
		}
	}

	if strings.Contains(out, "stage entry failed") || strings.Contains(scripts.String(), "remote.test") {
		t.Errorf("unexpected log:\n%s", out)
	}
}

// TestOutboundLuaRequire: a required extension the peer does not offer
// defers before MAIL; one it offers lets the mail go.
func TestOutboundLuaRequire(t *testing.T) {
	for _, dsn := range []bool{false, true} {
		f := newFixture(t)
		p := &peer{dsn: dsn, rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		f.luaDeliverer(map[string]Route{"strict": {NextHop: addr}}, luaInstance(t, "strict.lua", strictPolicy, false, "outbound.capabilities"), slog.New(slog.DiscardHandler))

		qid := f.publish("a@example.test", message, "strict", "a@remote.test")
		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })

		switch r := j.Rcpts[0]; {
		case dsn && r.State != queue.StateRelayed:
			t.Errorf("peer with DSN: %+v", r)
		case !dsn && (r.State != queue.StateDeferred || r.Reason != reasonLuaDeferred):
			t.Errorf("peer without DSN: %+v", r)
		}

		p.mu.Lock()
		mails := len(p.mails)
		p.mu.Unlock()

		if !dsn && mails != 0 {
			t.Errorf("MAIL sent to a peer without the required extension")
		}
	}
}

// TestOutboundLuaObserved: observed plans log their intent and change
// nothing.
func TestOutboundLuaObserved(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	var logs syncBuffer

	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}, "blocked": {NextHop: addr}}, luaInstance(t, "policy.lua", outboundPolicy, true,
		"outbound.connect", "outbound.mail_from", "outbound.rcpt"), slog.New(slog.NewTextHandler(&logs, nil)))

	for _, c := range []struct{ from, route, rcpt string }{{"held@example.test", "relay", "c@remote.test"}, {"a@example.test", "relay", "b@remote.test"}, {"a@example.test", "blocked", "e@remote.test"}} {
		qid := f.publish(c.from, message, c.route, c.rcpt)
		if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
			t.Errorf("%s via %s: %+v", c.rcpt, c.route, j.Rcpts[0])
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(logs.String(), "intended=defer") < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	if n := strings.Count(logs.String(), "intended=defer"); n != 3 {
		t.Errorf("%d observed deferrals, want 3:\n%s", n, logs.String())
	}
}

// tlsPolicy requires REQUIRETLS, which the peer offers only inside TLS,
// and checks that the stage saw the encrypted session.
const tlsPolicy = `
local p = { outbound = {} }
function p.outbound.capabilities(ctx, params)
  if not ctx.tls.encrypted then error("capabilities before STARTTLS") end
  return { action = "require", reason = "ok", extensions = { "REQUIRETLS" } }
end
return p
`

// TestOutboundLuaAfterSTARTTLS: on a route with TLS the capabilities
// stage sees the hello inside TLS, not the one before STARTTLS.
func TestOutboundLuaAfterSTARTTLS(t *testing.T) {
	ca := testpki.NewCA(t, "route CA")
	leaf := ca.Server(t, "localhost")

	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued"), requireTLS: true,
		tls: &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}}
	_, port, _ := net.SplitHostPort(p.listen(t, "tcp", "127.0.0.1:0"))

	ct := &smtp.ClientTLS{Config: &tls.Config{ServerName: "localhost", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
	f.luaDeliverer(map[string]Route{"secure": {NextHop: "localhost:" + port, TLS: ct}}, luaInstance(t, "tls.lua", tlsPolicy, false, "outbound.capabilities"), slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "secure", "a@remote.test")
	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("%+v", j.Rcpts[0])
	}
}

// mxPolicy defers the connection to one exchanger by its name and
// checks the dial target's facts.
const mxPolicy = `
local p = { outbound = {} }
function p.outbound.connect(ctx, params)
  if ctx.endpoint.port ~= 25 or ctx.endpoint.ip == nil then error("endpoint facts") end
  if ctx.endpoint.host == "busy.mx" then return { action = "defer", reason = "ok" } end
  return { action = "continue", reason = "ok" }
end
return p
`

// TestOutboundLuaMX: outbound.connect sees each exchanger before the
// dial; a defer stops the search without a connection, as lua.deferred.
func TestOutboundLuaMX(t *testing.T) {
	f := newFixture(t)
	good := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.3:25": good.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"remote.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "good.mx")},
			"busy.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "busy.mx", 20, "other.mx")},
		},
		addrs: map[string][]string{"good.mx": {"198.51.100.2"}, "busy.mx": {"198.51.100.3"}, "other.mx": {"198.51.100.3"}},
	}

	lua, err := openLua(nil, "mx1", luaInstance(t, "mx.lua", mxPolicy, false, "outbound.connect"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	ok := f.publish("a@example.test", message, "internet", "x@remote.test")
	busy := f.publish("a@example.test", message, "internet", "y@busy.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial, c.Lua = d.dial, lua
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(ok, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("allowed exchanger: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(busy, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred || j.Rcpts[0].Attempts != 0 {
		t.Fatalf("deferred exchanger: %+v", j.Rcpts[0])
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if slices.Contains(d.dialed, "198.51.100.3:25") {
		t.Fatalf("dialed %v", d.dialed)
	}
}

// failingPolicy fails at mail_from; enforce with on_error defer defers,
// on_error continue lets the mail go.
const failingPolicy = `
local p = { outbound = {} }
function p.outbound.mail_from(ctx, params) error("broken") end
return p
`

func TestOutboundLuaError(t *testing.T) {
	for _, onError := range []string{"defer", "continue"} {
		f := newFixture(t)
		p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		ic := luaInstance(t, "fail.lua", failingPolicy, false, "outbound.mail_from")
		b := ic.LuaBindings["outbound.mail_from"]
		b.OnError = onError
		ic.LuaBindings["outbound.mail_from"] = b

		f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, ic, slog.New(slog.DiscardHandler))

		qid := f.publish("a@example.test", message, "relay", "a@remote.test")
		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })

		switch r := j.Rcpts[0]; onError {
		case "defer":
			if r.State != queue.StateDeferred || r.Reason != reasonLuaDeferred {
				t.Errorf("on_error defer: %+v", r)
			}
		default:
			if r.State != queue.StateRelayed {
				t.Errorf("on_error continue: %+v", r)
			}
		}
	}
}

// TestOutboundLuaBudget: the enforced calls of one attempt count against
// lua.max_message_calls; the call past it fails and defers by on_error.
func TestOutboundLuaBudget(t *testing.T) {
	for calls, want := range map[int64]queue.State{4: queue.StateRelayed, 3: queue.StateDeferred} {
		f := newFixture(t)
		p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		ic := luaInstance(t, "policy.lua", outboundPolicy, false, "outbound.connect", "outbound.greeting", "outbound.mail_from", "outbound.rcpt")
		ic.LuaPlatform.MaxMessageCalls = calls
		f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, ic, slog.New(slog.DiscardHandler))

		qid := f.publish("a@example.test", message, "relay", "a@remote.test")
		if r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]; r.State != want {
			t.Errorf("%d calls: %+v", calls, r)
		}
	}
}

// slowPolicy never returns at rcpt; observed, it must not hold up the
// transaction.
const slowPolicy = `
local p = { outbound = {} }
function p.outbound.rcpt(ctx, params)
  while true do end
end
return p
`

func TestOutboundLuaObservedOffPath(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, luaInstance(t, "slow.lua", slowPolicy, true, "outbound.rcpt"), slog.New(slog.DiscardHandler))

	rcpts := make([]string, 12)
	for i := range rcpts {
		rcpts[i] = string(rune('a'+i)) + "@remote.test"
	}

	start := time.Now()
	qid := f.publish("a@example.test", message, "relay", rcpts...)
	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[len(rcpts)-1].State.Final() })

	if j.Rcpts[0].State != queue.StateRelayed || time.Since(start) > 3*time.Second {
		t.Fatalf("observed calls held up the delivery: %v %+v", time.Since(start), j.Rcpts[0])
	}
}

// TestLuaResultsFinal: deferred and uncertain outcomes stay open in the
// delivery notice.
func TestLuaResultsFinal(t *testing.T) {
	got := luaResults([]queuewire.Result{
		{Recipient: 1, Outcome: queuewire.OutcomeRelayed, Code: 250, Enhanced: "2.0.0"},
		{Recipient: 2, Outcome: queuewire.OutcomeDeferred},
		{Recipient: 3, Outcome: queuewire.OutcomeUncertain},
		{Recipient: 4, Outcome: queuewire.OutcomeFailed, Code: 550},
	})

	for i, want := range []bool{true, false, false, true} {
		if got[i].(map[string]any)["final"] != want {
			t.Errorf("result %d: %v", i, got[i])
		}
	}

	if r := got[0].(map[string]any)["reply"].(map[string]any); r["code"] != int64(250) || r["enhanced"] != "2.0.0" || r["class"] != "positive" {
		t.Errorf("reply %v", r)
	}
}

// TestLuaDeferReply: deferrals before a connection carry the local
// 451 4.7.0 in the report, like a hook deferral in the client.
func TestLuaDeferReply(t *testing.T) {
	results := luaDeferFill(make([]queuewire.Result, 2), []int{1})
	if r := results[1]; r.Code != 451 || r.Enhanced != "4.7.0" || r.Reason != reasonLuaDeferred || r.Outcome != queuewire.OutcomeDeferred || results[0].Reason != "" {
		t.Fatalf("%+v", results)
	}

	rr := luaDeferAll(1).Recipients[0]
	if m := mapResult(7, rr, false); m.Code != 451 || m.Enhanced != "4.7.0" || m.Reason != reasonLuaDeferred || m.Outcome != queuewire.OutcomeDeferred {
		t.Fatalf("%+v", m)
	}
}

// greetPolicy defers at the greeting of one exchanger: the search ends,
// the backup is not dialed.
const greetPolicy = `
local p = { outbound = {} }
function p.outbound.greeting(ctx, params)
  if ctx.endpoint.host == "first.mx" then return { action = "defer", reason = "ok" } end
  return { action = "continue", reason = "ok" }
end
return p
`

func TestOutboundLuaMXGreeting(t *testing.T) {
	f := newFixture(t)
	good := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"), "198.51.100.3:25": good.listen(t, "tcp", "127.0.0.1:0")}}
	dns := fakeDNS{
		mx:    map[string]dnsres.MX{"remote.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "first.mx", 20, "second.mx")}},
		addrs: map[string][]string{"first.mx": {"198.51.100.2"}, "second.mx": {"198.51.100.3"}},
	}

	lua, err := openLua(nil, "mx1", luaInstance(t, "greet.lua", greetPolicy, false, "outbound.greeting"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	qid := f.publish("a@example.test", message, "internet", "x@remote.test")
	f.delivererCfg(map[string]Route{"internet": {MX: true}}, func(c *Config) {
		c.Dial, c.Lua = d.dial, lua
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5}
	})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred || j.Rcpts[0].Attempts != 0 {
		t.Fatalf("%+v", j.Rcpts[0])
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if slices.Contains(d.dialed, "198.51.100.3:25") {
		t.Fatalf("backup dialed after a greeting defer: %v", d.dialed)
	}
}

// TestOutboundLuaBudgetMidRcpt: the budget runs out between RCPT hooks;
// the first recipient goes, the second defers unsent.
func TestOutboundLuaBudgetMidRcpt(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	ic := luaInstance(t, "policy.lua", outboundPolicy, false, "outbound.connect", "outbound.greeting", "outbound.mail_from", "outbound.rcpt")
	ic.LuaPlatform.MaxMessageCalls = 4
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, ic, slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "relay", "a@remote.test", "d@remote.test")
	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State == queue.StateDeferred })

	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].Reason != reasonLuaDeferred {
		t.Fatalf("%+v", j.Rcpts)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.rcpts) != 1 {
		t.Fatalf("RCPT sent: %v", p.rcpts)
	}
}

// TestOutboundLuaCopySize: before_data sees the size of the copy as
// sent, with the delivery headers, not the stored length.
func TestOutboundLuaCopySize(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	policy := `
local p = { outbound = {} }
function p.outbound.before_data(ctx, params)
  if ctx.message_bytes <= ` + strconv.Itoa(len(message)) + ` then return { action = "defer", reason = "ok" } end
  return { action = "continue", reason = "ok" }
end
return p
`
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr, Headers: config.DeliveryHeaders{DeliveredTo: true}}},
		luaInstance(t, "size.lua", policy, false, "outbound.before_data"), slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "relay", "a@remote.test")
	if r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]; r.State != queue.StateRelayed {
		t.Fatalf("%+v", r)
	}
}
