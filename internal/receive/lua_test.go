package receive

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/smtp"

	"github.com/croessner/switchpost/internal/luaapi"
)

// buildLuaWorker builds cmd/switchpost-lua once and points luaProgram at
// it.
var buildLuaWorker = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "receive-lua")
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

const luaTestPolicy = `
local p = { inbound = {} }

function p.inbound.rcpt(ctx, params)
  local e = lookup.get("blocked", ctx.recipient)
  if e.status == "hit" then
    return { action = "reject", reply_key = "rcpt.denied", reason = "blocked" }
  end
  if ctx.recipient == "busy@example.test" then
    return { action = "defer", reply_key = "rcpt.lookup_unavailable", reason = "busy" }
  end
  if ctx.recipient == "loop@example.test" then
    while true do end
  end
  if ctx.recipient == "bad@example.test" then
    return { action = "reject", reason = "blocked" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_message(ctx, params)
  local changes = { { op = "add_header", name = "X-Policy", value = params.tag .. " " .. ctx.meta.binding_id } }
  for _, h in ipairs(ctx.headers) do
    if h.name == "X-Drop" then
      changes[#changes + 1] = { op = "remove_header", id = h.id }
    end
    if h.name == "Received" then
      changes[#changes + 1] = { op = "replace_header", id = h.id, value = "forged" }
    end
  end
  if #ctx.recipients < 1 or ctx.sender ~= "a@example.org" then
    return { action = "reject", reply_key = "message.denied", reason = "tagged" }
  end
  return { action = "edit", reason = "tagged", changes = changes }
end

return p
`

func luaInstance(t *testing.T, src string) func(*config.Instance) {
	t.Helper()

	if err := buildLuaWorker(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "policy.lua"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	return func(ic *config.Instance) {
		ic.LuaRoot = root
		ic.LuaPlatform = config.LuaPlatform{
			JIT:         os.Getenv("SWITCHPOST_LUA_JIT") != "",
			WorkerGrace: config.Duration(50 * time.Millisecond), StackFrames: 128, Registers: 4096, MaxIPCBytes: 131072, MaxCodeBytes: 1 << 20,
			MaxMessageCalls: 256, CPUTimeout: config.Duration(time.Second), MaxMessageCPU: config.Duration(5 * time.Second),
		}
		ic.LuaWorker = config.LuaWorker{Processes: 1, MaxWaiting: 8, MemoryBytes: 128 << 20, MaxSourceBytes: 256 << 10, CompileTimeout: config.Duration(time.Second), MaxRestarts: 3, RestartWindow: config.Duration(time.Minute)}
		ic.LuaBudget = config.LuaBudget{Timeout: config.Duration(200 * time.Millisecond), MaxInputBytes: 65536, MaxOutputBytes: 8192, MaxDepth: 8, MaxLookups: 4}

		if ic.Maps == nil {
			ic.Maps = map[string]config.LookupMap{}
		}

		ic.Maps["blocked"] = config.LookupMap{Type: "static", Entries: map[string][]string{"spam@example.test": {"1"}}}
		ic.LuaBindings = map[string]config.LuaBinding{
			"gate": {
				APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.rcpt", Mode: "enforce", OnError: "defer",
				Read: []string{"recipient"}, Required: []string{"recipient"}, Actions: []string{"reject", "defer"},
				ReplyKeys: []string{"rcpt.denied", "rcpt.lookup_unavailable"}, ReasonKeys: []string{"blocked", "busy", "ok"},
				Maps: []string{"blocked"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
			},
			"tag": {
				APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.end_of_message", Mode: "enforce", OnError: "defer",
				Read: []string{"sender", "recipients", "headers"}, Actions: []string{"edit", "reject"}, ReplyKeys: []string{"message.denied"},
				ReasonKeys: []string{"tagged"}, Operations: []string{"add_header", "remove_header", "replace_header"}, HeaderNames: []string{"X-Policy", "X-Drop"},
				ParamSchema: map[string]config.LuaParam{"tag": {Type: "string"}}, Params: map[string][]string{"tag": {"checked"}},
				Budget: config.LuaBindingBudget{MaxLookups: -1},
			},
		}
		ic.RcptRules = append([]config.RcptRule{{ID: "lua", Mode: "enforce", LuaRef: "gate"}}, ic.RcptRules...)
		ic.EndOfMessageRules = []config.StageRule{{ID: "lua", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, LuaRef: "tag"}}
	}
}

// TestLuaStages runs a Lua RCPT gate and an end-of-message edit through
// the receive role: a refusal and a lookup deferral take SwitchPost's own
// replies, a runaway script defers under its error policy without
// stopping the next call, a result without a reply key is invalid, and
// header changes reach the queued message only where granted.
func TestLuaStages(t *testing.T) {
	mutate := luaInstance(t, luaTestPolicy)
	addrs, st := pipelineWith(t, mutate, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<spam@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<busy@example.test>"), "451 4.3.0")
	expect(t, c.cmd("RCPT TO:<loop@example.test>"), "4")
	expect(t, c.cmd("RCPT TO:<bad@example.test>"), "4")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	got := sendMessage(t, c, "Subject: hi\r\nX-Drop: yes\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0")

	content := readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	header := content[:strings.Index(content, "\r\n\r\n")]

	if !strings.HasSuffix(header, "\r\nX-Policy: checked tag") || strings.Contains(header, "X-Drop") {
		t.Errorf("queued header %q", header)
	}
}

// TestLuaDKIM2Removed (M6.1): a granted change that removes DKIM2 fields
// still leaves the job marked as received with them, so a return never
// takes srsmail's classic route on their absence.
func TestLuaDKIM2Removed(t *testing.T) {
	mutate := luaInstance(t, strings.Replace(luaTestPolicy, `if h.name == "X-Drop" then`, `if h.name == "X-Drop" or h.name == "Message-Instance" then`, 1))
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)

		b := ic.LuaBindings["tag"]
		b.HeaderNames = append(b.HeaderNames, "Message-Instance")
		ic.LuaBindings["tag"] = b
	}, nil)

	for msg, want := range map[string]bool{"Message-Instance: v=1\r\nSubject: hi\r\n\r\nbody\r\n": true, "Subject: hi\r\n\r\nbody\r\n": false} {
		c := dial(t, addrs["mx"])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		got := sendMessage(t, c, msg)
		expect(t, got, "250 2.0.0")

		qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
		if content := readContent(t, st, qid); strings.Contains(content, "Message-Instance") {
			t.Fatalf("field kept: %q", content)
		}

		if j, ok := st.Job(queue.QueueID(qid)); !ok || j.Env.DKIM2 != want {
			t.Errorf("%q: dkim2 %v", msg, j.Env.DKIM2)
		}
	}
}

// TestLuaProtectedField: a change to a trace field invalidates the whole
// result, so the edit defers under on_error and nothing is queued.
func TestLuaProtectedField(t *testing.T) {
	mutate := luaInstance(t, luaTestPolicy)
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)

		b := ic.LuaBindings["tag"]
		b.HeaderNames = append(b.HeaderNames, "Received")
		ic.LuaBindings["tag"] = b
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Received: from x\r\nSubject: hi\r\n\r\nbody\r\n"), "4")

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs", n)
	}
}

// TestLuaMessageBudget: once the RCPT calls of a message have spent
// lua.max_message_calls, further RCPT calls take the error policy until
// the next MAIL, but the end-of-message binding keeps its own budget.
func TestLuaMessageBudget(t *testing.T) {
	mutate := luaInstance(t, luaTestPolicy)
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaPlatform.MaxMessageCalls = 2
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<spam@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<other@example.test>"), "4")

	got := sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0")

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
}

// TestLuaObservedIsolated: an observed binding neither spends the
// message budget nor the enforced workers; a runaway observed script
// leaves the enforced end-of-message binding working.
func TestLuaObservedIsolated(t *testing.T) {
	mutate := luaInstance(t, luaTestPolicy)
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaPlatform.MaxMessageCalls = 1
		ic.LuaWorker.MaxRestarts = 1

		b := ic.LuaBindings["gate"]
		b.Mode, b.OnError = "observe", "continue"
		ic.LuaBindings["gate"] = b
		ic.RcptRules[0].Mode = "observe"
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	for range 3 {
		expect(t, c.cmd("RCPT TO:<loop@example.test>"), "250 ")
	}

	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	// The observed calls run on the observation queue; give the
	// runaway ones time to spend the observed pool.
	time.Sleep(time.Second)

	got := sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0")

	content := readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	if !strings.Contains(content, "X-Policy: checked tag") {
		t.Errorf("end-of-message binding did not run: %q", content[:strings.Index(content, "\r\n\r\n")])
	}
}

// TestOpenLuaRefusals: an unsafe or changed script fails the
// generation before any worker starts a call.
func TestOpenLuaRefusals(t *testing.T) {
	base := func(t *testing.T) config.Instance {
		var ic config.Instance

		luaInstance(t, luaTestPolicy)(&ic)

		return ic
	}

	for name, tc := range map[string]func(t *testing.T, ic *config.Instance){
		"digest": func(_ *testing.T, ic *config.Instance) {
			b := ic.LuaBindings["gate"]
			b.SHA256 = luaapi.Digest([]byte("other"))
			ic.LuaBindings["gate"] = b
		},
		"world writable": func(t *testing.T, ic *config.Instance) {
			if err := os.Chmod(filepath.Join(ic.LuaRoot, "policy.lua"), 0o666); err != nil {
				t.Fatal(err)
			}
		},
		"symlink out": func(t *testing.T, ic *config.Instance) {
			outside := filepath.Join(t.TempDir(), "x.lua")
			if err := os.WriteFile(outside, []byte(luaTestPolicy), 0o600); err != nil {
				t.Fatal(err)
			}

			p := filepath.Join(ic.LuaRoot, "policy.lua")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}

			if err := os.Symlink(outside, p); err != nil {
				t.Fatal(err)
			}
		},
		"too large": func(_ *testing.T, ic *config.Instance) { ic.LuaWorker.MaxSourceBytes = 64 },
		"writable root": func(t *testing.T, ic *config.Instance) {
			if err := os.Chmod(ic.LuaRoot, 0o777); err != nil {
				t.Fatal(err)
			}
		},
		"writable subdirectory": func(t *testing.T, ic *config.Instance) {
			sub := filepath.Join(ic.LuaRoot, "sub")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(filepath.Join(sub, "policy.lua"), []byte(luaTestPolicy), 0o600); err != nil {
				t.Fatal(err)
			}

			if err := os.Chmod(sub, 0o770); err != nil {
				t.Fatal(err)
			}

			for name, b := range ic.LuaBindings {
				b.File = "sub/policy.lua"
				ic.LuaBindings[name] = b
			}
		},
		"missing export": func(t *testing.T, ic *config.Instance) {
			if err := os.WriteFile(filepath.Join(ic.LuaRoot, "policy.lua"), []byte("return { inbound = {} }"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ic := base(t)
			tc(t, &ic)

			if rt, err := luahost.Open("mx1", ic, nil, luareg.RoleReceive); err == nil {
				rt.Close()
				t.Fatal("generation accepted")
			}
		})
	}
}

// TestLuaEffectiveFields: sender, recipient and recipient_domain are the
// effective addresses after canonical rewriting and auth carries
// account_id (ARCHITECTURE "Common fields and types"; PR 3 review).
func TestLuaEffectiveFields(t *testing.T) {
	req := extRequest{rcpt: "old@alias.example", target: "new@example.test", facts: stageFacts{
		sessionFacts: sessionFacts{account: "acct-1"}, mech: "PLAIN", inMail: true, sender: "a@old.example", effSender: "a@new.example",
	}}

	for k, want := range map[string]any{"sender": "a@new.example", "recipient": "new@example.test", "recipient_domain": "example.test"} {
		if got, _, err := luaTransactionField(k, req); err != nil || got != want {
			t.Errorf("%s: %v %v", k, got, err)
		}
	}

	got, _, _ := luaTransactionField("auth", req)
	if m, _ := got.(map[string]any); m["account_id"] != "acct-1" || m["authenticated"] != true {
		t.Errorf("auth: %v", got)
	}

	req.target, req.facts.effSender = "", ""
	if got, _, _ := luaTransactionField("sender", req); got != "a@old.example" {
		t.Errorf("unrewritten sender: %v", got)
	}
}

// TestLuaBudgetPerTransaction: each MAIL gets a fresh budget object, so
// a late observation of the last message cannot charge the next.
func TestLuaBudgetPerTransaction(t *testing.T) {
	s := newSession(&Policy{}, "192.0.2.1:1", false)
	old := s.lua

	_ = s.Mail(context.Background(), smtp.MailFrom{Path: smtp.Path{Local: "a", Domain: "example.org"}})

	if s.lua == old || s.lua == nil {
		t.Fatal("MAIL kept the previous transaction's budget")
	}

	_ = old.admit(0, 1, time.Second)
	if err := s.lua.admit(0, 1, time.Second); err != nil {
		t.Fatalf("late charge reached the new transaction: %v", err)
	}
}

const luaListPolicy = `
local p = { inbound = {} }

function p.inbound.mail_from(ctx, params)
  if ctx.sender == "bad@example.org" then
    return { action = "reject", reply_key = "mail.sender_denied", reason = "blocked" }
  end
  for _, o in ipairs(ctx.mail_options) do
    if o == "SIZE" and ctx.sender == "size@example.org" then
      return { action = "defer", reply_key = "mail.sender_deferred", reason = "busy" }
    end
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.relay(ctx, params)
  if ctx.destination == "final" and ctx.recipient == "norelay@example.test" then
    return { action = "reject", reply_key = "rcpt.relay_denied", reason = "blocked" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_headers(ctx, params)
  if ctx.header_count < 1 or ctx.header_bytes < 1 then
    return { action = "defer", reply_key = "header.deferred", reason = "busy" }
  end
  for _, h in ipairs(ctx.headers) do
    if h.name == "X-Bad" then
      return { action = "reject", reply_key = "header.denied", reason = "blocked" }
    end
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestLuaListStages runs Lua at MAIL FROM, in the relay check and at the
// end of the headers (M3.3 WP-6b): each refusal takes SwitchPost's reply
// for its reply key, and mail the scripts let through is queued.
func TestLuaListStages(t *testing.T) {
	mutate := luaInstance(t, luaListPolicy)
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)

		gate := func(stage string, read []string, keys ...string) config.LuaBinding {
			return config.LuaBinding{
				APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: stage, Mode: "enforce", OnError: "defer",
				Read: read, Actions: []string{"reject", "defer"}, ReplyKeys: keys, ReasonKeys: []string{"blocked", "busy", "ok"},
				Budget: config.LuaBindingBudget{MaxLookups: -1},
			}
		}

		ic.LuaBindings = map[string]config.LuaBinding{
			"mail":    gate("inbound.mail_from", []string{"sender", "mail_options", "ingress"}, "mail.sender_denied", "mail.sender_deferred"),
			"relay":   gate("inbound.relay", []string{"recipient", "destination"}, "rcpt.relay_denied"),
			"headers": gate("inbound.end_of_headers", []string{"headers", "header_count", "header_bytes"}, "header.denied", "header.deferred"),
		}
		ic.RcptRules = slices.DeleteFunc(ic.RcptRules, func(r config.RcptRule) bool { return r.LuaRef != "" })
		ic.EndOfMessageRules = nil
		ic.MailFromRules = []config.MailFromRule{{ID: "lua", Mode: "enforce", LuaRef: "mail"}}
		ic.RelayRules = []config.RelayRule{
			{Mode: "enforce", LuaRef: "relay"},
			{Mode: "enforce", Action: "permit", When: config.RelayCondition{Destinations: []string{"final"}}},
		}
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "lua", Mode: "enforce", LuaRef: "headers"}}
		// The header refusal keeps its key for the footer.
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "header.denied", Text: "HD"}, {ReplyKey: "message.denied", Text: "MD"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<bad@example.org>"), "553 5.7.1")
	expect(t, c.cmd("MAIL FROM:<size@example.org> SIZE=100"), "451 4.7.1")
	expect(t, c.cmd("MAIL FROM:<size@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<norelay@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: hi\r\nX-Bad: 1\r\n\r\nbody\r\n"), "550 5.7.1 Message refused - HD")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n"), "250 2.0.0")

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

const luaCallsPolicy = `
local p = { inbound = {} }

function p.inbound.starttls(ctx, params)
  if ctx.listener == "s587" then
    return { action = "defer", reply_key = "tls.deferred", reason = "busy" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.auth_capabilities(ctx, params)
  local keep = {}
  for _, m in ipairs(ctx.mechanisms) do
    if m ~= "LOGIN" then keep[#keep + 1] = m end
  end
  return { action = "restrict", reason = "ok", mechanisms = keep }
end

function p.inbound.auth(ctx, params)
  if ctx.auth.account_id == "u-carl" then
    return { action = "reject", reply_key = "auth.invalid", reason = "blocked" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.tls_ready(ctx, params)
  return { action = "continue", reason = "ok" }
end

function p.inbound.reset(ctx, params)
  if ctx.reset_reason ~= "rset" then error("reason") end
  return { action = "continue", reason = "ok" }
end

function p.inbound.disconnect(ctx, params)
  if ctx.close_reason ~= "quit" then error("reason") end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestLuaCalls runs the inbound callbacks without a rule list through
// lua.calls (M3.3 WP-6b): STARTTLS deferred with 454, AUTH narrowed on
// EHLO and at AUTH alike, a login vetoed after a Nauthilus success, and
// the TLS, reset and disconnect notices on the observation queue.
func TestLuaCalls(t *testing.T) {
	mutate := luaInstance(t, luaCallsPolicy)
	notice := func(stage string, read ...string) config.LuaBinding {
		return config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: stage, Mode: "enforce", OnError: "continue",
			Read: read, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
	}

	addrs, ca, f, logs := authPipeline(t, "none", func(ic *config.Instance) {
		mutate(ic)

		// Exactly the narrowing call and the two AUTH gates: the enforced
		// TLS notice must not spend the budget.
		ic.LuaPlatform.MaxMessageCalls = 3

		l := ic.Listeners["s465"]
		l.AuthMechanisms = []string{"PLAIN", "LOGIN"}
		ic.Listeners["s465"] = l

		tlsGate := notice("inbound.starttls", "listener")
		tlsGate.OnError, tlsGate.Actions, tlsGate.ReplyKeys, tlsGate.ReasonKeys = "defer", []string{"defer"}, []string{"tls.deferred"}, []string{"busy", "ok"}
		narrow := notice("inbound.auth_capabilities", "mechanisms")
		narrow.OnError, narrow.Actions = "disable_auth", []string{"restrict"}
		veto := notice("inbound.auth", "auth")
		veto.OnError, veto.Actions, veto.ReplyKeys, veto.ReasonKeys = "defer", []string{"reject"}, []string{"auth.invalid"}, []string{"blocked", "ok"}

		ic.LuaBindings = map[string]config.LuaBinding{
			"tls": tlsGate, "narrow": narrow, "veto": veto,
			"ready": notice("inbound.tls_ready", "tls"), "reset": notice("inbound.reset", "reset_reason"), "bye": notice("inbound.disconnect", "close_reason"),
		}
		ic.RcptRules = slices.DeleteFunc(ic.RcptRules, func(r config.RcptRule) bool { return r.LuaRef != "" })
		ic.EndOfMessageRules = nil
		ic.LuaCalls = []config.LuaCall{
			{Stage: "inbound.starttls", BindingRef: "tls"}, {Stage: "inbound.auth_capabilities", BindingRef: "narrow"},
			{Stage: "inbound.auth", BindingRef: "veto"}, {Stage: "inbound.tls_ready", BindingRef: "ready"},
			{Stage: "inbound.reset", BindingRef: "reset"}, {Stage: "inbound.disconnect", BindingRef: "bye"},
		}
	})

	f.mu.Lock()
	f.users["carl@example.test"] = nauthilus.Verdict{Result: nauthilus.OK, Account: "u-carl", Cause: nauthilus.CauseOK}
	f.mu.Unlock()

	c := dial(t, addrs["s587"])
	c.ehlo()
	expect(t, c.cmd("STARTTLS"), "454 4.7.0")

	c = dialTLS(t, addrs["s465"], ca)
	if r := c.ehlo(); !strings.Contains(r, "250 AUTH PLAIN\r\n") {
		t.Fatalf("narrowed EHLO: %q", r)
	}

	expect(t, c.cmd("AUTH LOGIN"), "504 5.5.4")
	expect(t, c.cmd("AUTH PLAIN "+plain("carl@example.test", marker)), "535 5.7.8")
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("QUIT"), "221")

	for _, stage := range []string{"tls_ready", "reset", "disconnect"} {
		waitLog(t, logs, `msg="stage entry observed" stage=`+stage)

		if !strings.Contains(logs.String(), `msg="stage entry observed" stage=`+stage) {
			t.Fatalf("no %s notice:\n%s", stage, logs.String())
		}
	}

	if strings.Contains(logs.String(), "stage entry failed") {
		t.Fatal("a notice saw the wrong reason")
	}
}

// luaFromPolicy changes the visible sender as the Subject asks.
const luaFromPolicy = `
local p = { inbound = {} }

function p.inbound.rcpt(ctx, params)
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_message(ctx, params)
  local subject, from = "", nil
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" then subject = h.value end
    if h.name == "From" then from = h.id end
  end
  local changes = {}
  if (subject == "replace" or subject == " replace") then
    changes[1] = { op = "replace_header", id = from, value = "boss@example.test" }
  elseif (subject == "remove" or subject == " remove") then
    changes[1] = { op = "remove_header", id = from }
  elseif (subject == "sender" or subject == " sender") then
    changes[1] = { op = "add_header", name = "Sender", value = "boss@example.test" }
  end
  if #changes == 0 then
    return { action = "continue", reason = "tagged" }
  end
  return { action = "edit", reason = "tagged", changes = changes }
end

return p
`

// TestLuaFromRecheck: an end-of-message Lua edit of From or Sender on an
// authenticated submission goes through the visible sender check again,
// like a Milter edit; an untouched message passes.
func TestLuaFromRecheck(t *testing.T) {
	mutate := luaInstance(t, luaFromPolicy)
	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		mutate(ic)
		b := ic.LuaBindings["tag"]
		b.HeaderNames = []string{"From", "Sender"}
		b.Read = []string{"headers"}
		b.Params, b.ParamSchema = nil, nil
		ic.LuaBindings["tag"] = b
		ic.RelayRules = []config.RelayRule{{When: config.RelayCondition{Destinations: []string{"final"}}, Action: "permit"}}
		ic.Maps["logins"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"anna@example.test": {"u-anna"}, "boss@example.test": {"u-ben"},
		}}
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "visible", Mode: "enforce", Use: "header_sender_login", MapRef: "logins"}}
	})

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

	for _, tc := range []struct{ subject, want string }{
		{"keep", "250 "}, {"replace", "550 5.7.1"}, {"remove", "550 5.7.1"}, {"sender", "550 5.7.1"},
	} {
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		if got := sendMessage(t, c, "From: anna@example.test\r\nSubject: "+tc.subject+"\r\n\r\nbody\r\n"); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q", tc.subject, got)
		}
	}

	if n := len(st.Select(100, func(*filestore.Candidate) bool { return true })); n != 1 {
		t.Fatalf("%d jobs, want the untouched message only", n)
	}
}
