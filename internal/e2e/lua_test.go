//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const e2eLuaPolicy = `
local p = { inbound = {}, cleanup = {} }

function p.inbound.helo(ctx, params)
  return { action = "reject", reply_key = "hello.denied", reason = "observed" }
end

function p.inbound.rcpt(ctx, params)
  if lookup.get("blocked", ctx.recipient).status == "hit" then
    return { action = "reject", reply_key = "rcpt.denied", reason = "blocked" }
  end
  if ctx.recipient == "loop@example.test" then
    while true do end
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.mail_from(ctx, params)
  if ctx.sender == "blocked@example.org" then
    return { action = "reject", reply_key = "mail.sender_denied", reason = "blocked" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_headers(ctx, params)
  for _, h in ipairs(ctx.headers) do
    if h.name == "X-Lua-Block" then
      return { action = "reject", reply_key = "header.denied", reason = "blocked" }
    end
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_message(ctx, params)
  return { action = "edit", reason = "tagged",
    changes = { { op = "add_header", name = "X-Lua-Policy", value = params.tag } } }
end

function p.cleanup.before_queue(ctx, params)
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" and h.value == "cleanup-block" then
      return { action = "reject", reply_key = "message.denied", reason = "blocked" }
    end
  end
  return { action = "edit", reason = "ok",
    changes = { { op = "add_header", name = "X-Cleanup", value = ctx.message_kind } } }
end

return p
`

// TestLuaPolicy runs Lua bindings in the real role processes: receive
// starts switchpost-lua next to itself, an observed HELO refusal does
// not change the session, an RCPT gate refuses a mapped recipient with
// SwitchPost's reply, a runaway script defers under its error policy and
// the replaced worker serves the next call, a MAIL FROM gate and an
// end-of-headers gate refuse with SwitchPost's replies, the cleanup role
// runs its before_queue rule (a refusal after DATA, a sealed header),
// and the end-of-message and before_queue edits reach the mailbox.
func TestLuaPolicy(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, dir string) string {
		root := filepath.Join(dir, "lua")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, "policy.lua"), []byte(e2eLuaPolicy), 0o600); err != nil {
			t.Fatal(err)
		}

		block := fmt.Sprintf(`    lookup.maps:
      blocked:
        lookup.entries:
          "blocked@example.test": ["1"]
    lua.root: %q
    lua.platform:
      lua.jit: %t
      lua.cpu_timeout: "200ms"
    lua.worker:
      lua.processes: 1
    lua.budget:
      lua.timeout: "200ms"
    lua.bindings:
      helo:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.helo
        lua.mode: observe
        lua.on_error: continue
        lua.actions: [reject]
        lua.reply_keys: [hello.denied]
        lua.reason_keys: [observed]
      gate:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.rcpt
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [recipient]
        lua.required: [recipient]
        lua.actions: [reject]
        lua.reply_keys: [rcpt.denied]
        lua.reason_keys: [blocked, ok]
        lua.map_allowlist_ref: [blocked]
      sender:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.mail_from
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [sender]
        lua.actions: [reject]
        lua.reply_keys: [mail.sender_denied, mail.sender_deferred]
        lua.reason_keys: [blocked, ok]
      headers:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.end_of_headers
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [headers]
        lua.actions: [reject]
        lua.reply_keys: [header.denied, header.deferred]
        lua.reason_keys: [blocked, ok]
      tag:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.end_of_message
        lua.mode: enforce
        lua.on_error: defer
        lua.actions: [edit]
        lua.operations: [add_header]
        lua.header_names: [X-Lua-Policy]
        lua.reason_keys: [tagged]
        lua.param_schema:
          tag:
            lua.type: string
            lua.required: true
        lua.params:
          tag: e2e
      final:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: cleanup.before_queue
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [headers, message_kind]
        lua.actions: [reject, edit]
        lua.reply_keys: [message.denied]
        lua.reason_keys: [blocked, ok]
        lua.operations: [add_header]
        lua.header_names: [X-Cleanup]
    cleanup.before_queue_rules:
      - cleanup.lua_ref: final
    smtpd.helo_rules:
      - smtpd.lua_ref: helo
    smtpd.mail_from_rules:
      - smtpd.lua_ref: sender
    smtpd.rcpt_rules:
      - smtpd.lua_ref: gate
    smtpd.end_of_headers_rules:
      - smtpd.lua_ref: headers
    smtpd.end_of_message_rules:
      - smtpd.lua_ref: tag
    smtpd.limits:`, root, os.Getenv("SWITCHPOST_LUA_JIT") != "")

		return strings.Replace(cfg, "    smtpd.limits:", block, 1)
	})

	c := e.dial()
	expect(t, c.cmd("EHLO client.example.test"), "250")
	expect(t, c.cmd("MAIL FROM:<blocked@example.org>"), "553 5.7.1")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: lua\r\nX-Lua-Block: 1\r\n\r\nsynthetic body\r\n."), "550 5.7.1")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: cleanup-block\r\n\r\nsynthetic body\r\n."), "550 5.7.1")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<blocked@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<loop@example.test>"), "4")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: lua\r\nFrom: sender@example.org\r\n\r\nsynthetic body\r\n."), "250 2.0.0 Queued as ")
	expect(t, c.cmd("QUIT"), "221")

	got := e.lmtp.wait(t, 1)
	if len(got[0].to) != 1 || got[0].to[0] != "user@example.test" || !strings.Contains(got[0].data, "\r\nX-Lua-Policy: e2e\r\n") || !strings.Contains(got[0].data, "\r\nX-Cleanup: message\r\n") {
		t.Fatalf("mailbox delivery: to %v, content %q", got[0].to, got[0].data)
	}
}
