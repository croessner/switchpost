package receive

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luaapi"
)

// luaChunkPolicy refuses a body with VIRUS, defers one with LATER and
// checks that a marker deep in the message arrives with its offset. The
// sandbox has no string.find, so it scans with string.sub.
const luaChunkPolicy = `
local p = { inbound = {} }

local function has(s, w)
  local n = string.len(w)
  for i = 1, string.len(s) - n + 1 do
    if string.sub(s, i, i + n - 1) == w then return true end
  end
  return false
end

function p.inbound.body_chunk(ctx, params)
  if type(ctx.chunk) ~= "string" or type(ctx.offset) ~= "number" then error("facts") end
  if has(ctx.chunk, "DEEP") and ctx.offset < 8192 then error("offset") end
  if has(ctx.chunk, "\239\191\189") then error("cut rune") end
  if has(ctx.chunk, "VIRUS") then return { action = "reject", reply_key = "message.denied", reason = "blocked" } end
  if has(ctx.chunk, "LATER") then return { action = "defer", reply_key = "message.deferred", reason = "busy" } end
  return { action = "continue", reason = "ok" }
end

function p.inbound.end_of_message(ctx, params)
  return { action = "continue", reason = "ok" }
end

return p
`

// chunkInstance runs luaChunkPolicy as the only Lua binding, through
// lua.calls at inbound.body_chunk.
func chunkInstance(t *testing.T, mode string) func(*config.Instance) {
	t.Helper()

	mutate := luaInstance(t, luaChunkPolicy)

	return func(ic *config.Instance) {
		mutate(ic)

		onError := "defer"
		if mode == "observe" {
			onError = "continue"
		}

		ic.LuaBindings = map[string]config.LuaBinding{"scan": {
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.body_chunk", Mode: mode, OnError: onError,
			Read: []string{"chunk", "offset"}, Actions: []string{"reject", "defer"}, ReplyKeys: []string{"message.denied", "message.deferred"},
			ReasonKeys: []string{"blocked", "busy", "ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}}
		ic.RcptRules = nil
		ic.EndOfMessageRules = nil
		ic.LuaCalls = []config.LuaCall{{Stage: "inbound.body_chunk", BindingRef: "scan"}}
	}
}

// TestLuaBodyChunk (M4.4 WP-3c): inbound.body_chunk inspects the content
// while DATA streams in pieces sized to the input limit (about 10 KiB
// here) with their offsets; a
// refusal or deferral latches, the rest is drained so the session stays
// in step, and nothing is queued.
func TestLuaBodyChunk(t *testing.T) {
	addrs, st := pipelineWith(t, chunkInstance(t, "enforce"), nil)

	c := dial(t, addrs["mx"])
	c.ehlo()

	for _, tc := range []struct{ body, want string }{
		{"Subject: virus\r\n\r\nthis has a VIRUS inside\r\n", "550 5.7.1"},
		{"Subject: later\r\n\r\nLATER\r\n", "451 4.7.1"},
		{"Subject: deep\r\n\r\n" + strings.Repeat("filler line of text\r\n", 1200) + "DEEP VIRUS\r\n" + strings.Repeat("tail\r\n", 100), "550 5.7.1"},
		{"Subject: clean\r\n\r\nclean body\r\n", "250 2.0.0"},
	} {
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, tc.body), tc.want)
	}

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs, want the clean one", n)
	}
}

// TestLuaBodyChunkObserved: an observed binding changes nothing.
func TestLuaBodyChunkObserved(t *testing.T) {
	addrs, st := pipelineWith(t, chunkInstance(t, "observe"), nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: virus\r\n\r\nVIRUS\r\n"), "250 2.0.0")

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// TestLuaBodyChunkBudget: chunk calls spend their own bucket; once it is
// spent, the next piece takes the binding's error policy (defer), while
// a message within it passes.
func TestLuaBodyChunkBudget(t *testing.T) {
	mutate := chunkInstance(t, "enforce")
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaPlatform.MaxMessageCalls = 2
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: long\r\n\r\n"+strings.Repeat("filler line of text\r\n", 2400)), "451 4.7.1")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: short\r\n\r\n"+strings.Repeat("filler line of text\r\n", 400)), "250 2.0.0")

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// TestLuaBodyChunkOwnBucket: chunk calls past their spent bucket follow
// lua.on_error continue, and the end-of-message binding still has its
// own budget (M4.4 WP-3c).
func TestLuaBodyChunkOwnBucket(t *testing.T) {
	mutate := chunkInstance(t, "enforce")
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaPlatform.MaxMessageCalls = 2

		scan := ic.LuaBindings["scan"]
		scan.OnError = "continue"
		ic.LuaBindings["scan"] = scan
		ic.LuaBindings["end"] = config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.end_of_message", Mode: "enforce", OnError: "defer",
			Actions: []string{"reject"}, ReplyKeys: []string{"message.denied"}, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
		ic.EndOfMessageRules = []config.StageRule{{ID: "lua", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, LuaRef: "end"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Subject: long\r\n\r\n"+strings.Repeat("filler line of text\r\n", 2400)), "250 2.0.0")

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// TestLuaBodyChunkDisconnect: a client gone in the middle of a piece is a
// broken DATA, never a short last piece, so nothing is queued (RFC 5321 §4.1.1.4).
func TestLuaBodyChunkDisconnect(t *testing.T) {
	addrs, st := pipelineWith(t, chunkInstance(t, "enforce"), nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	if _, err := c.c.Write([]byte("Subject: cut\r\n\r\npartial body\r\n")); err != nil {
		t.Fatal(err)
	}

	_ = c.c.Close()

	time.Sleep(300 * time.Millisecond)

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs from a broken DATA", n)
	}
}

// TestChunkSize: the piece follows the smallest input limit with room for
// JSON escapes and meta, never below the floor.
func TestChunkSize(t *testing.T) {
	r := &rules{calls: map[string][]luaCall{}}
	if got := r.chunkSize(); got != maxBodyChunk {
		t.Fatalf("no calls: %d", got)
	}

	for _, limit := range []int64{65536, 8192, 1024} {
		r.calls["inbound.body_chunk"] = append(r.calls["inbound.body_chunk"], luaCall{ext: &extEntry{ext: &luaEntry{b: luaapi.Binding{MaxInput: limit}}}})
	}

	if got := r.chunkSize(); got != MinBodyChunk {
		t.Fatalf("tiny limit: %d", got)
	}

	r.calls["inbound.body_chunk"] = r.calls["inbound.body_chunk"][:1]
	r.calls["inbound.body_chunk"] = append(r.calls["inbound.body_chunk"], luaCall{ext: &extEntry{ext: &luaEntry{b: luaapi.Binding{MaxInput: 16384}}}})

	if got := r.chunkSize(); got != (16384-ChunkOverhead)/6 {
		t.Fatalf("16 KiB limit: %d", got)
	}

	// An observed call never shrinks the enforced pieces, but decides
	// them when it is alone.
	r.calls["inbound.body_chunk"] = []luaCall{
		{mode: "observe", ext: &extEntry{ext: &luaEntry{b: luaapi.Binding{MaxInput: 8192}}}},
		{mode: "enforce", ext: &extEntry{ext: &luaEntry{b: luaapi.Binding{MaxInput: 65536}}}},
	}

	if got := r.chunkSize(); got != (65536-ChunkOverhead)/6 {
		t.Fatalf("mixed: %d", got)
	}

	r.calls["inbound.body_chunk"] = r.calls["inbound.body_chunk"][:1]
	if got := r.chunkSize(); got != MinBodyChunk {
		t.Fatalf("observed alone: %d", got)
	}
}

// TestLuaBodyChunkEdges: under the default input limit a
// piece of octets JSON escapes six-fold still reaches the script, a
// marker across a piece boundary is seen through the overlap, and a
// piece never ends inside a UTF-8 sequence.
func TestLuaBodyChunkEdges(t *testing.T) {
	addrs, st := pipelineWith(t, chunkInstance(t, "enforce"), nil)
	size := (65536 - ChunkOverhead) / 6

	lines := func(fill string, n int) string {
		var b strings.Builder

		for b.Len() < n {
			b.WriteString(strings.Repeat(fill, 49) + "\r\n")
		}

		return b.String()
	}

	head := "Subject: s\r\n\r\n"
	pad := lines("a", size-len(head)-200)
	straddle := head + pad + strings.Repeat("b", size-len(head)-len(pad)-2) + "VIRUS\r\n"

	c := dial(t, addrs["mx"])
	c.ehlo()

	for _, tc := range []struct{ name, body, want string }{
		{"escaped", head + "VIRUS\r\n" + lines("<", 3*size), "550 5.7.1"},
		{"straddle", straddle, "550 5.7.1"},
		{"utf8", head + lines("ä", 3*size), "250 2.0.0"},
	} {
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		if got := sendMessage(t, c, tc.body); !strings.HasPrefix(got, tc.want) {
			t.Fatalf("%s: %q", tc.name, got)
		}
	}

	if n := len(st.Candidates(100)); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// TestLuaBodyChunkMixed: an observed call with a small
// input limit neither spends the enforced calls' budget nor shrinks their
// pieces, so the enforced scanner still sees a marker in the second piece.
func TestLuaBodyChunkMixed(t *testing.T) {
	mutate := chunkInstance(t, "enforce")
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaPlatform.MaxMessageCalls = 2

		watch := ic.LuaBindings["scan"]
		watch.Mode, watch.OnError, watch.Budget.MaxInputBytes = "observe", "continue", 8192
		ic.LuaBindings["watch"] = watch
		ic.LuaCalls = append([]config.LuaCall{{Stage: "inbound.body_chunk", BindingRef: "watch"}}, ic.LuaCalls...)
	}, nil)

	size := (65536 - ChunkOverhead) / 6
	body := "Subject: s\r\n\r\n" + strings.Repeat("filler line of text\r\n", size/21+10) + "VIRUS\r\n"

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, body), "550 5.7.1")

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs", n)
	}
}

// TestSubPieces: observed sub-pieces overlap by a
// quarter, cover the piece and never cut a UTF-8 sequence.
func TestSubPieces(t *testing.T) {
	piece := []byte(strings.Repeat("ä", 3000) + "VIRUS")
	w := subPieces(piece, 1024)

	if w[0][0] != 0 || w[len(w)-1][1] != len(piece) {
		t.Fatalf("not covered: %v", w)
	}

	for i, x := range w {
		if x[1]-x[0] > 1024 || !utf8.Valid(piece[x[0]:x[1]]) {
			t.Fatalf("window %d %v", i, x)
		}

		if i > 0 && x[0] >= w[i-1][1]-200 {
			t.Fatalf("no overlap at %d: %v %v", i, w[i-1], x)
		}
	}

	found := false
	for _, x := range w {
		found = found || strings.Contains(string(piece[x[0]:x[1]]), "VIRUS")
	}

	if !found {
		t.Fatal("marker cut")
	}
}

// TestLuaBodyChunkPrepared: a listener with smtpd.prepared runs no
// inbound.body_chunk call; the same content is refused elsewhere.
func TestLuaBodyChunkPrepared(t *testing.T) {
	chunk := chunkInstance(t, "enforce")
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		chunk(ic)
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true, PreparedClients: []string{"127.0.0.1/32"}}
	}, nil)

	for name, want := range map[string]string{"prepared": "250 2.0.0", "mx": "550 5.7.1"} {
		c := dial(t, addrs[name])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, "Subject: virus\r\n\r\nVIRUS\r\n"), want)
	}
}
