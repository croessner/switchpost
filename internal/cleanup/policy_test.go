//go:build unix

package cleanup

import (
	"bytes"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// buildLuaWorker builds cmd/switchpost-lua once and points luahost at it.
var buildLuaWorker = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "cleanup-lua")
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

const cleanupPolicy = `
local p = { cleanup = {} }

function p.cleanup.before_queue(ctx, params)
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" and h.value == "block" then
      return { action = "reject", reply_key = "message.denied", reason = "ok" }
    end
    if h.name == "Subject" and h.value == "remove" then
      local out = {}
      for _, r in ipairs(ctx.recipients or {}) do
        if r.address == "bad@example.test" then out[#out + 1] = { op = "remove_recipient", id = r.id } end
      end
      if #out == 0 then return { action = "continue", reason = "ok" } end
      return { action = "edit", reason = "ok", changes = out }
    end
    if h.name == "Subject" and h.value == "addbcc" then
      return { action = "edit", reason = "ok", changes = { { op = "add_header", name = "Bcc", value = "hidden@example.test" } } }
    end
    if h.name == "Subject" and h.value == "addtls" then
      return { action = "edit", reason = "ok", changes = { { op = "add_header", name = "TLS-Required", value = "No" } } }
    end
    if h.name == "Subject" and h.value == "addmime" then
      return { action = "edit", reason = "ok", changes = { { op = "add_header", name = "Content-Type", value = "multipart/mixed; boundary=xx" } } }
    end
    if h.name == "Subject" and h.value == "keep" then
      return { action = "continue", reason = "ok" }
    end
    if h.name == "X-Drop" then
      return { action = "edit", reason = "ok", changes = { { op = "remove_header", id = h.id } } }
    end
  end
  if ctx.origin ~= "external" or ctx.ingress ~= "smtp" or ctx.message_kind ~= "message" or ctx.sender ~= "sender@example.test" then
    error("facts")
  end
  return { action = "edit", reason = "ok", changes = { { op = "add_header", name = "X-Local-Review", value = "yes" } } }
end

function p.cleanup.committed(ctx, params)
  if ctx.origin ~= "external" or ctx.recipient_count ~= 1 or not ctx.meta.queue_id then error("facts") end
  return { action = "continue", reason = "ok" }
end

return p
`

// slowPolicy spins on the subject "slow" and continues otherwise.
const slowPolicy = `
local p = { cleanup = {} }

function p.cleanup.before_queue(ctx, params)
  for _, h in ipairs(ctx.headers or {}) do
    if h.name == "Subject" and h.value == "boom" then
      error("synthetic script error")
    end
    if h.name == "Subject" and h.value == "slow" then
      local x = 0
      while true do x = x + 1 end
    end
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// luaCleanup starts cleanup with the before_queue list: a static defer for
// delivery reports, then the Lua rule; plus a committed notice.
func luaCleanup(t *testing.T, dir, qs string, stagingMax int64, opts ...func(*config.Instance, *Config)) (*fixture, func() string, string) {
	t.Helper()

	if err := buildLuaWorker(); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "policy.lua"), []byte(cleanupPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "slow.lua"), []byte(slowPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	binding := func(stage, mode string, read, actions []string) config.LuaBinding {
		return config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: stage, Mode: mode, OnError: "defer",
			Read: read, Actions: actions, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
	}

	final := binding("cleanup.before_queue", "enforce", []string{"headers", "origin", "ingress", "message_kind", "sender"}, []string{"reject", "edit"})
	final.ReplyKeys, final.Operations, final.HeaderNames = []string{"message.denied"}, []string{"add_header", "remove_header"}, []string{"X-Local-Review", "X-Drop", "Bcc", "TLS-Required", "Content-Type"}
	committed := binding("cleanup.committed", "observe", []string{"origin", "recipient_count"}, nil)
	committed.OnError = "continue"

	ic := config.Instance{
		LuaRoot: root,
		LuaPlatform: config.LuaPlatform{
			JIT:         os.Getenv("SWITCHPOST_LUA_JIT") != "",
			WorkerGrace: config.Duration(50 * time.Millisecond), StackFrames: 128, Registers: 4096, MaxIPCBytes: 131072, MaxCodeBytes: 1 << 20,
			MaxMessageCalls: 8, CPUTimeout: config.Duration(time.Second), MaxMessageCPU: config.Duration(5 * time.Second),
		},
		LuaWorker:   config.LuaWorker{Processes: 1, MaxWaiting: 8, MemoryBytes: 128 << 20, MaxSourceBytes: 256 << 10, CompileTimeout: config.Duration(time.Second), MaxRestarts: 3, RestartWindow: config.Duration(time.Minute)},
		LuaBudget:   config.LuaBudget{Timeout: config.Duration(500 * time.Millisecond), MaxInputBytes: 65536, MaxOutputBytes: 8192, MaxDepth: 8, MaxLookups: 4},
		LuaBindings: map[string]config.LuaBinding{"final": final, "committed": committed},
		LuaCalls:    []config.LuaCall{{Stage: "cleanup.committed", BindingRef: "committed"}},
		BeforeQueueRules: []config.CleanupRule{
			{Action: "defer", When: config.CleanupCondition{MessageKinds: []string{"dsn"}}},
			{LuaRef: "final"},
		},
	}

	for _, o := range opts {
		o(&ic, nil)
	}

	rt, err := luahost.Open("mx1", ic, nil, luareg.RoleCleanup)
	if err != nil {
		t.Fatal(err)
	}

	var (
		logs bytes.Buffer
		mu   sync.Mutex
	)

	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()

		return logs.Write(p)
	}), nil))

	policy := NewPolicy(ic, rt, log)
	t.Cleanup(policy.Close)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	f := newCleanup(t, dir, qs, func(c *Config) {
		c.Policy, c.StagingDir, c.StagingMax = policy, staging, stagingMax
		for _, o := range opts {
			o(nil, c)
		}
	})

	read := func() string {
		mu.Lock()
		defer mu.Unlock()

		return logs.String()
	}

	return f, read, staging
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }

// sendStaged sends one message and returns cleanup's refusal reason,
// or the queue ID of a release.
func sendStaged(t *testing.T, r *receiver, body string, opts ...func(*cleanupwire.Begin)) (qid, reason string) {
	t.Helper()

	b := begin("one@example.test")
	b.Ingress = "smtp"

	for _, o := range opts {
		o(&b)
	}

	r.send(cleanupwire.OpBegin, b)

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin: %q", m.Op)
	}

	r.content(body, 0)

	m := r.read()

	switch m.Op {
	case cleanupwire.OpReleased:
		var rel cleanupwire.Released

		_ = ipc.DecodeBody(m, &rel)

		return rel.QueueID, ""
	case cleanupwire.OpError:
		var e cleanupwire.Error

		_ = ipc.DecodeBody(m, &e)

		return "", e.Code + "/" + e.Reason
	default:
		t.Fatalf("outcome %q", m.Op)

		return "", ""
	}
}

// TestBeforeQueueLua: a granted header change is sealed behind the
// Received field, a Lua reject and a static defer for a delivery report
// refuse after a durable abort, nothing stays in staging, and the
// committed notice runs after the release (M3.3 WP-6c).
// headerMark: the header mark follows the sealed header section (M3.6
// WP-3b).
// queuedTLS reports a stored job with the TLS-Required tag as want.
func queuedTLS(st *filestore.Store, q string, want bool) bool {
	j, ok := st.Job(queue.QueueID(q))

	return ok && j.Env.TLSOptional == want
}

// prependMark: PREPEND fields count in the sealed header too (M5).
func prependMark(t *testing.T, r *receiver, st *filestore.Store) {
	t.Helper()

	pre := func(f string) func(*cleanupwire.Begin) { return func(b *cleanupwire.Begin) { b.Prepend = []string{f} } }

	if q, _ := sendStaged(t, r, "Subject: keep\r\nTLS-Required: No\r\n\r\nbody\r\n", pre("TLS-Required: Yes")); !queuedTLS(st, q, false) {
		t.Fatal("prepended second field kept the tag")
	}

	if q, _ := sendStaged(t, r, "Subject: keep\r\n\r\nbody\r\n", pre("TLS-Required: No")); !queuedTLS(st, q, true) {
		t.Fatal("prepended field not seen")
	}

	// A message left empty by the binding still gets the fields.
	if q, why := sendStaged(t, r, "X-Drop: 1\r\n", pre("TLS-Required: No")); !queuedTLS(st, q, true) {
		t.Fatal("emptied message lost its fields", q, why)
	}

	// A leading continuation line is body, not part of the field above.
	if q, _ := sendStaged(t, r, "\tTLS-Required: Yes\r\n", pre("TLS-Required: No")); !queuedTLS(st, q, true) {
		t.Fatal("leading line joined the prepended field")
	}
}

func headerMark(t *testing.T, r *receiver, st *filestore.Store, ascii string) {
	t.Helper()

	if j, ok := st.Job(queue.QueueID(ascii)); !ok || j.Env.UTF8Header {
		t.Fatalf("ASCII header marked: %+v", j.Env)
	}

	q, _ := sendStaged(t, r, "Subject: Gr\u00fc\u00dfe\r\n\r\nbody\r\n")
	if j, ok := st.Job(queue.QueueID(q)); !ok || !j.Env.UTF8Header {
		t.Fatalf("UTF-8 header not marked: %+v", j.Env)
	}

	// The TLS-Required tag follows the sealed header section, changed or
	// not (RFC 8689 §4.1).
	for _, subject := range []string{"x", "addbcc", "keep"} {
		q, _ = sendStaged(t, r, "Subject: "+subject+"\r\nTLS-Required: No\r\n\r\nbody\r\n")
		if j, ok := st.Job(queue.QueueID(q)); !ok || !j.Env.TLSOptional {
			t.Fatalf("%s: tag lost: %+v", subject, j.Env)
		}
	}

	prependMark(t, r, st)

	// A binding that adds the field tags the message; one that makes it
	// a second field untags it.
	for body, want := range map[string]bool{
		"Subject: addtls\r\n\r\nbody\r\n":                           true,
		"Subject: addtls\r\nTLS-Required: No\r\n\r\nbody\r\n":       false,
		"Subject: keep\r\n\r\nbody\r\n":                             false,
		"Subject: keep\r\nTLS-Required: No\r\nTLS-Required: No\r\n": false,
	} {
		q, _ = sendStaged(t, r, body)
		if j, ok := st.Job(queue.QueueID(q)); !ok || j.Env.TLSOptional != want {
			t.Fatalf("%q: %+v", body, j.Env)
		}
	}

	// A binding that makes the body multipart exposes its parts' UTF-8
	// headers (RFC 6532 §3.7).
	q, _ = sendStaged(t, r, "Subject: addmime\r\n\r\n--xx\r\nX-N: \u00fc\r\n\r\nbody\r\n--xx--\r\n")
	if j, ok := st.Job(queue.QueueID(q)); !ok || !j.Env.UTF8Header {
		t.Fatalf("part header exposed by a binding not marked: %+v", j.Env)
	}

	// A body part's UTF-8 header survives a header change (RFC 6532 §3.7).
	q, _ = sendStaged(t, r, "Subject: x\r\nContent-Type: multipart/mixed; boundary=xx\r\n\r\n--xx\r\nX-N: \u00fc\r\n\r\nbody\r\n--xx--\r\n")
	if j, ok := st.Job(queue.QueueID(q)); !ok || !j.Env.UTF8Header {
		t.Fatalf("UTF-8 part header not marked: %+v", j.Env)
	}
}

func TestBeforeQueueLua(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, logs, staging := luaCleanup(t, dir, qs, 1<<20)
	r := f.dial()

	qid, reason := sendStaged(t, r, message)
	if reason != "" {
		t.Fatalf("plain message refused: %s\n%s", reason, logs())
	}

	got := readAll(t, st, qid)
	if !strings.HasPrefix(got, "Received: ") || !strings.HasSuffix(got, "Subject: synthetic\r\nX-Local-Review: yes\r\n\r\nbody\r\n") {
		t.Fatalf("sealed content %q", got)
	}

	headerMark(t, r, st, qid)

	qid, _ = sendStaged(t, r, "X-Drop: 1\r\nSubject: s\r\n\r\nbody\r\n")
	if got := readAll(t, st, qid); !strings.HasSuffix(got, "\r\nSubject: s\r\n\r\nbody\r\n") || strings.Contains(got, "X-Drop") {
		t.Fatalf("removed field still sealed: %q", got)
	}

	before := len(st.Candidates(100))

	if _, reason := sendStaged(t, r, "Subject: block\r\n\r\nbody\r\n"); reason != "content/cleanup.policy_denied" {
		t.Fatalf("Lua reject: %q", reason)
	}

	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n"
	if _, reason := sendStaged(t, r, dsn); reason != "content/cleanup.policy_deferred" {
		t.Fatalf("delivery report: %q", reason)
	}

	if after := len(st.Candidates(100)); after != before {
		t.Fatalf("a refused message was published: %d candidates, want %d", after, before)
	}

	// The staging file of a refused message is removed after the reply,
	// so wait for it rather than race the cleanup.
	deadline := time.Now().Add(5 * time.Second)
	for entries, _ := os.ReadDir(staging); len(entries) != 0; entries, _ = os.ReadDir(staging) {
		if time.Now().After(deadline) {
			t.Fatalf("staging not empty: %d files", len(entries))
		}

		time.Sleep(10 * time.Millisecond)
	}

	deadline = time.Now().Add(5 * time.Second)
	for !strings.Contains(logs(), "stage=committed") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	if l := logs(); !strings.Contains(l, `msg="stage entry observed" stage=committed`) || strings.Contains(l, "stage entry failed") {
		t.Fatalf("committed notice:\n%s", l)
	}
}

// TestBeforeQueueNoBcc: a copy receive stripped of Bcc fields
// (smtpd.remove_bcc) never gets one back from a binding; any other
// message may (M4.2 WP-1).
func TestBeforeQueueNoBcc(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, _ := luaCleanup(t, dir, qs, 1<<20)
	r := f.dial()

	qid, _ := sendStaged(t, r, "Subject: addbcc\r\n\r\nbody\r\n")
	if !strings.Contains(readAll(t, st, qid), "\r\nBcc: hidden@example.test\r\n") {
		t.Fatal("binding change not sealed")
	}

	before := len(st.Candidates(100))
	noBcc := func(b *cleanupwire.Begin) { b.Ingress, b.NoBcc = "submission", true }

	if _, reason := sendStaged(t, r, "Subject: addbcc\r\n\r\nbody\r\n", noBcc); reason != "content/cleanup.policy_deferred" {
		t.Fatalf("Bcc added to a copy without Bcc: %q", reason)
	}

	if after := len(st.Candidates(100)); after != before {
		t.Fatalf("published: %d candidates, want %d", after, before)
	}
}

// TestBeforeQueueStagingFull: a message beyond cleanup.staging.max_bytes
// is refused for now after a durable abort, never published.
func TestBeforeQueueStagingFull(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, _ := luaCleanup(t, dir, qs, 16)
	r := f.dial()

	if _, reason := sendStaged(t, r, message); reason != "content/cleanup.staging_full" {
		t.Fatalf("staging full: %q", reason)
	}

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("published %d", n)
	}
}

// TestPrepareStaging: the role creates the staging directory and removes
// what a crash left behind, keeping unrelated files.
func TestPrepareStaging(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "staging")
	if err := prepareStaging(dir); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"msg-123", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := prepareStaging(dir); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(dir, "msg-123")); !os.IsNotExist(err) {
		t.Fatal("a staged leftover survived the start")
	}

	if _, err := os.Stat(filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
}

// TestMessageKind: only a delivery-status report is dsn.
func TestMessageKind(t *testing.T) {
	for in, want := range map[string]string{
		"Content-Type: multipart/report; report-type=delivery-status; boundary=x\r\n\r\n":         "dsn",
		"Content-Type: multipart/report;\r\n report-type=\"Delivery-Status\"; boundary=x\r\n\r\n": "dsn",
		"Content-Type: multipart/report; report-type=disposition-notification\r\n\r\n":            "message",
		"Subject: s\r\n\r\n": "message",
	} {
		fields, _, ok := splitHeader([]byte(in), true)
		if got := messageKind(fields); !ok || got != want {
			t.Errorf("%q: %s (section %v), want %s", in, got, ok, want)
		}
	}
}

// TestBeforeQueueHandoffBound: the list ends within half the handoff
// timeout after the end frame. An observed binding that would continue
// after its own timeout instead makes the message refused for now after
// a durable abort, so receive never gives up on a message that is
// published later.
func TestBeforeQueueHandoffBound(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, logs, _ := luaCleanup(t, dir, qs, 1<<20, func(ic *config.Instance, c *Config) {
		switch {
		case ic != nil:
			slow := ic.LuaBindings["final"]
			slow.File, slow.Mode, slow.OnError, slow.Read, slow.Actions = "slow.lua", "observe", "continue", []string{"headers"}, nil
			slow.ReplyKeys, slow.Operations, slow.HeaderNames = nil, nil, nil
			ic.LuaBindings["slow"] = slow
			// Only the observed rule: without the bound its failure would
			// continue to the default permit.
			ic.BeforeQueueRules = []config.CleanupRule{{LuaRef: "slow", Mode: "observe"}}
		case c != nil:
			// Half of it lies below lua.budget.timeout (500ms).
			c.HandoffTimeout = 400 * time.Millisecond
		}
	})
	r := f.dial()

	if _, reason := sendStaged(t, r, "Subject: slow\r\n\r\nbody\r\n"); reason != "content/cleanup.policy_deferred" {
		t.Fatalf("slow list: %q\n%s", reason, logs())
	}

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("published %d after the handoff bound", n)
	}

	// A script error well before the bound keeps the observed binding's
	// error policy: the message is released.
	if _, reason := sendStaged(t, r, "Subject: boom\r\n\r\nbody\r\n"); reason != "" {
		t.Fatalf("observed script error changed the outcome: %q\n%s", reason, logs())
	}
}

// TestBeforeQueueOwnLimit (M10.3): smtpd.before_queue ends an enforced call
// with a deferral, whatever its on_error, and lets a message pass that only
// an observed call held up.
func TestBeforeQueueOwnLimit(t *testing.T) {
	for mode, want := range map[string]string{"enforce": "content/cleanup.policy_deferred", "observe": ""} {
		dir := shortDir(t)
		qs, _ := realQueue(t, dir)
		f, logs, _ := luaCleanup(t, dir, qs, 1<<20, func(ic *config.Instance, c *Config) {
			switch {
			case ic != nil:
				slow := ic.LuaBindings["final"]
				slow.File, slow.Mode, slow.OnError, slow.Read, slow.Actions = "slow.lua", mode, "continue", []string{"headers"}, nil
				slow.ReplyKeys, slow.Operations, slow.HeaderNames = nil, nil, nil
				// Far above the limit under test, so that a slow host cannot blur them.
				slow.Budget.Timeout = config.Duration(5 * time.Second)
				ic.LuaBindings["slow"] = slow
				ic.BeforeQueueRules = []config.CleanupRule{{LuaRef: "slow", Mode: mode}}
			case c != nil:
				c.HandoffTimeout, c.BeforeQueue = 20*time.Second, 200*time.Millisecond
			}
		})

		start := time.Now()

		if _, reason := sendStaged(t, f.dial(), "Subject: slow\r\n\r\nbody\r\n"); reason != want {
			t.Errorf("%s: %q, want %q\n%s", mode, reason, want, logs())
		}

		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%s: %s, past the limit", mode, took)
		}
	}
}

// TestStagingFailureKeepsContentOutcome: when the staging file cannot be
// created, a content whose end frame does not match is still answered as
// aborted, never as a staging failure.
func TestStagingFailureKeepsContentOutcome(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, staging := luaCleanup(t, dir, qs, 1<<20)

	if err := os.Remove(staging); err != nil {
		t.Fatal(err)
	}

	r := f.dial()

	b := begin("one@example.test")
	b.Ingress = "smtp"
	r.send(cleanupwire.OpBegin, b)

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin: %q", m.Op)
	}

	r.content(message, 1)

	if m := r.read(); m.Op != cleanupwire.OpAborted {
		t.Fatalf("mismatched content without staging: %q", m.Op)
	}

	if _, reason := sendStaged(t, r, message); reason != "content/cleanup.staging_failed" {
		t.Fatalf("complete content without staging: %q", reason)
	}

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("published %d", n)
	}
}

// TestBeforeQueueHeaderOnly: a message of field lines without a body is a
// header section; the added field goes at its end.
func TestBeforeQueueHeaderOnly(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, logs, _ := luaCleanup(t, dir, qs, 1<<20)

	qid, reason := sendStaged(t, f.dial(), "Subject: s\r\n")
	if reason != "" {
		t.Fatalf("header-only message refused: %s\n%s", reason, logs())
	}

	if got := readAll(t, st, qid); !strings.HasSuffix(got, "\r\nSubject: s\r\nX-Local-Review: yes\r\n") {
		t.Fatalf("sealed content %q", got)
	}
}

// TestRuleOrigin: a cleanup.origin_in condition sees system for the
// queue manager's reports and external otherwise (M3.5 WP-2).
func TestRuleOrigin(t *testing.T) {
	sys := rule{when: config.CleanupCondition{Origins: []string{"system"}, MessageKinds: []string{"dsn"}}}
	ext := rule{when: config.CleanupCondition{Origins: []string{"external"}}}

	report := facts{origin: "system", messageKind: "dsn"}
	forged := facts{origin: "external", messageKind: "dsn"}

	if !sys.matches(report) || sys.matches(forged) || ext.matches(report) || !ext.matches(forged) {
		t.Error("origin conditions")
	}

	if report.field("origin", nil) != "system" || forged.field("origin", nil) != "external" {
		t.Error("origin field")
	}
}

// dsnBody is a minimal delivery report for the before_queue list.
const dsnBody = "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n"

// TestBeforeQueueSystemOrigin: a staged report of the queue manager
// matches origin system; the same report from receive is external and
// meets the rule for external reports (M3.5 WP-2).
func TestBeforeQueueSystemOrigin(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, _ := luaCleanup(t, dir, qs, 1<<20, func(ic *config.Instance, _ *Config) {
		if ic != nil {
			ic.BeforeQueueDefault = "permit"
			ic.BeforeQueueRules = []config.CleanupRule{{Action: "defer", When: config.CleanupCondition{Origins: []string{"external"}, MessageKinds: []string{"dsn"}}}}
		}
	})

	if _, reason := sendStaged(t, f.dial(), dsnBody); reason != "content/cleanup.policy_deferred" {
		t.Fatalf("external report: %q", reason)
	}

	orig := failedJob(t, f, st)
	q := f.dialAs(cleanupwire.RoleQueue)
	q.send(cleanupwire.OpBegin, systemBegin(orig))

	if m := q.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("system begin: %q", m.Op)
	}

	q.content(dsnBody, 0)

	if m := q.read(); m.Op != cleanupwire.OpReleased {
		t.Fatalf("system report: %q", m.Op)
	}
}

// TestBeforeQueuePrepared (M6.1): a prepared copy from an SMTP session
// passes no before_queue rule; the same message without the mark meets
// the rule, and a mark from another ingress or a login is refused.
func TestBeforeQueuePrepared(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, _ := luaCleanup(t, dir, qs, 1<<20, func(ic *config.Instance, _ *Config) {
		if ic != nil {
			ic.BeforeQueueDefault = "permit"
			ic.BeforeQueueRules = []config.CleanupRule{{Action: "defer", When: config.CleanupCondition{Ingress: []string{"smtp"}}}}
		}
	})

	// A report of the queue manager never carries the mark.
	orig := failedJob(t, f, st)
	sys := systemBegin(orig)
	sys.Prepared = true

	q := f.dialAs(cleanupwire.RoleQueue)
	q.send(cleanupwire.OpBegin, sys)

	if m := q.read(); m.Op != cleanupwire.OpError {
		t.Errorf("system: %q", m.Op)
	}

	sys = systemBegin(orig)
	sys.RedirectInput = true

	q = f.dialAs(cleanupwire.RoleQueue)
	q.send(cleanupwire.OpBegin, sys)

	if m := q.read(); m.Op != cleanupwire.OpError {
		t.Errorf("system redirect: %q", m.Op)
	}

	if _, reason := sendStaged(t, f.dial(), "Subject: t\r\n\r\nbody\r\n"); reason != "content/cleanup.policy_deferred" {
		t.Fatalf("ordinary: %q", reason)
	}

	if qid, reason := sendStaged(t, f.dial(), "Subject: t\r\n\r\nbody\r\n", redirectBegin); qid == "" {
		t.Fatalf("redirect: %q", reason)
	}

	prepared := func(b *cleanupwire.Begin) { b.Prepared = true }
	if qid, reason := sendStaged(t, f.dial(), "Subject: t\r\n\r\nbody\r\n", prepared); qid == "" {
		t.Fatalf("prepared: %q", reason)
	}

	// The srsmail routes at admission reach the queue (M6.1).
	routes := func(b *cleanupwire.Begin) {
		b.Prepared, b.ReturnRoutes, b.ForwardRoutes = true, []string{"returns"}, []string{"forward"}
		b.ReturnBindings = []string{"route=returns srsmail=unix:/a"}
	}

	qid, reason := sendStaged(t, f.dial(), "Subject: t\r\n\r\nbody\r\n", routes)
	if j, ok := st.Job(queue.QueueID(qid)); !ok || !slices.Equal(j.Env.ReturnRoutes, []string{"returns"}) || !slices.Equal(j.Env.ForwardRoutes, []string{"forward"}) ||
		!slices.Equal(j.Env.ReturnBindings, []string{"route=returns srsmail=unix:/a"}) {
		t.Fatalf("routes not published (%q): %+v", reason, j.Env)
	}

	for name, o := range map[string]func(*cleanupwire.Begin){
		"lmtp":     func(b *cleanupwire.Begin) { b.Prepared, b.Ingress, b.Protocol = true, "lmtp", "LMTP" },
		"account":  func(b *cleanupwire.Begin) { b.Prepared, b.Account = true, "u-anna" },
		"redirect": func(b *cleanupwire.Begin) { b.Prepared, b.RedirectInput = true, true },
		"prepend":  func(b *cleanupwire.Begin) { b.Prepared, b.Prepend = true, []string{"X-Tag: added"} },
		// A redirect input is a login.
		"redirect without login": func(b *cleanupwire.Begin) {
			b.RedirectInput, b.RedirectMarker, b.RedirectRoute = true, "X-Sieve-Redirected-From", "forward"
		},
		// The marker name travels exactly with the redirect mark.
		"redirect without marker": func(b *cleanupwire.Begin) { redirectBegin(b); b.RedirectMarker = "" },
		"marker without redirect": func(b *cleanupwire.Begin) { b.RedirectMarker = "X-Sieve-Redirected-From" },
		"marker not a token":      func(b *cleanupwire.Begin) { redirectBegin(b); b.RedirectMarker = "X Bad" },
		"redirect without route":  func(b *cleanupwire.Begin) { redirectBegin(b); b.RedirectRoute = "" },
		"route without redirect":  func(b *cleanupwire.Begin) { b.RedirectRoute = "forward" },
		"route not a token":       func(b *cleanupwire.Begin) { redirectBegin(b); b.RedirectRoute = "a b" },
		// The srsmail route lists are sorted, distinct route names.
		"unsorted return routes": func(b *cleanupwire.Begin) { b.ReturnRoutes = []string{"b", "a"} },
		"forward route twice":    func(b *cleanupwire.Begin) { b.ForwardRoutes = []string{"a", "a"} },
		"empty return route":     func(b *cleanupwire.Begin) { b.ReturnRoutes = []string{""} },
		// A return binding names its own route, one per return route.
		"binding of another route": func(b *cleanupwire.Begin) {
			b.ReturnRoutes, b.ReturnBindings = []string{"a"}, []string{"route=b srsmail=unix:/a"}
		},
		"redirect with prepend": func(b *cleanupwire.Begin) {
			redirectBegin(b)
			b.Prepend = []string{"X-Sieve-Redirected-From: <a@b>"}
		},
	} {
		b := begin("one@example.test")
		b.Ingress = "smtp"
		o(&b)

		r := f.dial()
		r.send(cleanupwire.OpBegin, b)

		if m := r.read(); m.Op != cleanupwire.OpError {
			t.Errorf("%s: %q", name, m.Op)
		}
	}
}

// redirectBegin makes b a message a redirect account submitted.
func redirectBegin(b *cleanupwire.Begin) {
	b.RedirectInput, b.RedirectMarker, b.RedirectRoute, b.Ingress, b.Account = true, "X-Sieve-Redirected-From", "forward", "submission", "u-anna"
}

// TestRedirectRulesSkipped (M6.1): no rule that can edit runs on a
// redirect input, also under a generation that admitted one, so the
// marker reaches the queue as the mailbox server wrote it.
func TestRedirectRulesSkipped(t *testing.T) {
	lua := &rule{lua: &luaapi.Binding{}}
	static := &rule{action: "reject"}

	if !lua.matches(facts{}) || lua.matches(facts{redirect: true}) {
		t.Fatal("lua rule on a redirect input")
	}

	if !static.matches(facts{redirect: true}) {
		t.Fatal("static rule skipped on a redirect input")
	}
}

// TestBeforeQueueRemoval (M13.2): a binding removes a recipient by its place
// in ctx.recipients: it is published with a recorded end and the report NOTIFY
// asks for, its own automatic copy goes, one of the whole message or of
// another recipient stays, and a later binding no longer sees it. The last
// recipient cannot be removed.
func TestBeforeQueueRemoval(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, logs, _ := luaCleanup(t, dir, qs, 1<<20, func(ic *config.Instance, _ *Config) {
		if ic == nil {
			return
		}

		b := ic.LuaBindings["final"]
		b.Read = append(b.Read, "recipients")
		b.Operations = append(b.Operations, "remove_recipient")
		ic.LuaBindings["final"] = b
		// The second pass would find the removed recipient again.
		ic.BeforeQueueRules = append(ic.BeforeQueueRules, config.CleanupRule{LuaRef: "final"})
	})
	r := f.dial()

	rcpts := func(addrs ...string) func(*cleanupwire.Begin) {
		return func(b *cleanupwire.Begin) {
			b.Recipients = nil

			for i, a := range addrs {
				b.Recipients = append(b.Recipients, cleanupwire.Recipient{Original: a, Effective: a, Route: "a", Via: []queuewire.Via{{Origin: i, Address: a}}})
			}

			for o, a := range map[int]string{0: "copy0@example.test", 1: "copy1@example.test", queuewire.NoOrigin: "all@example.test"} {
				if o < len(addrs) {
					src := "sender@example.test"
					if o >= 0 {
						src = addrs[o]
					}

					b.Recipients = append(b.Recipients, cleanupwire.Recipient{Original: a, Effective: a, Route: "a", Via: []queuewire.Via{{Origin: o, Address: src, Rule: "bcc", RuleID: "c", Hidden: true}}})
				}
			}
		}
	}

	q, reason := sendStaged(t, r, "Subject: remove\r\n\r\nbody\r\n", rcpts("bad@example.test", "good@example.test"))
	if reason != "" {
		t.Fatal(reason, logs())
	}

	j, ok := st.Job(queue.QueueID(q))
	if !ok {
		t.Fatal("no job")
	}

	got := map[string]string{}
	for i, rc := range j.Env.Recipients {
		got[rc.Effective] = string(j.Rcpts[i].State) + j.Rcpts[i].Reason
	}

	want := map[string]string{"bad@example.test": "failedrecipient.removed", "good@example.test": "ready", "copy1@example.test": "ready", "all@example.test": "ready"}
	if !maps.Equal(got, want) || !j.Rcpts[0].ReportPending {
		t.Errorf("recipients %v, want %v; %+v", got, want, j.Rcpts[0])
	}

	removalOfAdded(t, r, st, rcpts("good@example.test"))

	if _, reason := sendStaged(t, r, "Subject: remove\r\n\r\nbody\r\n", rcpts("bad@example.test")); reason != "content/cleanup.policy_deferred" {
		t.Errorf("the only recipient removed: %q", reason)
	}
}

func removalOfAdded(t *testing.T, r *receiver, st *filestore.Store, base func(*cleanupwire.Begin)) {
	t.Helper()

	// A copy caused by an added recipient goes with it; the sender's stays.
	added := func(b *cleanupwire.Begin) {
		base(b)

		edit := []queuewire.Via{{Origin: queuewire.NoOrigin, Address: "bad@example.test", Rule: "edit"}}
		b.Recipients = append(b.Recipients, cleanupwire.Recipient{Original: "bad@example.test", Effective: "bad@example.test", Route: "a", Via: edit},
			cleanupwire.Recipient{Original: "desk@example.test", Effective: "desk@example.test", Route: "a", Via: []queuewire.Via{{Origin: queuewire.NoOrigin, Address: "bad@example.test", Rule: "bcc", RuleID: "d", Hidden: true}}})
	}

	q, reason := sendStaged(t, r, "Subject: remove\r\n\r\nbody\r\n", added)
	if reason != "" {
		t.Fatal(reason)
	}

	j, _ := st.Job(queue.QueueID(q))
	for _, rc := range j.Env.Recipients {
		if rc.Effective == "desk@example.test" {
			t.Errorf("the copy of a removed recipient stays: %+v", j.Env.Recipients)
		}
	}

	if len(j.Env.Recipients) != 4 {
		t.Errorf("%d recipients", len(j.Env.Recipients))
	}
}
