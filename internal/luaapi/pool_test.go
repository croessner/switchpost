package luaapi

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// workerProgram builds cmd/switchpost-lua once per test binary.
var workerProgram string

// nativeCode runs the pool tests with lua.jit (make lua-jit-qual).
var nativeCode = os.Getenv("SWITCHPOST_LUA_JIT") != ""

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "luaapi")
	if err != nil {
		panic(err)
	}

	workerProgram = filepath.Join(dir, "switchpost-lua")

	if out, err := exec.Command("go", "build", "-o", workerProgram, "../../cmd/switchpost-lua").CombinedOutput(); err != nil {
		panic(string(out))
	}

	code := m.Run()

	os.RemoveAll(dir)
	os.Exit(code)
}

const testPolicy = `
local policy = { inbound = {} }

function policy.inbound.rcpt(ctx, params)
  if ctx.recipient_domain == "loop.example" then
    while true do end
  end
  if ctx.recipient_domain == params.domain then
    local entry = lookup.get("directory_health", params.domain)
    if entry.status == "hit" and entry.value == "unavailable" then
      return { action = "defer", reply_key = "rcpt.lookup_unavailable", reason = "directory_unavailable" }
    end
  end
  return { action = "continue", reason = "no_match" }
end

return policy
`

func testPool(t *testing.T, src string, processes int) (*Pool, Binding) {
	t.Helper()

	s := Source{Name: "policy.lua", Text: src, Digest: Digest([]byte(src)), Stages: []string{"inbound.rcpt"}}

	p, err := NewPool(context.Background(), PoolConfig{
		Program: workerProgram, Instance: "mx", Generation: 1, Sources: []Source{s},
		Processes: processes, MaxWaiting: 1, Memory: 64 << 20, MaxIPC: 128 << 10, MaxSource: 256 << 10,
		CompileTimeout: 2 * time.Second, Grace: 100 * time.Millisecond, MaxRestarts: 3, RestartWindow: time.Minute,
		CallStack: 64, Registry: 4096, JIT: nativeCode,
	})
	if err != nil {
		t.Fatalf("pool: %v", err)
	}

	t.Cleanup(p.Close)

	b := Binding{
		ID: "review", Stage: "inbound.rcpt", Mode: "enforce", OnError: "defer", Digest: s.Digest,
		Actions: []string{"defer"}, ReplyKeys: []string{"rcpt.lookup_unavailable"}, ReasonKeys: []string{"directory_unavailable", "no_match"},
		Maps: []string{"directory_health"}, Params: map[string]any{"domain": "partner.example"},
		Timeout: 300, MaxInput: 65536, MaxOutput: 8192, MaxDepth: 8, MaxLookup: 4,
	}

	return p, b
}

func health(_ context.Context, m, k string) (string, string, string) {
	if m == "directory_health" && k == "partner.example" {
		return "hit", "unavailable", ""
	}

	return "miss", "", ""
}

func TestPoolCall(t *testing.T) {
	p, b := testPool(t, testPolicy, 1)

	raw, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "partner.example"}, health)
	if err != nil {
		t.Fatal(err)
	}

	res, err := Check(b, raw)
	if err != nil || res.Action != "defer" || res.ReplyKey != "rcpt.lookup_unavailable" {
		t.Fatalf("result %+v %v", res, err)
	}

	// A map the binding does not list answers error, which invalidates
	// the call.
	b.Maps = nil
	if _, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "partner.example"}, health); err == nil {
		t.Fatal("ungranted map accepted")
	}
}

// TestPoolInputBudget: the arguments and what lookup.get answers share
// lua.max_input_bytes, and octets that are no text pass unchanged.
func TestPoolInputBudget(t *testing.T) {
	p, b := testPool(t, `
local policy = { inbound = {} }

function policy.inbound.rcpt(ctx, params)
  local e = lookup.get("directory_health", ctx.key)
  if e.status == "hit" and e.value == ctx.key then
    return { action = "continue", reason = "no_match" }
  end
  return { action = "defer", reply_key = "rcpt.lookup_unavailable", reason = "directory_unavailable" }
end

return policy
`, 1)

	echo := func(_ context.Context, _, k string) (string, string, string) { return "hit", k, "" }
	class := func(err error) string {
		var ce *CallError
		if errors.As(err, &ce) {
			return ce.Class
		}

		return ""
	}

	raw, _, err := p.Call(t.Context(), b, map[string]any{"key": "plain"}, echo)
	if res, cerr := Check(b, raw); err != nil || cerr != nil || res.Action != "continue" {
		t.Fatalf("%+v %v %v", res, err, cerr)
	}

	long := strings.Repeat("k", 600)

	b.MaxInput = 1100 // room for the arguments, not for the answer too
	if _, _, err := p.Call(t.Context(), b, map[string]any{"key": long}, echo); class(err) != FailInput {
		t.Errorf("an answer beyond the budget: %v", err)
	}

	b.MaxInput = 500
	if _, _, err := p.Call(t.Context(), b, map[string]any{"key": long}, echo); class(err) != FailInput {
		t.Errorf("arguments beyond the budget: %v", err)
	}
}

// TestLookupOctets: lookup.get takes and gives any octets.
func TestLookupOctets(t *testing.T) {
	p, b := testPool(t, `
local policy = { inbound = {} }

function policy.inbound.rcpt(ctx, params)
  local e = lookup.get("directory_health", "a\255\0b")
  if e.status == "hit" and #e.value == 3 and e.value == "\254\0\n" then
    return { action = "continue", reason = "no_match" }
  end
  return { action = "defer", reply_key = "rcpt.lookup_unavailable", reason = "directory_unavailable" }
end

return policy
`, 1)

	raw, _, err := p.Call(t.Context(), b, map[string]any{}, func(_ context.Context, _, k string) (string, string, string) {
		if k != "a\xff\x00b" {
			return "error", "", "key"
		}

		return "hit", "\xfe\x00\n", ""
	})
	if res, cerr := Check(b, raw); err != nil || cerr != nil || res.Action != "continue" {
		t.Errorf("%+v %v %v", res, err, cerr)
	}
}

// workerPIDs are the processes of the pool's workers.
func workerPIDs(p *Pool) []int {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []int
	for w := range p.procs {
		out = append(out, w.cmd.Process.Pid)
	}

	return out
}

// TestPoolTimeoutEndsLoop: the interpreter itself ends an endless loop at
// the deadline, so the worker answers within the grace period and stays.
func TestPoolTimeoutEndsLoop(t *testing.T) {
	p, b := testPool(t, testPolicy, 1)
	before := workerPIDs(p)
	start := time.Now()

	_, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "loop.example"}, health)

	var ce *CallError
	if !errors.As(err, &ce) || ce.Class != FailTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("endless loop: %v after %v", err, time.Since(start))
	}

	callAfterFailure(t, p, b)

	if after := workerPIDs(p); !slices.Equal(before, after) {
		t.Fatalf("workers before %v, after %v", before, after)
	}
}

// TestPoolReplacesStuckWorker (release gate 15): a worker that answers
// nothing, here a stopped process, is killed after the timeout and the
// grace period, and the next call runs on a new one.
func TestPoolReplacesStuckWorker(t *testing.T) {
	p, b := testPool(t, testPolicy, 1)
	restarts := make(chan error, 1)
	p.c.OnRestart = func(_ time.Duration, err error) { restarts <- err }

	before := workerPIDs(p)
	if len(before) != 1 {
		t.Fatalf("workers: %v", before)
	}

	if err := syscall.Kill(before[0], syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}

	start := time.Now()

	_, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "other.example"}, health)

	var ce *CallError
	if !errors.As(err, &ce) || ce.Class != FailTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("stuck worker: %v after %v", err, time.Since(start))
	}

	callAfterFailure(t, p, b)

	if after := workerPIDs(p); len(after) != 1 || after[0] == before[0] {
		t.Fatalf("workers before %v, after %v", before, after)
	}

	if err := <-restarts; err != nil {
		t.Errorf("restart: %v", err)
	}

	if err := syscall.Kill(before[0], 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("stuck worker %d still exists: %v", before[0], err)
	}
}

// callAfterFailure makes one ordinary call that must succeed.
func callAfterFailure(t *testing.T, p *Pool, b Binding) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if _, _, err := p.Call(ctx, b, map[string]any{"recipient_domain": "other.example"}, health); err != nil {
		t.Fatalf("next call: %v", err)
	}
}

func TestPoolRefusesBadSource(t *testing.T) {
	for name, src := range map[string]string{
		"no export": "return { inbound = {} }",
		"syntax":    "return {",
		"load loop": "while true do end",
		"code size": testPolicy,
	} {
		s := Source{Name: "bad.lua", Text: src, Digest: Digest([]byte(src)), Stages: []string{"inbound.rcpt"}}

		_, err := NewPool(context.Background(), PoolConfig{
			Program: workerProgram, Instance: "mx", Generation: 1, Sources: []Source{s},
			Processes: 1, Memory: 64 << 20, MaxIPC: 128 << 10, MaxSource: 256 << 10, CompileTimeout: 3 * time.Second,
			MaxCode: map[bool]int{true: 64, false: 1 << 20}[name == "code size"],
		})
		if err == nil {
			t.Errorf("%s: pool started", name)
		}
	}
}

func TestPoolOverload(t *testing.T) {
	p, b := testPool(t, testPolicy, 1)

	b.Timeout = 1000
	done := make(chan struct{})

	for range 2 {
		go func() {
			_, _, _ = p.Call(context.Background(), b, map[string]any{"recipient_domain": "loop.example"}, health)

			done <- struct{}{}
		}()
	}

	time.Sleep(100 * time.Millisecond)

	_, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "other.example"}, health)

	var ce *CallError
	if !errors.As(err, &ce) || ce.Class != FailOverload {
		t.Errorf("third call: %v", err)
	}

	<-done
	<-done
}

// TestPoolRecoversAfterRestartBudget: once the restart budget is spent
// the pool has no worker, and it refills when the window allows instead
// of failing every call until a reload.
func TestPoolRecoversAfterRestartBudget(t *testing.T) {
	p, b := testPool(t, testPolicy, 1)
	p.c.MaxRestarts, p.c.RestartWindow = 1, 500*time.Millisecond

	for range 2 {
		if _, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": "loop.example"}, health); err == nil {
			t.Fatal("endless loop answered")
		}
	}

	deadline := time.Now().Add(5 * time.Second)

	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, _, err := p.Call(ctx, b, map[string]any{"recipient_domain": "other.example"}, health)

		cancel()

		if err == nil {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("pool did not recover: %v", err)
		}

		time.Sleep(100 * time.Millisecond)
	}
}

// TestPoolWriteDeadline: a worker that stops reading cannot hold a call
// past its deadline.
func TestPoolWriteDeadline(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = inR.Close(); _ = outW.Close() })

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	w := &proc{cmd: cmd, in: inW, out: outR, rd: bufio.NewReader(outR)}

	p := &Pool{c: PoolConfig{MaxIPC: 4 << 20, Grace: 50 * time.Millisecond, Processes: 1}, idle: make(chan *proc, 1), waiting: make(chan struct{}, 1), procs: map[*proc]bool{w: true}}
	p.idle <- w

	b := Binding{Stage: "inbound.rcpt", Timeout: 100, MaxInput: 2 << 20, MaxOutput: 1024, MaxDepth: 4}
	start := time.Now()

	_, _, err = p.Call(context.Background(), b, map[string]any{"x": strings.Repeat("a", 1<<20)}, nil)

	var ce *CallError
	if !errors.As(err, &ce) || ce.Class != FailTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("blocked write: %v after %v", err, time.Since(start))
	}
}

// TestPoolCloseDuringCalls: Close while runaway and normal calls run
// kills each worker once and every call returns.
func TestPoolCloseDuringCalls(t *testing.T) {
	p, b := testPool(t, testPolicy, 3)
	p.waiting = make(chan struct{}, 64)

	var wg sync.WaitGroup

	for i := range 30 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			domain := "other.example"
			if i%2 == 0 {
				domain = "loop.example"
			}

			_, _, _ = p.Call(context.Background(), b, map[string]any{"recipient_domain": domain}, health)
		}()
	}

	time.Sleep(150 * time.Millisecond)
	p.Close()

	done := make(chan struct{})

	go func() { wg.Wait(); close(done) }()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("calls hang after Close")
	}
}
