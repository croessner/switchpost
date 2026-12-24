package luaapi

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const hogPolicy = `
local policy = { inbound = {} }

function policy.inbound.rcpt(ctx, params)
  if ctx.recipient_domain == "hog.example" then
    local t = {}
    local s = "x"
    for i = 1, 12 do s = s .. s end
    while true do t[#t + 1] = s .. #t end
  end
  return { action = "continue", reason = "no_match" }
end

return policy
`

// TestPoolAllocatorPressure (release gate 15, M5.2 measurement): a
// script that allocates without bound ends as a failed call within its
// timeout and the grace period, its worker is replaced, and the next
// call runs. The workers' peak resident memory is sampled and logged;
// on Linux the data limit (twice lua.memory_bytes) bounds it.
func TestPoolAllocatorPressure(t *testing.T) {
	underPressure(t, hogPolicy, "hog.example", 2*64<<20+32<<20)
}

// TestPoolLoopPressure (release gate 15): the same for a script that loops for ever
// and allocates nothing. It ends within the same time and needs little memory.
func TestPoolLoopPressure(t *testing.T) {
	underPressure(t, testPolicy, "loop.example", 64<<20)
}

// underPressure calls the script for domain three times, each followed by an ordinary
// call, and logs how long the calls took and the peak resident memory of the workers,
// which on Linux has to stay below limit.
func underPressure(t *testing.T, policy, domain string, limit int64) {
	t.Helper()

	p, b := testPool(t, policy, 1)

	var (
		peak int64
		stop = make(chan struct{})
		done = make(chan struct{})
	)

	go func() {
		defer close(done)

		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}

			peak = max(peak, childRSS())
		}
	}()

	for i := range 3 {
		start := time.Now()

		_, _, err := p.Call(context.Background(), b, map[string]any{"recipient_domain": domain}, health)
		took := time.Since(start)

		var ce *CallError
		if !errors.As(err, &ce) {
			t.Fatalf("round %d: the script answered %v", i, err)
		}

		t.Logf("round %d: %+v after %v", i, ce, took)

		// Timeout 300 ms plus the 100 ms grace, with slack for a loaded
		// host.
		if took > 2*time.Second {
			t.Fatalf("round %d: termination took %v", i, took)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _, err = p.Call(ctx, b, map[string]any{"recipient_domain": "other.example"}, health)

		cancel()

		if err != nil {
			t.Fatalf("round %d: the next call failed: %v", i, err)
		}
	}

	close(stop)
	<-done

	t.Logf("peak resident memory of the workers: %d MiB (lua.memory_bytes 64 MiB)", peak>>20)

	if peak == 0 {
		t.Fatal("no measurement of the workers' memory")
	}

	if runtime.GOOS == "linux" && peak > limit {
		t.Fatalf("peak %d MiB, want at most %d", peak>>20, limit>>20)
	}
}

// childRSS sums the resident memory of this process's children, in
// octets, or returns 0: from /proc on Linux, from ps elsewhere.
func childRSS() int64 {
	if runtime.GOOS == "linux" {
		return procChildRSS()
	}

	out, err := exec.Command("ps", "-A", "-o", "ppid=,rss=").Output()
	if err != nil {
		return 0
	}

	me, sum := strconv.Itoa(os.Getpid()), int64(0)

	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == me {
			if kib, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				sum += kib << 10
			}
		}
	}

	return sum
}

// procChildRSS reads PPid and VmHWM, the peak resident set, of every
// process from /proc.
func procChildRSS() int64 {
	dirs, _ := filepath.Glob("/proc/[0-9]*/status")
	me, sum := strconv.Itoa(os.Getpid()), int64(0)

	for _, d := range dirs {
		b, err := os.ReadFile(d)
		if err != nil {
			continue
		}

		var ppid, hwm string

		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "PPid:"); ok {
				ppid = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
				hwm = strings.TrimSuffix(strings.TrimSpace(v), " kB")
			}
		}

		if kib, err := strconv.ParseInt(hwm, 10, 64); err == nil && ppid == me {
			sum += kib << 10
		}
	}

	return sum
}
