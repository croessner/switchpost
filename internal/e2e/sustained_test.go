//go:build e2e && unix

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// level is one load level of the sustained run.
type level struct {
	stats

	WarmMinutes     float64 `json:"warm_up_minutes"`
	MeasuredMinutes float64 `json:"measured_minutes"`
	// Delivered is the peer's rate over the measured time.
	Delivered float64 `json:"delivered_per_second"`
	// Backlog counts accepted messages the peer does not have, sampled
	// every ten seconds; Slope is their least-squares trend.
	BacklogMax int64   `json:"backlog_max"`
	BacklogEnd int64   `json:"backlog_end"`
	Slope      float64 `json:"backlog_slope_per_minute"`
	// Drain is the time until the last accepted message was delivered
	// after the load ended.
	Drain float64 `json:"drain_seconds"`
	// CPU is the processor time of each role per delivered recipient, RSS
	// its peak resident memory.
	CPU map[string]float64 `json:"cpu_ms_per_recipient"`
	RSS map[string]int64   `json:"peak_rss_kib"`
}

// TestSustained (release gate 9, ARCHITECTURE "Telemetry and sizing")
// holds each offered rate for a warm-up and a measured time with
// single-recipient messages near 64 KiB. SWITCHPOST_SUSTAIN is
// "warm/measured/rate[,rate...]", for example "10m/30m/20,100"; the result
// goes to SWITCHPOST_LOAD_OUT.
func TestSustained(t *testing.T) {
	spec, out := os.Getenv("SWITCHPOST_SUSTAIN"), loadOut()
	if spec == "" || out == "" {
		t.Skip("SWITCHPOST_SUSTAIN and SWITCHPOST_LOAD_OUT are not set: the sustained run is on request")
	}

	warm, measured, rates := sustainSpec(t, spec)

	var levels []level

	for _, rate := range rates {
		l := sustain(t, rate, warm, measured)
		levels = append(levels, l)

		t.Logf("%.0f/s: accepted %.1f/s, delivered %.1f/s, refused %d, p50 %.1f ms, p99 %.1f ms, backlog max %d end %d slope %.2f/min drain %.0f s, cpu %v ms, rss %v KiB",
			rate, l.Throughput, l.Delivered, l.Refused, l.P50, l.P99, l.BacklogMax, l.BacklogEnd, l.Slope, l.Drain, l.CPU, l.RSS)

		if l.Refused != 0 || l.P99 > 2000 || l.Slope > 0.01*rate*60 {
			t.Errorf("%.0f/s misses the target: %d refused, p99 %.0f ms, backlog slope %.2f/min", rate, l.Refused, l.P99, l.Slope)
		}

		b, err := json.MarshalIndent(levels, "", "  ")
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sustainSpec(t *testing.T, spec string) (warm, measured time.Duration, rates []float64) {
	t.Helper()

	f := strings.Split(spec, "/")
	if len(f) != 3 {
		t.Fatalf("SWITCHPOST_SUSTAIN %q: want warm/measured/rates", spec)
	}

	var err error
	if warm, err = time.ParseDuration(f[0]); err != nil {
		t.Fatal(err)
	}

	if measured, err = time.ParseDuration(f[1]); err != nil {
		t.Fatal(err)
	}

	for _, r := range strings.Split(f[2], ",") {
		v, err := strconv.ParseFloat(r, 64)
		if err != nil || v <= 0 {
			t.Fatalf("rate %q: %v", r, err)
		}

		rates = append(rates, v)
	}

	return warm, measured, rates
}

// sustain runs one level on a fresh system.
func sustain(t *testing.T, rate float64, warm, measured time.Duration) level {
	t.Helper()

	// Four slots deliver about 65 messages a second here; a level above
	// that needs the slots and the domain bound of a larger deployment.
	e := startConfig(t, "1m", func(cfg, _ string) string {
		if rate <= 50 {
			return cfg
		}

		cfg = mustReplace(cfg, "    smtp.max_parallel: 4\n", "    smtp.max_parallel: 16\n")

		return mustReplace(cfg, "    smtp.ehlo_name: \"mx.example.test\"\n", "    smtp.ehlo_name: \"mx.example.test\"\n    queue.concurrency:\n      queue.max_per_recipient_domain: 16\n")
	})
	defer e.stopAll()

	e.lmtp.mu.Lock()
	e.lmtp.note = nil
	e.lmtp.keep = func(string) string { return "" }
	e.lmtp.mu.Unlock()

	lr := &loadRun{t: t, e: e}
	pids, mem := lr.pids(), lr.watchRSS()
	stop, done := make(chan struct{}), make(chan struct{})

	var (
		samples []int64
		before  map[string]float64
		atWarm  int
	)

	go func() {
		defer close(done)

		select {
		case <-stop:
			return
		case <-time.After(warm):
		}

		before, atWarm = cpuSeconds(pids), e.lmtp.count()

		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Second):
				samples = append(samples, max(0, lr.accepted.Load()-int64(e.lmtp.count())))
			}
		}
	}()

	l := level{WarmMinutes: warm.Minutes(), MeasuredMinutes: measured.Minutes()}
	l.stats = lr.open(rate, int(rate*warm.Seconds()), int(rate*measured.Seconds()), 60<<10)

	close(stop)
	<-done

	after, n := cpuSeconds(pids), e.lmtp.count()-atWarm
	l.RSS, l.CPU = mem.end(), map[string]float64{}
	l.Delivered = float64(n) / measured.Seconds()

	for role := range pids {
		l.CPU[role] = (after[role] - before[role]) * 1000 / float64(max(1, n))
	}

	for _, s := range samples {
		l.BacklogMax = max(l.BacklogMax, s)
	}

	l.Slope = slope(samples) * 6

	// A backlog drains at the store's pace, so the time grows with it; one
	// that stops draining fails with the numbers so far.
	drain := time.Now()

	for last, moved := int64(-1), time.Now(); ; time.Sleep(time.Second) {
		left := lr.accepted.Load() - int64(e.lmtp.count())
		if left <= 0 {
			break
		}

		if left != last {
			last, moved = left, time.Now()
		}

		if time.Since(moved) > 2*time.Minute {
			t.Fatalf("%.0f/s: %d of %d accepted messages not delivered, no progress for 2 min; %+v, backlog by 10 s %v; outcomes %v",
				rate, left, lr.accepted.Load(), l, samples, lastOutcomes(e))
		}
	}

	l.Drain = time.Since(drain).Seconds()

	l.BacklogEnd = lr.accepted.Load() - int64(e.lmtp.count())

	return l
}

// lastOutcomes counts the queue's recipient outcomes by state, reason and
// code.
func lastOutcomes(e *env) map[string]int {
	out := map[string]int{}
	for _, l := range e.logLines("queue", "recipient outcome") {
		out[fmt.Sprint(l["state"], " ", l["reason"], " ", l["code"])]++
	}

	return out
}

// slope is the least-squares slope per sample.
func slope(ys []int64) float64 {
	n := float64(len(ys))
	if n < 2 {
		return 0
	}

	var sx, sy, sxy, sxx float64

	for i, y := range ys {
		x := float64(i)
		sx, sy, sxy, sxx = sx+x, sy+float64(y), sxy+x*float64(y), sxx+x*x
	}

	return (n*sxy - sx*sy) / (n*sxx - sx*sx)
}

// cpuSeconds reads each process's user and system time: from /proc on
// Linux (100 ticks per second), otherwise from ps.
func cpuSeconds(pids map[string]int) map[string]float64 {
	out := map[string]float64{}

	for role, pid := range pids {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
			// The command name, in parentheses, may hold spaces.
			f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
			u, _ := strconv.ParseFloat(f[11], 64)
			s, _ := strconv.ParseFloat(f[12], 64)
			out[role] = (u + s) / 100

			continue
		}

		b, err := exec.Command("ps", "-o", "time=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			continue
		}

		for _, part := range strings.Split(strings.TrimSpace(string(b)), ":") {
			v, _ := strconv.ParseFloat(part, 64)
			out[role] = out[role]*60 + v
		}
	}

	return out
}
