//go:build e2e && unix

package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The load measurement of M2.5 runs only when SWITCHPOST_LOAD_OUT names a
// file for its JSON result. It builds the role programs without
// failpoints, as production does, and measures one node: acceptance
// latency and throughput at several client counts, latency below
// saturation, resident memory for small and near-limit messages, and the
// deletion backlog across an interrupted cleanup. The numbers are local
// and indicative: they depend on the machine, its storage and the store's
// durability settings.
func loadOut() string { return os.Getenv("SWITCHPOST_LOAD_OUT") }

// sender keeps one SMTP session and sends messages over it, reconnecting
// before the session's message limit.
type sender struct {
	addr string
	c    net.Conn
	r    *bufio.Reader
	sent int
}

const perSession = 40 // below smtpd.max_session_messages (50)

func (s *sender) close() {
	if s.c != nil {
		_, _ = s.c.Write([]byte("QUIT\r\n"))
		_ = s.c.Close()
		s.c = nil
	}
}

func (s *sender) reply() int {
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return 0
		}

		if len(line) >= 4 && line[3] == '-' {
			continue
		}

		code, _ := strconv.Atoi(line[:3])

		return code
	}
}

func (s *sender) cmd(line string) int {
	if _, err := s.c.Write([]byte(line + "\r\n")); err != nil {
		return 0
	}

	return s.reply()
}

func (s *sender) connect() bool {
	c, err := net.DialTimeout("tcp", s.addr, 5*time.Second)
	if err != nil {
		return false
	}

	s.c, s.r, s.sent = c, bufio.NewReader(c), 0

	return s.reply() == 220 && s.cmd("EHLO load.example.test") == 250
}

// send delivers one message and returns the time from the end of its
// content to the reply, and the reply code (0 for a broken session).
func (s *sender) send(id string, content []byte) (time.Duration, int) {
	if s.c != nil && s.sent >= perSession {
		s.close()
	}

	if s.c == nil && !s.connect() {
		s.close()

		return 0, 0
	}

	_ = s.c.SetDeadline(time.Now().Add(60 * time.Second))
	s.sent++

	for _, line := range []string{"MAIL FROM:<load@example.org>", "RCPT TO:<" + id + "@example.test>"} {
		if code := s.cmd(line); code != 250 {
			s.close()

			return 0, code
		}
	}

	if code := s.cmd("DATA"); code != 354 {
		s.close()

		return 0, code
	}

	if _, err := s.c.Write(content); err != nil {
		s.close()

		return 0, 0
	}

	t0 := time.Now()

	if _, err := s.c.Write([]byte(".\r\n")); err != nil {
		s.close()

		return 0, 0
	}

	code := s.reply()
	if code != 250 {
		s.close()
	}

	return time.Since(t0), code
}

// loadMessage builds synthetic content of about size octets in lines below
// smtpd.max_data_line_bytes.
func loadMessage(id string, size int) []byte {
	var b strings.Builder

	fmt.Fprintf(&b, "Message-ID: <%s@load.example.test>\r\nSubject: load\r\n\r\n", id)

	line := strings.Repeat("synthetic load content ", 3) + "\r\n"
	for b.Len()+len(line) <= size {
		b.WriteString(line)
	}

	return []byte(b.String())
}

// sample is one acceptance: when it finished and how long it took.
type sample struct {
	end time.Time
	lat time.Duration
	id  string
}

// stats summarizes the latencies of one measured run.
type stats struct {
	Clients    int         `json:"clients"`
	Size       int         `json:"size_bytes"`
	Rate       float64     `json:"offered_per_second,omitempty"`
	Measured   int         `json:"measured"`
	Refused    int         `json:"refused"`
	Codes      map[int]int `json:"refusal_codes,omitempty"`
	Throughput float64     `json:"accepted_per_second"`
	P50        float64     `json:"p50_ms"`
	P95        float64     `json:"p95_ms"`
	P99        float64     `json:"p99_ms"`
	Max        float64     `json:"max_ms"`
	Drain      float64     `json:"catch_up_seconds"`
	// Queue age runs from the 250 to the peer's end of content, for the
	// measured messages of the run.
	AgeP50 float64 `json:"queue_age_p50_ms"`
	AgeP99 float64 `json:"queue_age_p99_ms"`
	AgeMax float64 `json:"queue_age_max_ms"`

	accepted map[string]time.Time
}

func summarize(clients, size int, rate float64, ss []sample, refused int) stats {
	st := stats{Clients: clients, Size: size, Rate: rate, Measured: len(ss), Refused: refused, accepted: map[string]time.Time{}}
	for _, s := range ss {
		st.accepted[s.id] = s.end
	}

	if len(ss) < 2 {
		return st
	}

	lats := make([]float64, len(ss))
	first, last := ss[0].end, ss[0].end

	for i, s := range ss {
		lats[i] = float64(s.lat.Microseconds()) / 1000

		if s.end.Before(first) {
			first = s.end
		}

		if s.end.After(last) {
			last = s.end
		}
	}

	slices.Sort(lats)

	q := func(p float64) float64 { return lats[min(len(lats)-1, int(math.Ceil(p*float64(len(lats))))-1)] }
	st.P50, st.P95, st.P99, st.Max = q(0.50), q(0.95), q(0.99), lats[len(lats)-1]

	if d := last.Sub(first).Seconds(); d > 0 {
		st.Throughput = float64(len(ss)-1) / d
	}

	return st
}

// loadRun is the shared state of one measurement session.
type loadRun struct {
	t        *testing.T
	e        *env
	seq      atomic.Int64
	accepted atomic.Int64
}

func (lr *loadRun) id() string { return fmt.Sprintf("l%d", lr.seq.Add(1)) }

// closed sends warm+n messages from clients senders as fast as each
// session allows and summarizes the last n.
func (lr *loadRun) closed(clients, warm, n, size int) stats {
	var (
		mu      sync.Mutex
		ss      []sample
		refused = map[int]int{}
		done    atomic.Int64
		wg      sync.WaitGroup
	)

	// Only acceptances count toward warm+n; a refused message is offered
	// again after a pause, as a client would retry.
	for range clients {
		wg.Go(func() {
			s := &sender{addr: lr.e.smtp}
			defer s.close()

			for done.Load() < int64(warm+n) {
				id := lr.id()
				lat, code := s.send(id, loadMessage(id, size))

				if code != 250 {
					mu.Lock()
					refused[code]++
					mu.Unlock()
					time.Sleep(50 * time.Millisecond)

					continue
				}

				lr.accepted.Add(1)

				if k := done.Add(1); k > int64(warm) {
					mu.Lock()

					ss = append(ss, sample{time.Now(), lat, id})

					mu.Unlock()
				}
			}
		})
	}

	wg.Wait()

	st := summarize(clients, size, 0, ss, 0)
	st.Codes = refused

	for _, v := range refused {
		st.Refused += v
	}

	return st
}

// open offers n messages at a fixed rate to a pool of senders; latency
// runs from the scheduled start, so waiting for a free sender counts.
func (lr *loadRun) open(rate float64, warm, n, size int) stats {
	type job struct {
		at       time.Time
		measured bool
	}

	jobs := make(chan job, warm+n)

	var (
		mu      sync.Mutex
		ss      []sample
		refused int
		wg      sync.WaitGroup
	)

	for range 32 {
		wg.Go(func() {
			s := &sender{addr: lr.e.smtp}
			defer s.close()

			for j := range jobs {
				if d := time.Until(j.at); d > 0 {
					time.Sleep(d)
				}

				id := lr.id()
				lat, code := s.send(id, loadMessage(id, size))
				// The content write before the timed reply counts too.
				lat = max(lat, time.Since(j.at))

				mu.Lock()
				if code == 250 {
					lr.accepted.Add(1)

					if j.measured {
						ss = append(ss, sample{time.Now(), lat, id})
					}
				} else if j.measured {
					refused++
				}
				mu.Unlock()
			}
		})
	}

	start := time.Now().Add(100 * time.Millisecond)
	gap := time.Duration(float64(time.Second) / rate)

	for i := range warm + n {
		jobs <- job{at: start.Add(time.Duration(i) * gap), measured: i >= warm}
	}

	close(jobs)
	wg.Wait()

	st := summarize(32, size, rate, ss, refused)

	return st
}

// rss samples the resident memory of the role processes and keeps the
// peak per role, in KiB.
type rss struct {
	mu   sync.Mutex
	peak map[string]int64
	stop chan struct{}
	done chan struct{}
}

func (lr *loadRun) watchRSS() *rss {
	r := &rss{peak: map[string]int64{}, stop: make(chan struct{}), done: make(chan struct{})}

	pids := lr.pids()

	go func() {
		defer close(r.done)

		for {
			for role, cmd := range pids {
				kib, ok := residentKiB(cmd)
				if !ok {
					continue
				}

				r.mu.Lock()
				r.peak[role] = max(r.peak[role], kib)
				r.mu.Unlock()
			}

			select {
			case <-r.stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()

	return r
}

// residentKiB reads a process's resident memory: from /proc where it
// exists (Linux, where a minimal ps may lack -o), otherwise from ps.
func residentKiB(pid int) (int64, bool) {
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if v, found := strings.CutPrefix(line, "VmRSS:"); found {
				kib, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)

				return kib, err == nil
			}
		}

		return 0, false
	}

	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, false
	}

	kib, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)

	return kib, err == nil
}

func (r *rss) end() map[string]int64 {
	close(r.stop)
	<-r.done

	r.mu.Lock()
	defer r.mu.Unlock()

	return maps.Clone(r.peak)
}

// pids reads the running role processes; the watcher takes it once, so
// it never reads e.procs while the test changes it.
func (lr *loadRun) pids() map[string]int {
	out := map[string]int{}

	for role, cmd := range lr.e.procs {
		if cmd.Process != nil {
			out[role] = cmd.Process.Pid
		}
	}

	return out
}

// gauges reads the deletion gauges from the queue's metrics file; ok is
// false while a series is absent.
func (lr *loadRun) gauges() (pending, oldest float64, ok bool) {
	b, err := os.ReadFile(filepath.Join(lr.e.dir, "metrics", "queue.prom"))
	if err != nil {
		return 0, 0, false
	}

	var seen int

	for line := range strings.SplitSeq(string(b), "\n") {
		name, value, found := strings.Cut(line, " ")
		if !found || strings.HasPrefix(line, "#") {
			continue
		}

		v, err := strconv.ParseFloat(value, 64)
		if err != nil {
			continue
		}

		switch name {
		case "switchpost_queue_deletion_pending_bytes":
			pending, seen = v, seen+1
		case "switchpost_queue_deletion_oldest_seconds":
			oldest, seen = v, seen+1
		}
	}

	return pending, oldest, seen == 2
}

// drained waits until the peer holds every accepted message and the
// deletion backlog is empty, and returns how long that took.
func (lr *loadRun) drained(limit time.Duration) (time.Duration, bool) {
	t0 := time.Now()

	// The metrics file is written once a second, so a zero read just
	// after the last delivery can predate that delivery's mark: the
	// gauge must read zero from a file written after delivery caught up.
	var caught time.Time

	for time.Since(t0) < limit {
		if int64(lr.e.lmtp.count()) < lr.accepted.Load() {
			caught = time.Time{}
		} else if caught.IsZero() {
			caught = time.Now()
		}

		p, _, ok := lr.gauges()
		if ok && p == 0 && !caught.IsZero() && lr.metricsWritten().After(caught.Add(time.Second)) {
			return time.Since(t0), true
		}

		time.Sleep(100 * time.Millisecond)
	}

	return time.Since(t0), false
}

// metricsWritten is the modification time of the queue's metrics file.
func (lr *loadRun) metricsWritten() time.Time {
	fi, err := os.Stat(filepath.Join(lr.e.dir, "metrics", "queue.prom"))
	if err != nil {
		return time.Time{}
	}

	return fi.ModTime()
}

// backlog is the deletion phase: load runs while the queue is killed and
// restarted; the gauges are sampled throughout.
type backlog struct {
	PeakPendingBytes  float64 `json:"peak_pending_bytes"`
	PeakOldestSeconds float64 `json:"peak_oldest_seconds"`
	AtRestartBytes    float64 `json:"pending_bytes_after_restart"`
	DrainSeconds      float64 `json:"drain_seconds_after_load"`
	AcceptedAfter     int64   `json:"accepted_after_restart"`
	Refused           int     `json:"refused_during_outage"`
	Drained           bool    `json:"drained"`
}

func (lr *loadRun) interrupted(t *testing.T) backlog {
	var (
		bl   backlog
		mu   sync.Mutex
		stop = make(chan struct{})
		done = make(chan struct{})
	)

	go func() {
		defer close(done)

		for {
			if p, o, ok := lr.gauges(); ok {
				mu.Lock()
				bl.PeakPendingBytes = max(bl.PeakPendingBytes, p)
				bl.PeakOldestSeconds = max(bl.PeakOldestSeconds, o)
				mu.Unlock()
			}

			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()

	var (
		wg       sync.WaitGroup
		after    atomic.Bool
		accepted atomic.Int64
		refused  atomic.Int64
		quit     = make(chan struct{})
	)

	for range 8 {
		wg.Go(func() {
			s := &sender{addr: lr.e.smtp}
			defer s.close()

			for {
				select {
				case <-quit:
					return
				default:
				}

				id := lr.id()
				if _, code := s.send(id, loadMessage(id, 16<<10)); code == 250 {
					lr.accepted.Add(1)

					if after.Load() {
						accepted.Add(1)
					}
				} else {
					refused.Add(1)
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
	}

	time.Sleep(10 * time.Second)

	// The queue dies mid-cleanup; marks persist and drain after restart.
	_ = lr.e.procs["queue"].Process.Signal(syscall.SIGKILL)
	_ = lr.e.procs["queue"].Wait()
	delete(lr.e.procs, "queue")
	lr.e.note("ledger", "queue killed during cleanup")
	lr.e.run(build(t), "queue")
	after.Store(true)

	time.Sleep(2 * time.Second)

	if p, _, ok := lr.gauges(); ok {
		bl.AtRestartBytes = p
	}

	time.Sleep(10 * time.Second)
	close(quit)
	wg.Wait()

	d, ok := lr.drained(3 * time.Minute)

	close(stop)
	<-done

	bl.DrainSeconds, bl.Drained = d.Seconds(), ok
	bl.AcceptedAfter, bl.Refused = accepted.Load(), int(refused.Load())

	return bl
}

type loadResult struct {
	Machine    map[string]string `json:"machine"`
	Store      string            `json:"store"`
	Closed     []stats           `json:"closed_loop"`
	Open       []stats           `json:"below_saturation"`
	RSSSmall   map[string]int64  `json:"rss_peak_kib_small"`
	RSSLarge   map[string]int64  `json:"rss_peak_kib_near_limit"`
	Large      stats             `json:"near_limit"`
	Backlog    backlog           `json:"deletion_backlog"`
	Invariants map[string]bool   `json:"end_invariants"`
	// OpenPreparations counts parts of preparations still within their
	// deadline at the end, for instance one cut off by the killed queue.
	OpenPreparations int                `json:"open_preparations_at_end"`
	Notes            []string           `json:"notes"`
	Phases           map[string]float64 `json:"phase_seconds"`
}

// queueAge sets the queue age of a run's measured messages from the
// mailbox peer's receipt times; call it after catchUp.
func (lr *loadRun) queueAge(st *stats) {
	lr.e.lmtp.mu.Lock()
	got := append([]delivery(nil), lr.e.lmtp.messages...)
	lr.e.lmtp.mu.Unlock()

	var ages []float64

	for _, d := range got {
		_, rest, ok := strings.Cut(d.data, "Message-ID: <")
		if !ok {
			continue
		}

		id, _, _ := strings.Cut(rest, "@")
		if at, ok := st.accepted[id]; ok {
			ages = append(ages, float64(d.at.Sub(at).Microseconds())/1000)
		}
	}

	if len(ages) == 0 {
		return
	}

	slices.Sort(ages)

	q := func(p float64) float64 { return ages[min(len(ages)-1, int(math.Ceil(p*float64(len(ages))))-1)] }
	st.AgeP50, st.AgeP99, st.AgeMax = q(0.50), q(0.99), ages[len(ages)-1]
}

// catchUp waits until delivery and cleanup caught up and returns how
// long that took; it fails the run when they fall behind for good.
func (lr *loadRun) catchUp(what string) float64 {
	d, ok := lr.drained(3 * time.Minute)
	if !ok {
		lr.t.Fatalf("delivery or cleanup did not catch up after %s", what)
	}

	return d.Seconds()
}

const smallSize = 1 << 10

func (lr *loadRun) closedPhase(res *loadResult) {
	r := lr.watchRSS()

	for _, c := range []int{1, 8, 32} {
		for range 3 {
			st := lr.closed(c, 100, 1000, smallSize)
			st.Drain = lr.catchUp("a closed-loop run")
			lr.queueAge(&st)
			res.Closed = append(res.Closed, st)
			lr.t.Logf("closed c=%d: %.0f/s p50 %.1f ms p99 %.1f ms refused %v catch-up %.1fs queue age p50 %.0f p99 %.0f max %.0f ms", c, st.Throughput, st.P50, st.P99, st.Codes, st.Drain, st.AgeP50, st.AgeP99, st.AgeMax)
		}
	}

	res.RSSSmall = r.end()
}

func (lr *loadRun) openPhase(res *loadResult) {
	var best float64
	for _, st := range res.Closed {
		best = max(best, st.Throughput)
	}

	for _, share := range []float64{0.25, 0.5} {
		for range 3 {
			st := lr.open(share*best, 100, 1000, smallSize)
			st.Drain = lr.catchUp("an open-loop run")
			lr.queueAge(&st)
			res.Open = append(res.Open, st)
			lr.t.Logf("open %.0f/s: p50 %.1f ms p99 %.1f ms refused %d catch-up %.1fs queue age p50 %.0f p99 %.0f max %.0f ms", st.Rate, st.P50, st.P99, st.Refused, st.Drain, st.AgeP50, st.AgeP99, st.AgeMax)
		}
	}
}

func (lr *loadRun) largePhase(res *loadResult) {
	r := lr.watchRSS()
	res.Large = lr.closed(8, 20, 300, 60<<10)
	res.RSSLarge = r.end()
	res.Large.Drain = lr.catchUp("the near-limit run")
	lr.queueAge(&res.Large)
	lr.t.Logf("near limit: %.0f/s p99 %.1f ms rss %v", res.Large.Throughput, res.Large.P99, res.RSSLarge)
}

// invariants checks the end state: everything delivered, no content
// left, gauges zero and, for PostgreSQL, counters equal to a recount.
func (lr *loadRun) invariants(res *loadResult) {
	p, o, ok := lr.gauges()

	// A preparation the killed queue left open keeps its part until its
	// deadline: publication is still possible, so it must not go earlier.
	var jobs, parts int

	for _, name := range lr.e.spool() {
		if strings.HasSuffix(name, ".part") {
			parts++
		} else {
			jobs++

			lr.trace(name)
		}
	}

	res.OpenPreparations = parts
	res.Invariants = map[string]bool{
		"every_accepted_message_delivered": int64(lr.e.lmtp.count()) >= lr.accepted.Load(),
		"no_published_content_left":        jobs == 0,
		"deletion_gauges_zero":             ok && p == 0 && o == 0,
	}

	if lr.e.store.pg != nil {
		res.Invariants["counters_equal_recount"] = countersMatch(lr.t, lr.e)
	}
}

// trace logs what the role logs say about a queue ID left behind.
func (lr *loadRun) trace(qid string) {
	lr.t.Logf("content left: %s", qid)

	for _, r := range roles {
		b, err := os.ReadFile(filepath.Join(lr.e.dir, r+".log"))
		if err != nil {
			continue
		}

		for line := range strings.SplitSeq(string(b), "\n") {
			if strings.Contains(line, qid) {
				lr.t.Logf("  %s: %s", r, line)
			}
		}
	}
}

// TestLoad measures one node (M2.5): 3 runs per client count, each 100
// warm-up and 1000 measured messages of 1 KiB.
func TestLoad(t *testing.T) {
	out := loadOut()
	if out == "" {
		t.Skip("SWITCHPOST_LOAD_OUT is not set: the load measurement runs only on request")
	}

	e := start(t)
	e.lmtp.note = nil // the dialogue of thousands of messages is no evidence

	lr := &loadRun{t: t, e: e}
	res := &loadResult{
		Store:  "file",
		Phases: map[string]float64{},
		Machine: map[string]string{
			"os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": strconv.Itoa(runtime.NumCPU()), "go": runtime.Version(),
		},
		Notes: []string{
			"Role programs built without failpoints and without the race detector.",
			"Latency is from the end of the content to the reply (closed loop) or from the scheduled start (below saturation).",
			"Local and indicative: one machine, its storage and fsync behavior, and the store's durability settings decide the numbers.",
		},
	}

	if e.store.pg != nil {
		res.Store = "postgresql"
	}

	for _, ph := range []struct {
		name string
		run  func(*loadResult)
	}{
		{"closed", lr.closedPhase}, {"open", lr.openPhase}, {"near_limit", lr.largePhase},
		{"backlog", func(r *loadResult) { r.Backlog = lr.interrupted(t) }},
	} {
		t0 := time.Now()

		ph.run(res)

		res.Phases[ph.name] = time.Since(t0).Seconds()
	}

	lr.invariants(res)

	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	for k, v := range res.Invariants {
		if !v {
			t.Errorf("end invariant %s does not hold", k)
		}
	}
}
