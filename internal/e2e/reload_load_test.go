//go:build e2e && unix

package e2e

import (
	"regexp"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// keepReloading sends SIGHUP to every role each 200 ms until stop closes,
// and closes stopped then.
func (e *env) keepReloading(roles []string, rounds *atomic.Int64, stop <-chan struct{}, stopped chan<- struct{}) {
	defer close(stopped)

	for {
		select {
		case <-stop:
			return
		case <-time.After(200 * time.Millisecond):
		}

		for _, role := range roles {
			_ = e.procs[role].Process.Signal(syscall.SIGHUP)
		}

		rounds.Add(1)
	}
}

// loadID finds loadMessage's Message-ID.
var loadID = regexp.MustCompile(`<l[0-9]+@load\.example\.test>`)

// TestReloadUnderLoad (M5.2, availability during a reload) reloads the
// four roles over and over while clients send without a pause: no offer is
// refused, no session breaks and every accepted message arrives once.
func TestReloadUnderLoad(t *testing.T) {
	const (
		clients = 8
		n       = 200
		reloads = 20
	)

	e := start(t)
	lr := &loadRun{t: t, e: e}
	roles := []string{"receive", "cleanup", "queue", "deliver"}
	stop, stopped := make(chan struct{}), make(chan struct{})

	var rounds atomic.Int64

	go e.keepReloading(roles, &rounds, stop, stopped)

	var st stats

	// The machine decides how many messages pass during the reloads.
	for rounds.Load() < reloads {
		st = lr.closed(clients, 0, n, 1024)

		if st.Refused != 0 {
			t.Errorf("%d offers refused: %v", st.Refused, st.Codes)
		}
	}

	close(stop)
	<-stopped

	waitFor(t, "every delivery", func() bool { return int64(e.lmtp.count()) >= lr.accepted.Load() })

	// A repeated delivery would follow the first within the retry delay.
	time.Sleep(3 * time.Second)

	seen := map[string]int{}

	e.lmtp.mu.Lock()
	for _, d := range e.lmtp.messages {
		seen[loadID.FindString(d.data)]++
	}
	e.lmtp.mu.Unlock()

	for id, k := range seen {
		if id == "" || k != 1 {
			t.Errorf("message %q delivered %d times", id, k)
		}
	}

	if int64(len(seen)) != lr.accepted.Load() {
		t.Errorf("%d accepted, %d delivered", lr.accepted.Load(), len(seen))
	}

	for _, role := range roles {
		// Signals that arrive during a reload are taken together.
		if a := len(e.logLines(role, "reload activated")); a < 3 || int64(a) > rounds.Load() {
			t.Errorf("%s: %d reloads activated in %d rounds", role, a, rounds.Load())
		}

		if r := e.logLines(role, "reload refused, keeping the active generation"); len(r) != 0 {
			t.Errorf("%s: reload refused: %v", role, r[0])
		}
	}

	t.Logf("%d messages in %d rounds of reloads; at the end %.0f/s, p50 %.1f ms, p99 %.1f ms, max %.1f ms", lr.accepted.Load(), rounds.Load(), st.Throughput, st.P50, st.P99, st.Max)
}
