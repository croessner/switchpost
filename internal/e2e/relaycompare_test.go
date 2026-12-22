//go:build e2e && unix

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

// compareOut names the file TestRelayComparison writes; empty skips it.
const compareOut = "SWITCHPOST_RELAY_COMPARE"

type relayRun struct {
	Transport  string  `json:"transport"`
	Parallel   int     `json:"parallel"`
	Bytes      int     `json:"message_bytes"`
	Messages   int     `json:"messages"`
	Seconds    float64 `json:"seconds"`
	PerSecond  float64 `json:"handoffs_per_second"`
	MeanMillis float64 `json:"mean_handoff_ms"`
}

// TestRelayComparison (M8.1) measures the internal handoff over SMTP and
// gRPC between two instances on one host. Both use TLS with a verified
// server, both relay hosts are the same program with the same durable
// store, and the queue is filled before delivery starts, so the figures are
// the handoff's and not the submission's. SMTP opens a connection for each
// message, as deliver does today; gRPC shares one channel and proves its
// service with each call, which the SMTP side leaves out.
func TestRelayComparison(t *testing.T) {
	out := os.Getenv(compareOut)
	if out == "" {
		t.Skip(compareOut + " is not set")
	}

	n := 1000
	if v, err := strconv.Atoi(os.Getenv("SWITCHPOST_RELAY_MESSAGES")); err == nil {
		n = v
	}

	var runs []relayRun

	for _, size := range []int{2 << 10, 50 << 10} {
		for _, parallel := range []int{1, 8} {
			for _, transport := range []string{"smtp", "grpc"} {
				r := compareRun(t, transport, parallel, size, n)
				t.Logf("%+v", r)

				runs = append(runs, r)
			}
		}
	}

	b, err := json.MarshalIndent(map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU(), "store": os.Getenv("SWITCHPOST_E2E_STORE"), "runs": runs}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func compareRun(t *testing.T, transport string, parallel, size, n int) relayRun {
	t.Helper()

	r := relayRun{Transport: transport, Parallel: parallel, Bytes: size, Messages: n}

	t.Run(fmt.Sprintf("%s-%d-%d", transport, parallel, size), func(t *testing.T) {
		ca := testpki.NewCA(t, "handoff CA")
		addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
		limits := func(cfg string) string {
			return strings.Replace(cfg, "    smtp.max_parallel: 4\n", fmt.Sprintf("    smtp.max_parallel: %d\n", parallel), 1)
		}

		var hub *env

		if transport == "grpc" {
			hub = startConfig(t, "1m", relayHost(t, ca, addr, ""))
		} else {
			hub = startConfig(t, "1m", tlsHop(t, ca, nil))
		}

		src := startConfig(t, "1m", func(cfg, dir string) string {
			if transport == "grpc" {
				return limits(relaySource(t, ca, addr)(cfg, dir))
			}

			cfg = tlsHop(t, ca, map[string]string{"hub": hub.smtp})(cfg, dir)

			return limits(mustReplace(cfg, "      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: mailbox\n", "      - smtpd.domain: \"example.test\"\n        smtpd.route_ref: hub\n"))
		})
		_, _ = src.stop("deliver")
		fillQueue(t, src, n, size)

		start := time.Now()

		src.restart("deliver")

		for len(src.spool()) > 0 {
			if time.Since(start) > 5*time.Minute {
				t.Fatal("the handoffs did not finish")
			}

			time.Sleep(20 * time.Millisecond)
		}

		r.Seconds = time.Since(start).Seconds()
		r.PerSecond = float64(n) / r.Seconds
		r.MeanMillis = r.Seconds * 1000 * float64(parallel) / float64(n)
	})

	return r
}

// fillQueue queues n messages of size octets over a few sessions.
func fillQueue(t *testing.T, e *env, n, size int) {
	t.Helper()

	content := "Subject: load\r\nFrom: sender@example.org\r\n\r\n" + strings.Repeat(strings.Repeat("x", 70)+"\r\n", size/72)

	var wg sync.WaitGroup

	for w := range 8 {
		wg.Go(func() {
			c := e.dialWhenReady()

			for i := w; i < n; i += 8 {
				if rp := send(t, c, "sender@example.org", []string{"a@example.test"}, content); !strings.HasPrefix(rp, "250 ") {
					t.Errorf("reply %q", rp)

					return
				}
			}
		})
	}

	wg.Wait()
}
