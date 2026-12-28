//go:build e2e && unix

package e2e

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/testpki"
)

// collector is an OTLP/HTTP metrics receiver. A stalled one takes the
// request and never answers.
type collector struct {
	url      string
	requests atomic.Int64
}

func startCollector(t *testing.T, ca *testpki.CA, stalled bool) *collector {
	t.Helper()

	c := &collector{}
	release := make(chan struct{})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.requests.Add(1)

		if stalled {
			<-release

			return
		}

		_, _ = io.Copy(io.Discard, r.Body)

		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").Cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(func() { close(release); srv.Close() })

	c.url = srv.URL + "/v1/metrics"

	return c
}

// TestLoadWithExport (release gate 12) sends the same load with the OTLP
// export off, on and stalled. A collector that answers or one that hangs
// changes neither what is accepted nor what is delivered, and the
// latency stays within a wide bound of the run without export; the figures
// are logged.
func TestLoadWithExport(t *testing.T) {
	const (
		clients  = 8
		warm     = 50
		measured = 200
	)

	ca := testpki.NewCA(t, "collector CA")

	run := func(name string, c *collector) stats {
		e := startConfig(t, "1m", func(cfg, dir string) string {
			if c == nil {
				return cfg
			}

			caPath := filepath.Join(dir, "collector-ca.pem")
			if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
				t.Fatal(err)
			}

			return fmt.Sprintf("tls.profiles:\n  collector:\n    tls.ca_file: %q\notel.metrics: true\notel.interval: \"1s\"\notel.endpoint: %q\notel.tls: {otel.tls_profile_ref: collector}\n", caPath, c.url) + cfg
		})

		// The first export of every role has begun before the load does.
		if c != nil {
			eventually(t, "exports of the four roles", func() bool { return c.requests.Load() >= 4 })
		}

		lr := &loadRun{t: t, e: e}
		st := lr.closed(clients, warm, measured, 1024)

		waitFor(t, "every delivery with export "+name, func() bool { return int64(e.lmtp.count()) >= lr.accepted.Load() })

		if n := int64(e.lmtp.count()); st.Refused != 0 || n != lr.accepted.Load() {
			t.Errorf("export %s: %d refused %v, %d accepted, %d delivered", name, st.Refused, st.Codes, lr.accepted.Load(), n)
		}

		t.Logf("export %s: %.0f/s, p50 %.1f ms, p99 %.1f ms, max %.1f ms", name, st.Throughput, st.P50, st.P99, st.Max)
		e.stopAll()

		return st
	}

	// One pause of the machine holds up all clients at once, which is more
	// than 1% of the messages. Only a latency that is high in every round,
	// next to a new run without export, comes from the export.
	const rounds = 3

	off := run("off", nil)

	for name, stalled := range map[string]bool{"on": false, "stalled": true} {
		for round := 1; ; round++ {
			st, bound := run(name, startCollector(t, ca, stalled)), max(5*off.P99, 500)
			if st.P99 <= bound {
				break
			}

			if round == rounds {
				t.Errorf("export %s: p99 %.1f ms, %.1f ms without export, too high in %d rounds", name, st.P99, off.P99, rounds)

				break
			}

			t.Logf("export %s: p99 %.1f ms, %.1f ms without export, measured again", name, st.P99, off.P99)

			off = run("off", nil)
		}
	}
}
