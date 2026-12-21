package deliver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// tlsrptBatchPath is where the reporting service accepts batches.
const tlsrptBatchPath = "/v1/batches"

// startTLSRPT starts the aggregation and handoff of TLS findings for the
// instance's reporting organization (M3.4 WP-7a). It returns the
// recorder for MXConfig.Report, nil without an organization, and stop,
// which closes the open batch and gives the handoff the organization's
// timeout before it ends. The mail path never waits for either.
func startTLSRPT(ctx context.Context, c config.Config, ic config.Instance, instance string, log *slog.Logger) (func(tlsrpt.Finding), func(), error) {
	name := string(ic.TLSRPTOrganization)
	if name == "" {
		return nil, func() {}, nil
	}

	org := c.TLSRPT[name]

	host, _, err := net.SplitHostPort(org.Endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("tlsrpt organization %s: %w", name, err)
	}

	cfg, err := credfile.ClientTLS(c.TLS[string(org.TLSProfile)], host)
	if err != nil {
		return nil, nil, fmt.Errorf("tlsrpt organization %s: %w", name, err)
	}

	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConns: 2},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var (
		agg       *tlsrpt.Aggregator
		lastRetry time.Time
	)

	q := tlsrpt.NewQueue(tlsrpt.QueueConfig{
		Sink:            tlsrpt.HTTPSink{URL: "https://" + org.Endpoint + tlsrptBatchPath, Client: client},
		MaxPendingBytes: int(org.MaxPendingBytes),
		Timeout:         org.Timeout.Std(),
		OnLost: func(n int64, why string) {
			log.Warn("tls report findings lost", "organization", name, "sessions", n, "reason", why)
		},
		Lose: func(n int64) { agg.Lose(n) },
		OnRetry: func(err error, pending int) {
			// At most one warning a minute: an expired client
			// certificate or an unreachable service stays visible.
			if time.Since(lastRetry) >= time.Minute {
				lastRetry = time.Now()

				log.Warn("tls report handoff failed, retrying", "organization", name, "pending_batches", pending, "error", err)
			}
		},
	})

	agg = tlsrpt.NewAggregator(name, instance, tlsrpt.Limits{
		Interval: org.BatchInterval.Std(), MaxEntries: int(org.MaxEntries), MaxBytes: int(org.MaxBatchBytes),
	}, nil, q.Add)

	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})

	go func() {
		defer close(done)

		q.Run(run)
	}()

	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()

		for {
			select {
			case <-run.Done():
				return
			case <-t.C:
				agg.Tick()
			}
		}
	}()

	log.Info("tls reporting enabled", "organization", name, "run", agg.Run())

	stop := func() {
		agg.Flush()
		q.Kick()

		deadline := time.Now().Add(org.Timeout.Std())
		for q.Pending() > 0 && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}

		if n := q.Pending(); n > 0 {
			log.Warn("tls report batches not handed off at stop", "organization", name, "batches", n, "sessions", q.PendingSessions())
		}

		cancel()
		<-done
	}

	return agg.Record, stop, nil
}
