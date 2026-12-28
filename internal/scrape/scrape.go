// Package scrape serves a role's metrics registry to Prometheus beside
// the role (M4.5 WP-4).
package scrape

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/metrics/otlp"

	"github.com/croessner/switchpost/internal/buildinfo"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/timing"
)

// NewRegistry returns a role's metrics registry with its build
// information series (M4.5 WP-4): the role and version are fixed per
// process, so the series count stays one. The start time lets an alert
// see a role that restarts faster than it is scraped.
func NewRegistry(role string, c config.Config) *metrics.Registry {
	reg := metrics.New(int(c.SeriesBudget))
	reg.Short, reg.Long = config.Seconds(c.Buckets), config.Seconds(c.QueueBuckets)
	reg.Gauge("switchpost_build_info", "Build of the running role process.", "role", "version").Set(1, role, metrics.Value(buildinfo.Effective()))
	reg.Gauge("switchpost_process_start_time_seconds", "Unix time the role process started.", "role").Set(float64(time.Now().Unix()), role)

	return reg
}

// measured are the operations each role measures (docs/telemetry.md).
var measured = map[string][]timing.Kind{
	"receive": {timing.Config, timing.SMTPCommand, timing.Setup, timing.Handshake, timing.DNS, timing.Lookup, timing.Policy, timing.Lua, timing.LuaWait, timing.LuaRestart, timing.Hook, timing.HookRequest},
	"cleanup": {timing.Config, timing.Lua, timing.LuaWait, timing.LuaRestart},
	"queue":   {timing.Config, timing.Store, timing.API, timing.Lua, timing.LuaWait, timing.LuaRestart},
	"deliver": {timing.Config, timing.Transport, timing.Connect, timing.Handshake, timing.DNS, timing.Lookup, timing.Lua, timing.LuaWait, timing.LuaRestart, timing.Hook, timing.HookRequest},
	"tlsrpt":  {timing.DNS},
	"mcp":     {timing.MCPTool},
	"jmap":    {timing.JMAPMethod, timing.JMAPStore, timing.JMAPHandoff},
}

// Serve answers Prometheus scrapes of regs on listen until ctx
// ends; an empty listen serves nothing. It runs beside the role and never
// stops it: a listener that cannot start or fails is logged, and the
// scraper's up series shows the gap (telemetry contract, failure
// scenarios). The returned channel closes when the listener has ended.
func Serve(ctx context.Context, log *slog.Logger, scrape config.Prometheus, profiles map[string]config.TLSProfile, listen string, regs ...*metrics.Registry) <-chan struct{} {
	done := make(chan struct{})
	if listen == "" {
		close(done)

		return done
	}

	go func() {
		defer close(done)

		// The rotation ends with the listener.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()

		var cfg *tls.Config

		if ref := string(scrape.TLSProfile); ref != "" {
			c, err := rotating(ctx, log, profiles[ref], RotateInterval)
			if err != nil {
				log.Error("metrics listener not started", "listen", listen, "error", err)

				return
			}

			cfg = c
		}

		timeout := time.Duration(scrape.ScrapeTimeout)
		if timeout <= 0 {
			timeout = 3 * time.Second
		}

		err := metrics.Serve(ctx, metrics.ServeConfig{Listen: listen, Path: scrape.Path, Timeout: timeout, TLS: cfg, Log: log}, regs...)
		if err != nil {
			log.Error("metrics listener failed", "listen", listen, "error", err)
		}
	}()

	return done
}

// RotateInterval is how often a scrape listener reads its TLS profile's
// files again, so a renewed certificate or client CA at the same paths
// serves the next connection; a changed path needs a restart of the role.
var RotateInterval = time.Minute

// rotating returns a TLS configuration that serves the profile as read
// last: it reads the files again every interval until ctx ends and keeps
// the last good configuration when a read fails (logged once until a
// read succeeds again).
func rotating(ctx context.Context, log *slog.Logger, p config.TLSProfile, interval time.Duration) (*tls.Config, error) {
	first, err := credfile.ServerTLS(p)
	if err != nil {
		return nil, err
	}

	// The load check requires a verified client certificate; refuse
	// anything else here as well.
	if first.ClientAuth != tls.RequireAndVerifyClientCert {
		return nil, errors.New("the scrape TLS profile does not require a verified client certificate")
	}

	var current atomic.Pointer[tls.Config]
	current.Store(first)

	go func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()

		failed := false

		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}

			c, err := credfile.ServerTLS(p)

			switch {
			case err != nil && !failed:
				failed = true

				log.Warn("metrics listener keeps its TLS files; reading them again failed", "error", err)
			case err == nil:
				if failed {
					failed = false

					log.Info("metrics listener read its TLS files again")
				}

				current.Store(c)
			}
		}
	}()

	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return current.Load(), nil },
	}, nil
}

// Observe installs the process's measuring point for role and starts the
// OTLP signals the configuration enables: metrics (Export), and with
// otel.traces and otel.logs spans and a copy of the operational log, in
// batches (M7.1). It returns the logger to use and a call that exports what
// waits and ends everything; ctx must have ended for the metrics.
func Observe(ctx context.Context, log *slog.Logger, c config.Config, profiles map[string]config.TLSProfile, role, instance string, reg *metrics.Registry) (*slog.Logger, func()) {
	exported := Export(ctx, log, c, profiles, role, instance, reg)
	batch := otlp.BatchConfig{Buffer: int(c.OTelBatch.BufferSpans), Batch: int(c.OTelBatch.BatchSpans), Interval: c.OTelBatch.Interval.Std(), Timeout: c.OTelBatch.Timeout.Std()}

	var (
		signals *otlp.Signals
		tracer  *timing.Tracer
		closers []func()
	)

	if c.OTelTraces || c.OTelLogs {
		signals = otlp.NewSignals(reg)
	}

	// The exporters log to the local log only: a failing log export never
	// feeds itself.
	out, shared := log, exportConfig(log, c, profiles, role, instance)

	if c.OTelTraces {
		cfg := shared
		cfg.Endpoint = c.OTelTracesEndpoint
		spans := otlp.NewSpans(cfg, batch, signals)
		rate, _ := strconv.ParseFloat(c.OTelSampleRate, 64) // checked at load
		tracer = timing.NewTracer(spans, rate)

		closers = append(closers, spans.Close)
	}

	if c.OTelLogs {
		cfg := shared
		cfg.Endpoint = c.OTelLogsEndpoint
		records := otlp.NewRecords(cfg, batch, signals)
		out = slog.New(records.Tee(log.Handler()))

		closers = append(closers, records.Close)
	}

	timing.Install(timing.New(reg, tracer, measured[role]...))

	return out, func() {
		<-exported

		for _, f := range closers {
			f()
		}
	}
}

// Export pushes regs to the OTLP collector of c every otel.interval
// until ctx ends, when otel.metrics is true (M4.5 WP-4d); otherwise it
// does nothing. Like Serve it runs beside the role and never stops it. The
// returned channel closes when export has ended.
func Export(ctx context.Context, log *slog.Logger, c config.Config, profiles map[string]config.TLSProfile, role, instance string, regs ...*metrics.Registry) <-chan struct{} {
	done := make(chan struct{})
	if !c.OTelMetrics {
		close(done)

		return done
	}

	cfg := exportConfig(log, c, profiles, role, instance)
	cfg.Endpoint = c.OTelEndpoint

	go func() {
		defer close(done)

		otlp.Run(ctx, cfg, regs...)
	}()

	return done
}

// exportConfig is what every signal shares: the resource names the
// service, its version, the role and the instance, plus otel.resource.
func exportConfig(log *slog.Logger, c config.Config, profiles map[string]config.TLSProfile, role, instance string) otlp.Config {
	res := []otlp.Attribute{
		{Key: "service.name", Value: c.OTelServiceName},
		{Key: "service.version", Value: buildinfo.Effective()},
		// Each process gets its own identity, so cumulative series of two
		// roles, instances or hosts never mix in the receiver.
		{Key: "service.instance.id", Value: instanceID(role, instance)},
		{Key: "switchpost.role", Value: role},
	}
	if instance != "" {
		res = append(res, otlp.Attribute{Key: "switchpost.instance", Value: instance})
	}

	for _, k := range slices.Sorted(maps.Keys(c.OTelResource)) {
		res = append(res, otlp.Attribute{Key: k, Value: c.OTelResource[k]})
	}

	cfg := otlp.Config{
		Interval: time.Duration(c.OTelInterval), Resource: res,
		Scope: "switchpost", Version: buildinfo.Effective(), Start: time.Now(), Log: log,
	}

	if ref := string(c.OTelTLS.TLSProfile); ref != "" {
		p := profiles[ref]
		cfg.TLS = func() (*tls.Config, error) { return credfile.ClientTLS(p, "") }
	}

	if c.OTelCredentials.IsSet() {
		cfg.Token = func() (string, error) { return credfile.ReadSecret(c.OTelCredentials, "otel.credentials") }
	}

	return cfg
}

// instanceID is the OTLP service.instance.id of one role process: the
// host name, the configured instance and the role. Two replicas of a
// role and instance run on different hosts, since they share the
// instance's runtime directory otherwise.
func instanceID(role, instance string) string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}

	if instance == "" {
		return host + "/" + role
	}

	return host + "/" + instance + "/" + role
}
