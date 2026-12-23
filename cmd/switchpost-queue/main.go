// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-queue is the SwitchPost queue role: the only writer
// of queue state. It recovers the store, then serves the ingest socket for
// cleanup and the deliver socket for deliver workers.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/queue/role"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-queue"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "Durable acceptance, queue state and recovery", func(cmd *cobra.Command) error {
		l, err := sf.Load(cmd, "queue")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, l.Config, "queue", l.Name)
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(l.Config.LogLevel))
		log := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, level).With("role", "queue")
		slog.SetDefault(log) // shared packages without a logger of their own
		// Management audit records pass every logging.level.
		audit := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, new(slog.LevelVar)).With("role", "queue")

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		// SIGHUP offers the configuration again (M4.5 WP-1): the role
		// applies soft bounce, report settings and the log level in place
		// and refuses every other change.
		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		candidates := func() (role.Candidate, error) {
			n, err := sf.Load(cmd, "queue")
			if err != nil {
				return role.Candidate{}, cli.Detailed(err)
			}

			if n.Name != l.Name {
				return role.Candidate{}, fmt.Errorf("instance changed from %q to %q", l.Name, n.Name)
			}

			return role.Candidate{Config: n.Config, Gen: n.Gen}, nil
		}

		// Scrapes read the registry beside the role (M4.5 WP-4).
		reg := scrape.NewRegistry("queue", l.Config)
		scraped := scrape.Serve(ctx, log, l.Config.Prometheus, l.Gen.ScrapeProfiles(), l.Instance.Prometheus.Queue, reg)
		log, finish := scrape.Observe(ctx, log, l.Config, l.Gen.OTelProfiles(), "queue", l.Name, reg)

		defer func() { stop(); <-scraped; finish() }()

		return role.Run(ctx, role.Options{
			Instance: l.Name, Config: l.Instance, Profiles: l.Config.PostgreSQL, Routes: l.Config.Routes, Quotas: l.Config.InboundRateLimits, Templates: l.Config.DSNTemplates, AdminRoles: l.Config.AdminRoles, AdminRemote: l.Config.AdminRemote, TLS: l.Config.TLS, Log: log, Audit: audit,
			Reload: reload, Candidates: candidates, Gen: l.Gen,
			Activated: func(c role.Candidate) { level.Set(cli.Level(c.Config.LogLevel)) }, Metrics: queueMetrics(l.Instance.Prometheus.Queue, l.Config.OTelMetrics, reg), ScrapeTLS: scrapeTLS(l.Instance.Prometheus.Queue, l.Config.Prometheus),
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "queue")
	root.AddCommand(moveCommand(), dsnCommand())
	addAdminCommands(root)

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}

// queueMetrics is the registry the queue role counts into when a scrape
// listener serves it or OTLP exports it; nil lets the
// role sample its store only for a metrics file.
func queueMetrics(listen string, otlp bool, reg *metrics.Registry) *metrics.Registry {
	if listen == "" && !otlp {
		return nil
	}

	return reg
}

// scrapeTLS is the TLS profile the queue's scrape listener serves.
func scrapeTLS(listen string, p config.Prometheus) string {
	if listen == "" {
		return ""
	}

	return string(p.TLSProfile)
}
