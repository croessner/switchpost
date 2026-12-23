// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-tlsrpt is the SwitchPost TLS reporting service. It
// accepts the partial aggregates of the delivery processes over mutual
// TLS, merges them per policy domain and UTC day and sends the RFC 8460
// reports. It has no access to the mail queue.
package main

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/scrape"
	"github.com/croessner/switchpost/internal/tlsrpt/service"
)

const program = "switchpost-tlsrpt"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "SMTP TLS reporting service", func(cmd *cobra.Command) error {
		c, gen, err := sf.LoadViewGen(cmd, "tlsrpt")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, c, "tlsrpt", "")
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(c.LogLevel))
		log := cli.LoggerVar(out, c.LogFormat, c.TimingUnit, level).With("role", "tlsrpt")
		slog.SetDefault(log) // shared packages without a logger of their own

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		// SIGHUP reads the TLS profile's files again and applies the log
		// level (M4.5 WP-1); every other change needs a restart.
		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		// Scrapes read the registry beside the role (M4.5 WP-4).
		reg := scrape.NewRegistry("tlsrpt", c)
		scraped := scrape.Serve(ctx, log, c.Prometheus, gen.ScrapeProfiles(), c.TLSRPTService.MetricsListen, reg)
		log, finish := scrape.Observe(ctx, log, c, gen.OTelProfiles(), "tlsrpt", "", reg)

		defer func() { stop(); <-scraped; finish() }()

		return service.Run(ctx, service.RoleOptions{
			Config: c, Log: log, Reload: reload, Gen: gen, Metrics: reg,
			Candidates: func() (config.Config, *config.Generation, error) { return sf.LoadViewGen(cmd, "tlsrpt") },
			Activated:  func(n config.Config) { level.Set(cli.Level(n.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "tlsrpt")

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
