// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-cleanup is the SwitchPost cleanup role. It takes one
// message at a time from receive, prepends the Received field and
// publishes it to the queue role.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cleanup"
	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/managecli"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-cleanup"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "Input checks and outbound delivery drafts", func(cmd *cobra.Command) error {
		l, err := sf.Load(cmd, "cleanup")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, l.Config, "cleanup", l.Name)
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(l.Config.LogLevel))
		log := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, level).With("role", "cleanup")
		// Management audit records pass every logging.level.
		audit := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, new(slog.LevelVar)).With("role", "cleanup")

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		// SIGHUP offers the configuration again (M3.6 WP-1): the role keeps
		// its generation if anything fails.
		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		candidates := func() (cleanup.Candidate, error) {
			n, err := sf.Load(cmd, "cleanup")
			if err != nil {
				return cleanup.Candidate{}, cli.Detailed(err)
			}

			if n.Name != l.Name {
				return cleanup.Candidate{}, fmt.Errorf("instance changed from %q to %q", l.Name, n.Name)
			}

			return cleanup.Candidate{Config: n.Instance, Gen: n.Gen, LogLevel: n.Config.LogLevel}, nil
		}

		// Scrapes read the registry beside the role (M4.5 WP-4).
		reg := scrape.NewRegistry("cleanup", l.Config)
		scraped := scrape.Serve(ctx, log, l.Config.Prometheus, l.Gen.ScrapeProfiles(), l.Instance.Prometheus.Cleanup, reg)
		log, finish := scrape.Observe(ctx, log, l.Config, l.Gen.OTelProfiles(), "cleanup", l.Name, reg)

		defer func() { stop(); <-scraped; finish() }()

		return cleanup.RunRole(ctx, cleanup.RoleOptions{Metrics: reg, Instance: l.Name, Config: l.Instance, Log: log, Reload: reload, Candidates: candidates, Gen: l.Gen, AdminRoles: l.Config.AdminRoles, AdminRemote: l.Config.AdminRemote, Audit: audit,
			Activated: func(c cleanup.Candidate) { level.Set(cli.Level(c.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "cleanup")
	managecli.Add(root, "cleanup", false)

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
