// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-receive is the SwitchPost receive role. It serves the
// instance's SMTP and LMTP listeners and hands accepted messages to the
// cleanup role.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/managecli"
	"github.com/croessner/switchpost/internal/receive"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-receive"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "SMTP reception and submission", func(cmd *cobra.Command) error {
		l, err := sf.Load(cmd, "receive")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, l.Config, "receive", l.Name)
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(l.Config.LogLevel))
		log := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, level).With("role", "receive")
		slog.SetDefault(log) // shared packages without a logger of their own
		// Management audit records pass every logging.level.
		audit := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, new(slog.LevelVar)).With("role", "receive")

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		// SIGHUP offers the configuration again: the same compiler checks
		// it, and the role keeps its generation if anything fails.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)

		defer func() { signal.Stop(hup); close(hup) }()

		reload := make(chan struct{}, 1)

		go func() {
			for range hup {
				select {
				case reload <- struct{}{}:
				default: // one pending reload is enough
				}
			}
		}()

		candidates := func() (receive.Candidate, error) {
			n, err := sf.Load(cmd, "receive")
			if err != nil {
				return receive.Candidate{}, cli.Detailed(err)
			}

			if n.Name != l.Name {
				return receive.Candidate{}, fmt.Errorf("instance changed from %q to %q", l.Name, n.Name)
			}

			return receive.Candidate{Config: n.Instance, TLS: n.Config.TLS, Nauthilus: n.Config.Nauthilus, Routes: n.Config.Routes, DNS: n.Config.DNS, Gen: n.Gen, LogLevel: n.Config.LogLevel}, nil
		}

		// Scrapes read the registry beside the role (M4.5 WP-4).
		reg := scrape.NewRegistry("receive", l.Config)
		scraped := scrape.Serve(ctx, log, l.Config.Prometheus, l.Gen.ScrapeProfiles(), l.Instance.Prometheus.Receive, reg)
		log, finish := scrape.Observe(ctx, log, l.Config, l.Gen.OTelProfiles(), "receive", l.Name, reg)

		defer func() { stop(); <-scraped; finish() }()

		return receive.RunRole(ctx, receive.RoleOptions{
			Instance: l.Name, Config: l.Instance, TLS: l.Config.TLS, Nauthilus: l.Config.Nauthilus, Routes: l.Config.Routes, DNS: l.Config.DNS, Log: log,
			Reload: reload, Candidates: candidates, Gen: l.Gen, AdminRoles: l.Config.AdminRoles, AdminRemote: l.Config.AdminRemote, Audit: audit, Metrics: reg,
			Activated: func(c receive.Candidate) { level.Set(cli.Level(c.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "receive")
	managecli.Add(root, "receive", true, managecli.Decisions)
	root.AddCommand(simulateCommand())

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
