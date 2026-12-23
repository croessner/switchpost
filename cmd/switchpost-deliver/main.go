// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-deliver is the SwitchPost deliver role. It takes
// lease bundles from the queue role and delivers them over SMTP or LMTP to
// the route's next hop.
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/deliver"
	"github.com/croessner/switchpost/internal/managecli"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-deliver"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "SMTP and LMTP outbound delivery", func(cmd *cobra.Command) error {
		l, err := sf.Load(cmd, "deliver")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, l.Config, "deliver", l.Name)
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(l.Config.LogLevel))
		log := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, level).With("role", "deliver")
		// Management audit records pass every logging.level.
		audit := cli.LoggerVar(out, l.Config.LogFormat, l.Config.TimingUnit, new(slog.LevelVar)).With("role", "deliver")

		slog.SetDefault(log) // shared packages without a logger of their own

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		// SIGHUP offers the configuration again (M3.6 WP-1): the role keeps
		// its generation if anything fails.
		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		candidates := func() (deliver.Candidate, error) {
			n, err := sf.Load(cmd, "deliver")
			if err != nil {
				return deliver.Candidate{}, cli.Detailed(err)
			}

			if n.Name != l.Name {
				return deliver.Candidate{}, fmt.Errorf("instance changed from %q to %q", l.Name, n.Name)
			}

			return deliver.Candidate{Config: n.Config, Gen: n.Gen, LogLevel: n.Config.LogLevel}, nil
		}

		// Scrapes read the registry beside the role (M4.5 WP-4).
		reg := scrape.NewRegistry("deliver", l.Config)
		scraped := scrape.Serve(ctx, log, l.Config.Prometheus, l.Gen.ScrapeProfiles(), l.Instance.Prometheus.Deliver, reg)
		log, finish := scrape.Observe(ctx, log, l.Config, l.Gen.OTelProfiles(), "deliver", l.Name, reg)

		defer func() { stop(); <-scraped; finish() }()

		return deliver.RunRole(ctx, deliver.RoleOptions{
			Metrics:  reg,
			Instance: l.Name, Config: l.Config, Log: log, Reload: reload, Candidates: candidates, Gen: l.Gen, AdminRoles: l.Config.AdminRoles, AdminRemote: l.Config.AdminRemote, Audit: audit,
			Activated: func(c deliver.Candidate) { level.Set(cli.Level(c.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "deliver")
	managecli.Add(root, "deliver", true)

	var sender, recipient, route string

	var (
		asJSON bool
		job    deliver.PreviewJob
	)

	cli.AddRoutePreview(root, "deliver", func(c *cobra.Command) {
		c.Flags().StringVar(&sender, "sender", "", "effective envelope sender, <> for the null reverse-path (required)")
		c.Flags().StringVar(&recipient, "recipient", "", "effective envelope recipient, after aliases and rewrites (required)")
		c.Flags().StringVar(&route, "route", "", "inbound route of a relayed recipient (default: from smtpd.inbound_domains)")
		c.Flags().StringVar(&job.QueueID, "queue-id", "", "queue ID of a job, for its share of a route group")
		c.Flags().IntVar(&job.Recipient, "recipient-index", 0, "position of the recipient in that job, from 0")
		c.Flags().StringSliceVar(&job.Without, "without", nil, "group members left out at the attempt, as deliver logged them")
		c.Flags().BoolVar(&asJSON, "json", false, "write JSON")
		_ = c.MarkFlagRequired("recipient")
		_ = c.MarkFlagRequired("sender")
	}, func(cmd *cobra.Command, c config.Config, instance string) error {
		switch sender {
		case "<>":
			sender = ""
		case "":
			return errors.New("--sender: give <> for the null reverse-path")
		}

		p, err := deliver.PreviewRoute(c, instance, sender, recipient, route, job)
		if err != nil {
			return err
		}

		return deliver.WritePreview(cmd.OutOrStdout(), p, asJSON)
	})

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
