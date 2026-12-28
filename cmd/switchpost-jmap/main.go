// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-jmap is the optional JMAP submission server of SwitchPost:
// identities, submissions, delayed sending and delivery status for mail clients
// that speak JMAP. It reads messages from a JMAP mail store with the user's own
// credentials and hands them to the native submission service of an instance.
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/jmapserver"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-jmap"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "JMAP submission server", func(cmd *cobra.Command) error {
		c, gen, err := sf.LoadViewGen(cmd, "jmap")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, c, "jmap", "")
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(c.LogLevel))
		log := cli.LoggerVar(out, c.LogFormat, c.TimingUnit, level).With("role", "jmap")

		slog.SetDefault(log) // shared packages without a logger of their own

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		reg := scrape.NewRegistry("jmap", c)
		scraped := scrape.Serve(ctx, log, c.Prometheus, gen.ScrapeProfiles(), c.JMAPService.MetricsListen, reg)
		log, finish := scrape.Observe(ctx, log, c, gen.OTelProfiles(), "jmap", "", reg)

		defer func() { stop(); <-scraped; finish() }()

		return jmapserver.Run(ctx, jmapserver.Options{
			Config: c, Log: log, Reload: reload, Gen: gen, Metrics: reg,
			Candidates: func() (config.Config, *config.Generation, error) { return sf.LoadViewGen(cmd, "jmap") },
			Activated:  func(n config.Config) { level.Set(cli.Level(n.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "jmap")
	root.AddCommand(identitiesCommand())

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}

func identitiesCommand() *cobra.Command {
	parent := &cobra.Command{Use: "identities", Short: "Work on the stored identities"}

	var sf *cli.ServeFlags

	imp := &cobra.Command{
		Use:   "import FILE",
		Short: "Take over the identities of another JMAP server",
		Long: `Reads JSON objects with "account", the account's name at Nauthilus, and "identities", a list of Identity objects (RFC 8621 section 6), from FILE or, for "-", from standard input. ` +
			`All of them are checked before the first is stored. An account that already has stored identities keeps them.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := sf.LoadViewGen(cmd, "jmap")
			if err != nil {
				return err
			}

			in := cmd.InOrStdin()

			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()

				in = io.Reader(f)
			}

			stored, kept, err := jmapserver.Import(cmd.Context(), c, in)
			fmt.Fprintf(cmd.OutOrStdout(), "accounts stored: %d, kept as they are: %d\n", stored, kept)

			return err
		},
	}
	sf = cli.AddServeFlags(imp)
	parent.AddCommand(imp)

	return parent
}
