// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-mcp is the optional read-only MCP endpoint of
// SwitchPost: AI assistants of authorized people read the state of the
// instances through it. It asks the roles over their management sockets with
// the permission inspect and has no other access to them or to the mail.
package main

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/mcpserver"
	"github.com/croessner/switchpost/internal/scrape"
)

const program = "switchpost-mcp"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "read-only MCP endpoint", func(cmd *cobra.Command) error {
		c, gen, err := sf.LoadViewGen(cmd, "mcp")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, c, "mcp", "")
		if err != nil {
			return err
		}

		// logging.level is next_session: a reload changes it in place.
		level := new(slog.LevelVar)
		level.Set(cli.Level(c.LogLevel))
		log := cli.LoggerVar(out, c.LogFormat, c.TimingUnit, level).With("role", "mcp")
		audit := cli.LoggerVar(out, c.LogFormat, c.TimingUnit, new(slog.LevelVar)).With("role", "mcp")

		slog.SetDefault(log) // shared packages without a logger of their own

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		reload, stopReload := cli.ReloadSignal()
		defer stopReload()

		reg := scrape.NewRegistry("mcp", c)
		scraped := scrape.Serve(ctx, log, c.Prometheus, gen.ScrapeProfiles(), c.MCPService.MetricsListen, reg)
		log, finish := scrape.Observe(ctx, log, c, gen.OTelProfiles(), "mcp", "", reg)

		defer func() { stop(); <-scraped; finish() }()

		return mcpserver.Run(ctx, mcpserver.Options{
			Config: c, Log: log, Audit: audit, Reload: reload, Gen: gen, Metrics: reg,
			Candidates: func() (config.Config, *config.Generation, error) { return sf.LoadViewGen(cmd, "mcp") },
			Activated:  func(n config.Config) { level.Set(cli.Level(n.LogLevel)) },
		})
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "mcp")

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
