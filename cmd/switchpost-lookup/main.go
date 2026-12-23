// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-lookup is the optional SwitchPost lookup helper: a
// Postfix Socketmap server whose maps run fixed PostgreSQL queries with
// the key as data. Only this program holds the directory's database
// access; it has no access to the mail queue.
package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/lookuphelper"
)

const program = "switchpost-lookup"

func main() {
	var sf *cli.ServeFlags

	root := cli.NewRoot(program, "lookup helper", func(cmd *cobra.Command) error {
		c, err := sf.LoadView(cmd, "lookup")
		if err != nil {
			return err
		}

		out, err := cli.LogOutput(cmd, c, "lookup", "")
		if err != nil {
			return err
		}

		log := cli.Logger(out, c.LogFormat, c.LogLevel, c.TimingUnit).With("role", "lookup")

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		defer cli.IgnoreReload(log)()

		return lookuphelper.RunRole(ctx, c, log)
	})

	sf = cli.AddServeFlags(root)
	cli.AddConfigCommands(root, "lookup")

	os.Exit(cli.Run(root, os.Args[1:], os.Stdout, os.Stderr))
}
