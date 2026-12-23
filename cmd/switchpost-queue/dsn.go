// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/queue/role"
)

// dsnCommand shows the instance's reports with synthetic data (M16.1).
func dsnCommand() *cobra.Command {
	parent := &cobra.Command{Use: "dsn", Short: "Show delivery reports as the configuration words them", Args: cobra.NoArgs}

	cmd := &cobra.Command{
		Use:   "preview failure|delay|success",
		Short: "Write one report about a synthetic message; nothing is read from the queue or sent",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return cli.UsageError(errors.New("name one of failure, delay and success"))
			}

			l, err := cli.LoadPreview(cmd, "queue")
			if err != nil {
				return err
			}

			b, err := role.PreviewReport(l.Instance, l.Config.DSNTemplates, args[0])
			if err != nil {
				return cli.UsageError(err)
			}

			_, err = cmd.OutOrStdout().Write(b)

			return err
		},
	}
	cli.AddPreviewFlags(cmd)
	parent.AddCommand(cmd)

	return parent
}
