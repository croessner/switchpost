// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/queue/role"
)

// moveCommand moves an instance's queue to another store (M15.5).
func moveCommand() *cobra.Command {
	var from, to, instance, discard string

	cmd := &cobra.Command{
		Use:   "move-store",
		Short: "Move the queue to another store, with the queue roles of both stopped",
		Long: `Move an instance's queue from the store of one configuration to the store of
another, from files to PostgreSQL, back, or to another directory or namespace.

Stop every role of the instance first. Deliveries that still hold a lease are
waited for. Every job, its history and its content is copied and compared at the
target before the source is closed for good and the target opens, so a move that
is interrupted never leaves two queues; run the same command again. A store the
queue has left refuses to start. It can take the queue back by a move the other way.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()

			options := func(path string) (role.Options, error) {
				l, err := cli.LoadFile(cmd, path, instance, "queue")

				return role.Options{Instance: l.Name, Config: l.Instance, Profiles: l.Config.PostgreSQL, Quotas: l.Config.InboundRateLimits, TLS: l.Config.TLS}, err
			}

			src, err := options(from)
			if err != nil {
				return err
			}

			dst, err := options(to)
			if err != nil {
				return err
			}

			return role.MoveStore(ctx, src, dst, discard, cmd.OutOrStdout())
		},
	}

	cmd.Flags().StringVar(&from, "from-config", "", "configuration whose store holds the queue")
	cmd.Flags().StringVar(&to, "to-config", "", "configuration whose store takes it")
	cmd.Flags().StringVar(&discard, "discard", "", "ID of an earlier move that was given up, whose complete copy in the target may be removed")
	cmd.Flags().StringVar(&instance, "instance", "", "instance name, the same in both; needed with several instances")

	for _, f := range []string{"from-config", "to-config"} {
		_ = cmd.MarkFlagRequired(f)
	}

	return cmd
}
