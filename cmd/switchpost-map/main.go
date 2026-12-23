// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-map builds the immutable LMDB files that serve as
// local lookup maps (lookup.type: lmdb) and reads them back. It publishes a
// file in one step; the roles take it at their next reload.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/mapfile"
)

func main() {
	os.Exit(cli.Run(newRoot(), os.Args[1:], os.Stdout, os.Stderr))
}

func newRoot() *cobra.Command {
	root := cli.NewRoot("switchpost-map", "builds and reads local lookup maps", func(*cobra.Command) error {
		return errors.New("name a command: build, check, get or dump")
	})
	root.AddCommand(buildCommand(), checkCommand(), getCommand(), dumpCommand())

	return root
}

func buildCommand() *cobra.Command {
	var fold bool

	c := &cobra.Command{
		Use:   "build SOURCE MAP",
		Short: "Build MAP from a text table and publish it",
		Long: "Build MAP from SOURCE, a table of \"key value\" lines as postmap(1) reads them; - reads standard input.\n" +
			"The new file is written beside MAP, read back in full and renamed, so MAP is always the old or the complete\n" +
			"new version. Reload the roles that use it afterwards.\n\nA MAP whose name ends in .cdb is a cdb file (lookup.type cdb), any other an LMDB file (lookup.type lmdb).",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := cmd.InOrStdin()

			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}

				defer func() { _ = f.Close() }()

				in = f
			}

			es, err := mapfile.Read(in, fold)
			if err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}

			if err := mapfile.Build(mapfile.Format(args[1]), args[1], es, 0o640); err != nil {
				return err
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %d entries\n", args[1], len(es))

			return err
		},
	}
	c.Flags().BoolVar(&fold, "fold", false, "make keys lower case, as postmap does by default")

	return c
}

// opened runs f on the open, fully checked map.
func opened(path string, f func(mapfile.Map) error) error {
	d, err := mapfile.Open(mapfile.Format(path), path)
	if err != nil {
		return err
	}

	return errors.Join(f(d), d.Close())
}

func checkCommand() *cobra.Command {
	return &cobra.Command{
		Use: "check MAP", Short: "Check all of MAP and count its entries", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return opened(args[0], func(d mapfile.Map) error {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s: %d entries\n", args[0], d.Len())

				return err
			})
		},
	}
}

func getCommand() *cobra.Command {
	return &cobra.Command{
		Use: "get MAP KEY", Short: "Print the value of KEY; fails when MAP has none", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return opened(args[0], func(d mapfile.Map) error {
				v, ok, err := d.Get([]byte(args[1]))

				switch {
				case err != nil:
					return err
				case !ok:
					return errors.New("no such key")
				}

				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", v)

				return err
			})
		},
	}
}

func dumpCommand() *cobra.Command {
	return &cobra.Command{
		Use: "dump MAP", Short: "Print MAP as a text table that build reads", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return opened(args[0], func(d mapfile.Map) error { return dump(cmd.OutOrStdout(), d) })
		},
	}
}

func dump(w io.Writer, d mapfile.Map) error {
	return d.Each(func(k, v []byte) error { return mapfile.Write(w, k, v) })
}
