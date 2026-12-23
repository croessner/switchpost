// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Package cli bundles the Cobra conventions shared by SwitchPost programs:
// version output, error presentation and stable exit codes.
//
// It deliberately contains no role registry. Each program under cmd/ builds
// its own command and imports only the components it needs.
package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/buildinfo"
)

// Stable process exit codes shared by all SwitchPost programs.
const (
	ExitOK      = 0
	ExitFailure = 1
	ExitUsage   = 2
)

// ErrNotImplemented marks a role whose service is not part of this build yet.
// A program must fail with it rather than pretend to serve.
var ErrNotImplemented = errors.New("not implemented in this build")

// usageError marks invalid command-line input.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// NewRoot returns a root command for program. The version flag is answered
// before run is called, so it never loads configuration or starts services.
func NewRoot(program, short string, run func(cmd *cobra.Command) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:           program,
		Short:         short,
		Version:       buildinfo.Effective(),
		SilenceErrors: true,
		SilenceUsage:  true,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q", args[0])}
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return run(cmd)
		},
	}

	cmd.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageError{err}
	})
	cmd.CompletionOptions.DisableDefaultCmd = true
	addReference(cmd)
	addManpage(cmd)

	return cmd
}

// Run executes cmd with args, reports a failure on stderr and returns the
// process exit code.
func Run(cmd *cobra.Command, args []string, stdout, stderr io.Writer) int {
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)

	err := cmd.Execute()
	if err == nil {
		return ExitOK
	}

	_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmd.Name(), err)

	var usage usageError
	if errors.As(err, &usage) {
		_, _ = fmt.Fprintf(stderr, "Run '%s --help' for usage.\n", cmd.Name())

		return ExitUsage
	}

	return ExitFailure
}
