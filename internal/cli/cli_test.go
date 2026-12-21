// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/buildinfo"
)

func newTestRoot(t *testing.T, runErr error, called *bool) *cobra.Command {
	t.Helper()

	return NewRoot("switchpost-test", "test role", func(*cobra.Command) error {
		*called = true

		return runErr
	})
}

func TestVersionDoesNotRunService(t *testing.T) {
	saved := buildinfo.Version

	t.Cleanup(func() { buildinfo.Version = saved })

	buildinfo.Version = "9.8.7-test"

	var called bool

	var stdout, stderr bytes.Buffer

	code := Run(newTestRoot(t, nil, &called), []string{"--version"}, &stdout, &stderr)

	if code != ExitOK {
		t.Fatalf("exit code = %d, want %d (stderr %q)", code, ExitOK, stderr.String())
	}

	if called {
		t.Fatal("--version started the service")
	}

	if got, want := stdout.String(), "switchpost-test 9.8.7-test\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestNotImplementedFails(t *testing.T) {
	var called bool

	var stdout, stderr bytes.Buffer

	code := Run(newTestRoot(t, ErrNotImplemented, &called), nil, &stdout, &stderr)

	if code != ExitFailure {
		t.Fatalf("exit code = %d, want %d", code, ExitFailure)
	}

	if !called {
		t.Fatal("run function was not called")
	}

	if !strings.Contains(stderr.String(), "switchpost-test: not implemented in this build") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"unknown flag":   {"--no-such-flag"},
		"extra argument": {"serve"},
	}

	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var called bool

			var stdout, stderr bytes.Buffer

			code := Run(newTestRoot(t, nil, &called), args, &stdout, &stderr)

			if code != ExitUsage {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, ExitUsage, stderr.String())
			}

			if called {
				t.Fatal("service ran despite a usage error")
			}
		})
	}
}

func TestRuntimeErrorIsFailure(t *testing.T) {
	var called bool

	var stdout, stderr bytes.Buffer

	code := Run(newTestRoot(t, errors.New("boom"), &called), nil, &stdout, &stderr)
	if code != ExitFailure {
		t.Fatalf("exit code = %d, want %d", code, ExitFailure)
	}
}
