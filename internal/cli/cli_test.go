// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package cli

import (
	"bytes"
	"errors"
	"io"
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

// TestReference (release gate 10): the reference lists every visible
// command with its flags, in a stable order, and the hidden reference
// command itself stays out of help and the reference.
func TestReference(t *testing.T) {
	root := NewRoot("switchpost-test", "Test program", func(*cobra.Command) error { return nil })
	AddConfigCommands(root, "receive")

	var out, help bytes.Buffer
	if code := Run(root, []string{"__cli-reference"}, &out, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}

	ref := out.String()
	for _, want := range []string{"# switchpost-test command reference", "## switchpost-test config check", "`--config string`", "Inherited flags:"} {
		if !strings.Contains(ref, want) {
			t.Errorf("missing %q in\n%s", want, ref)
		}
	}

	if strings.Contains(ref, "__cli-reference") || strings.Contains(ref, buildinfo.Effective()) {
		t.Errorf("reference names the hidden command or the build:\n%s", ref)
	}

	Run(root, []string{"--help"}, &help, io.Discard)

	if strings.Contains(help.String(), "__cli-reference") {
		t.Errorf("hidden command in help:\n%s", help.String())
	}

	var again bytes.Buffer
	if err := Reference(&again, root); err != nil || again.String() != ref {
		t.Fatalf("not stable: %v\n%s\n----\n%s", err, ref, again.String())
	}
}

// TestManpage (M16.4): the page names every command and option once, and text stays
// text whatever it begins with.
func TestManpage(t *testing.T) {
	root := NewRoot("switchpost-test", "tests pages", func(*cobra.Command) error { return nil })

	group := &cobra.Command{Use: "group", Short: "Group things"}
	group.PersistentFlags().String("shared", "x", "shared by all")

	leaf := &cobra.Command{Use: "leaf FILE", Short: "Do one-thing", Long: ".starts like a request\n'and this\n\nC:\\path", RunE: func(*cobra.Command, []string) error { return nil }}
	leaf.Flags().IntP("num", "n", 3, "how many")
	group.AddCommand(leaf, &cobra.Command{Use: "secret", Hidden: true, RunE: func(*cobra.Command, []string) error { return nil }})
	root.AddCommand(group)

	var b strings.Builder
	if err := Manpage(&b, root); err != nil {
		t.Fatal(err)
	}

	page := b.String()
	for _, want := range []string{
		".TH SWITCHPOST\\-TEST 8 ", "switchpost\\-test \\- tests pages\n", ".SS group leaf\n", "\n\\&.starts like a request\n\\&'and this\n", "C:\\epath", "\\fB\\-n\\fR, \\fB\\-\\-num\\fR \\fIint\\fR\nhow many (default 3)\n",
		".SH EXIT STATUS", ".BR switchpost.yaml (5)\n",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q:\n%s", want, page)
		}
	}

	if strings.Count(page, "shared by all") != 1 || strings.Contains(page, "secret") || strings.Contains(page, "__") {
		t.Errorf("repeated or hidden parts:\n%s", page)
	}
}
