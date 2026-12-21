package cli

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// tree lists every path below root with its mode and size.
func tree(t *testing.T, root string) []string {
	t.Helper()

	var out []string

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		info, err := d.Info()
		if err != nil {
			return err
		}

		out = append(out, fmt.Sprintf("%s %s %d %d", p, info.Mode(), info.Size(), info.ModTime().UnixNano()))

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// TestCommandsNeedNoPrivileges (M3.6 WP-4, ARCHITECTURE "CLI and
// access"): the inspection (config check, config show) and simulation
// (route preview) commands read the configuration only. With the
// configuration in a read-only directory and the working directory there
// too, each succeeds, starts no service, and leaves every file as it was;
// none needs a socket, a state directory or the role's user.
func TestCommandsNeedNoPrivileges(t *testing.T) {
	t.Setenv(config.EnvVariable, "")

	for _, o := range config.Overrides() {
		if o.Env != "" {
			t.Setenv(o.Env, "")
		}
	}

	src, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	dir := filepath.Join(root, "etc")
	path := filepath.Join(dir, "switchpost.yaml")

	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, src, 0o400); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	t.Chdir(dir)
	t.Setenv("TMPDIR", dir)

	// Run as root, mode 0500 does not stop a write; the file comparison
	// below still shows that nothing was written.
	if os.Geteuid() == 0 {
		t.Log("running as root: the read-only mode is not enforced")
	}

	before := tree(t, root)

	for _, args := range [][]string{
		{"config", "check", "--offline", "--config", path},
		{"config", "check", "--offline", "--json", "--config", path},
		{"config", "show", "--offline", "--provenance", "--config", path},
		{"config", "show", "--offline", "--json", "--config", path},
		{"route", "preview", "--config", path},
	} {
		var called, previewed bool

		cmd := newTestRoot(t, nil, &called)
		AddConfigCommands(cmd, "deliver")
		AddRoutePreview(cmd, "deliver", func(*cobra.Command) {}, func(*cobra.Command, config.Config, string) error {
			previewed = true

			return nil
		})

		var stdout, stderr bytes.Buffer

		if code := Run(cmd, args, &stdout, &stderr); code != ExitOK || called {
			t.Fatalf("%v: code %d, service started %v, stderr %q", args, code, called, stderr.String())
		}

		if args[0] == "route" && !previewed {
			t.Fatalf("%v: preview not run", args)
		}
	}

	if after := tree(t, root); !slices.Equal(before, after) {
		t.Fatalf("files changed:\n%v\n%v", before, after)
	}
}
