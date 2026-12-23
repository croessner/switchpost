package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// DefaultConfigPath is the main configuration file when --config is absent.
const DefaultConfigPath = "/etc/switchpost/switchpost.yaml"

// errInvalidConfig ends config check or show with the failure exit code
// after the diagnostics were printed.
var errInvalidConfig = errors.New("configuration invalid")

// invalidConfig is errInvalidConfig with its diagnostics, which the
// command has written to stderr already.
type invalidConfig struct{ diags config.Diagnostics }

func (invalidConfig) Error() string { return errInvalidConfig.Error() }
func (invalidConfig) Unwrap() error { return errInvalidConfig }

// maxDetails bounds the diagnostics Detailed names.
const maxDetails = 5

// Detailed names the first errors of an invalid configuration in the
// error itself, for a caller that does not see the role's stderr: the
// management API. A diagnostic holds a position, a code and a path, never
// a configured value.
func Detailed(err error) error {
	var ic invalidConfig
	if !errors.As(err, &ic) {
		return err
	}

	var (
		named []string
		more  int
	)

	for _, d := range ic.diags {
		switch {
		case d.Level != config.LevelError:
		case len(named) == maxDetails:
			more++
		default:
			named = append(named, d.String())
		}
	}

	text := strings.Join(named, "; ")
	if more > 0 {
		text += fmt.Sprintf("; and %d more", more)
	}

	return fmt.Errorf("%w: %s", err, text)
}

type configFlags struct {
	path       string
	json       bool
	offline    bool
	candidate  bool // what is checked may not be signed yet
	provenance bool
}

// AddConfigCommands adds "config check" and "config show" to a role
// program. Both use the same compiler as the role's startup; show prints
// the role's view only.
func AddConfigCommands(root *cobra.Command, role string) {
	var f configFlags

	cfg := &cobra.Command{
		Use:   "config",
		Short: "Check or show the configuration as this role compiles it",
		Args:  cobra.NoArgs,
	}
	cfg.PersistentFlags().StringVar(&f.path, "config", DefaultConfigPath, "main configuration file")
	cfg.PersistentFlags().BoolVar(&f.json, "json", false, "write the JSON tool format")
	cfg.PersistentFlags().BoolVar(&f.offline, "offline", false,
		"report unavailable protected files as not verified instead of failing (startup never does this)")

	for _, o := range config.Overrides() {
		if o.Flag != "" {
			cfg.PersistentFlags().String(o.Flag, "", "override "+o.Key+" (highest priority)")
		}
	}

	check := &cobra.Command{
		Use:   "check",
		Short: "Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q", args[0])}
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCheck(cmd, f, role)
		},
	}

	show := &cobra.Command{
		Use:   "show [SEGMENT...]",
		Short: "Print the compiled values of this role's view, optionally below a path given segment by segment",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runShow(cmd, f, role, config.Path(args))
		},
	}
	show.Flags().BoolVar(&f.provenance, "provenance", false, "show the source and origin of every value")

	cfg.AddCommand(check, show)
	root.AddCommand(cfg)
}

// compileFor compiles with the override options the command line gave
// explicitly; an option that is not given changes nothing.
func compileFor(cmd *cobra.Command, f configFlags) (*config.Generation, config.Diagnostics) {
	set := map[string]string{}

	for _, o := range config.Overrides() {
		if fl := cmd.Flag(o.Flag); o.Flag != "" && fl != nil && fl.Changed {
			set[o.Key] = fl.Value.String()
		}
	}

	return config.Compile(config.Options{Path: f.path, Offline: f.offline, Candidate: f.candidate, Set: set})
}

func runCheck(cmd *cobra.Command, f configFlags, role string) error {
	f.candidate = true

	g, diags := compileFor(cmd, f)
	out := cmd.OutOrStdout()

	if f.json {
		if err := config.WriteJSON(out, g, diags, config.ShowOptions{Role: role}, false); err != nil {
			return err
		}
	} else {
		if err := diags.WriteText(out); err != nil {
			return err
		}

		state := "valid"
		if g == nil {
			state = "invalid"
		}

		if _, err := fmt.Fprintf(out, "configuration %s (%s); findings: %d\n", state, config.CandidateNotice, len(diags)); err != nil {
			return err
		}
	}

	if g == nil {
		return errInvalidConfig
	}

	return nil
}

func runShow(cmd *cobra.Command, f configFlags, role string, prefix config.Path) error {
	g, diags := compileFor(cmd, f)
	out := cmd.OutOrStdout()
	opts := config.ShowOptions{Role: role, Prefix: prefix, Provenance: f.provenance}

	if f.json {
		if err := config.WriteJSON(out, g, diags, opts, true); err != nil {
			return err
		}
	} else if g == nil {
		if err := diags.WriteText(out); err != nil {
			return err
		}
	}

	if g == nil {
		return errInvalidConfig
	}

	if len(prefix) > 0 && len(g.Leaves(role)) > 0 && !hasPrefix(g, role, prefix) {
		return usageError{fmt.Errorf("no value of this role's view below %s", prefix)}
	}

	if f.json {
		return nil
	}

	if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
		return err
	}

	return g.WriteText(out, opts)
}

func hasPrefix(g *config.Generation, role string, prefix config.Path) bool {
	for _, l := range g.Leaves(role) {
		if l.Path.HasPrefix(prefix) {
			return true
		}
	}

	return false
}
