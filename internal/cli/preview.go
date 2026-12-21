package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// AddRoutePreview adds "route preview" to root (M3.6 WP-2). The command
// compiles the configuration like config check, as a candidate that never
// becomes the running generation, resolves the instance and calls run
// with the role's view. It needs no socket and starts nothing.
func AddRoutePreview(root *cobra.Command, role string, flags func(*cobra.Command), run func(cmd *cobra.Command, c config.Config, instance string) error) {
	var (
		f        configFlags
		instance string
	)

	route := &cobra.Command{Use: "route", Short: "Explain route decisions without side effects", Args: cobra.NoArgs}

	preview := &cobra.Command{
		Use:   "preview",
		Short: "Show the route a new recipient would take under the configuration file (no hook, script or live lookup runs)",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q", args[0])}
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			g, diags := config.Compile(config.Options{Path: f.path, Offline: true})
			if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
				return err
			}

			if g == nil {
				return errInvalidConfig
			}

			view := g.View(role)

			name := instance
			if name == "" {
				if len(view.Instances) != 1 {
					return usageError{errors.New("--instance is required: the configuration has several instances")}
				}

				for n := range view.Instances {
					name = n
				}
			}

			ic, ok := view.Instances[name]
			if !ok {
				return usageError{fmt.Errorf("unknown instance %q", name)}
			}

			// The inbound route of a recipient is receive's decision
			// (smtpd.inbound_domains); the preview starts from it.
			ic.InboundDomains = g.View("receive").Instances[name].InboundDomains
			view.Instances[name] = ic

			return run(cmd, view, name)
		},
	}

	preview.Flags().StringVar(&f.path, "config", DefaultConfigPath, "main configuration file")
	preview.Flags().StringVar(&instance, "instance", "", "instance (required when the configuration has more than one)")
	flags(preview)

	route.AddCommand(preview)
	root.AddCommand(route)
}
