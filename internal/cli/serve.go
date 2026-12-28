package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// ServeFlags are the startup options of a serving role.
type ServeFlags struct {
	flags    configFlags
	instance string
}

// AddServeFlags adds --config, --instance and the override options to a
// role's root command.
func AddServeFlags(root *cobra.Command) *ServeFlags {
	sf := &ServeFlags{}

	root.Flags().StringVar(&sf.flags.path, "config", DefaultConfigPath, "main configuration file")
	root.Flags().StringVar(&sf.instance, "instance", "", "instance to serve (required when the configuration has more than one)")

	for _, o := range config.Overrides() {
		if o.Flag != "" {
			root.Flags().String(o.Flag, "", "override "+o.Key+" (highest priority)")
		}
	}

	return sf
}

// Loaded is a role's compiled view and its instance.
type Loaded struct {
	Config   config.Config
	Name     string
	Instance config.Instance
	// Gen is the whole compiled generation, for reload comparisons.
	Gen *config.Generation
}

// LoadView compiles the configuration like Load and returns the view of
// a role that serves no instance, such as the TLS reporting service.
func (sf *ServeFlags) LoadView(cmd *cobra.Command, role string) (config.Config, error) {
	g, diags := compileFor(cmd, sf.flags)
	if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
		return config.Config{}, err
	}

	if g == nil {
		return config.Config{}, errInvalidConfig
	}

	return g.View(role), nil
}

// LoadViewGen is LoadView with the compiled generation, for reload
// comparisons.
func (sf *ServeFlags) LoadViewGen(cmd *cobra.Command, role string) (config.Config, *config.Generation, error) {
	g, diags := compileFor(cmd, sf.flags)
	if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
		return config.Config{}, nil, err
	}

	if g == nil {
		return config.Config{}, nil, errInvalidConfig
	}

	return g.View(role), g, nil
}

// Load compiles the configuration with the same compiler as config check,
// prints the diagnostics to stderr and returns the role's view. Startup
// never runs offline: an unavailable protected file fails.
func (sf *ServeFlags) Load(cmd *cobra.Command, role string) (Loaded, error) {
	g, diags := compileFor(cmd, sf.flags)
	if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
		return Loaded{}, err
	}

	if g == nil {
		return Loaded{}, invalidConfig{diags}
	}

	view := g.View(role)

	name := sf.instance
	if name == "" {
		var err error
		if name, err = onlyInstance(view); err != nil {
			return Loaded{}, err
		}
	}

	inst, ok := view.Instances[name]
	if !ok {
		names := make([]string, 0, len(view.Instances))
		for n := range view.Instances {
			names = append(names, n)
		}

		slices.Sort(names)

		return Loaded{}, usageError{fmt.Errorf("unknown instance %q (configured: %v)", name, names)}
	}

	return Loaded{Config: view, Name: name, Instance: inst, Gen: g}, nil
}

// onlyInstance names the instance a program without --instance works for.
func onlyInstance(view config.Config) (string, error) {
	switch len(view.Instances) {
	case 0:
		return "", usageError{errors.New("the configuration has no instance: core.instances is empty")}
	case 1:
	default:
		return "", usageError{errors.New("--instance is required: the configuration has several instances")}
	}

	name := ""
	for n := range view.Instances {
		name = n
	}

	return name, nil
}

// ReloadSignal turns SIGHUP into reload requests; one pending request is
// enough. stop ends the subscription.
func ReloadSignal() (reload <-chan struct{}, stop func()) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)

	out := make(chan struct{}, 1)

	go func() {
		for range hup {
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()

	return out, func() { signal.Stop(hup); close(hup) }
}

// IgnoreReload keeps a role that does not reload alive on SIGHUP: Go's
// default would end the process, and a reload sent to a whole unit must
// not stop the queue under running attempts.
// Each SIGHUP is logged; stop ends the subscription.
func IgnoreReload(log *slog.Logger) (stop func()) {
	reload, end := ReloadSignal()

	done := make(chan struct{})

	go func() {
		for {
			select {
			case <-done:
				return
			case <-reload:
				log.Warn("reload is not supported by this role; restart it to apply configuration changes")
			}
		}
	}()

	return func() { end(); close(done) }
}

// UsageError marks err as a usage error: exit code 2.
func UsageError(err error) error { return usageError{err} }

// ClientFlags are the options of a command that talks to a running role:
// --config and --instance select the instance, whose configuration is
// compiled offline, since a client reads no protected file.
type ClientFlags struct {
	path     string
	instance string
}

// AddClientFlags adds --config and --instance to cmd and its children.
func AddClientFlags(cmd *cobra.Command) *ClientFlags {
	f := &ClientFlags{}

	cmd.PersistentFlags().StringVar(&f.path, "config", DefaultConfigPath, "main configuration file")
	cmd.PersistentFlags().StringVar(&f.instance, "instance", "", "instance to address (required when the configuration has more than one)")

	return f
}

// Instance compiles the configuration offline and returns role's view of
// the selected instance.
func (f *ClientFlags) Instance(cmd *cobra.Command, role string) (string, config.Instance, error) {
	sf := &ServeFlags{flags: configFlags{path: f.path, offline: true}, instance: f.instance}

	l, err := sf.Load(cmd, role)
	if err != nil {
		return "", config.Instance{}, err
	}

	return l.Name, l.Instance, nil
}

// Selected is the value of --instance.
func (f *ClientFlags) Selected() string { return f.instance }

// TLSProfile compiles the configuration offline and returns the selected
// instance and the named TLS profile, which no role needs to use, for a client that
// calls a service of that instance over mutual TLS (M4.5 WP-2d).
func (f *ClientFlags) TLSProfile(cmd *cobra.Command, role, name string) (string, config.TLSProfile, error) {
	sf := &ServeFlags{flags: configFlags{path: f.path, offline: true}, instance: f.instance}

	l, err := sf.Load(cmd, role)
	if err != nil {
		return "", config.TLSProfile{}, err
	}

	p, ok := l.Gen.TLSProfile(name)
	if !ok {
		return "", config.TLSProfile{}, fmt.Errorf("no tls.profiles entry %q", name)
	}

	return l.Name, p, nil
}

// LoadFile compiles the configuration at path as Load does and returns the view
// of role for one instance, for a command that needs two configurations.
func LoadFile(cmd *cobra.Command, path, instance, role string) (Loaded, error) {
	return (&ServeFlags{flags: configFlags{path: path}, instance: instance}).Load(cmd, role)
}

// AddPreviewFlags adds the flags LoadPreview reads.
func AddPreviewFlags(cmd *cobra.Command) {
	cmd.Flags().String("config", DefaultConfigPath, "main configuration file")
	cmd.Flags().String("instance", "", "instance (required when the configuration has more than one)")
}

// LoadPreview compiles the configuration offline, as a candidate that never becomes
// the running generation, and returns the view of role for the selected instance.
func LoadPreview(cmd *cobra.Command, role string) (Loaded, error) {
	path, _ := cmd.Flags().GetString("config")
	instance, _ := cmd.Flags().GetString("instance")

	return (&ServeFlags{flags: configFlags{path: path, offline: true}, instance: instance}).Load(cmd, role)
}
