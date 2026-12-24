package cli

import (
	"embed"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/croessner/switchpost/internal/buildinfo"
	"github.com/croessner/switchpost/internal/roff"
)

// manpageCommand is the hidden command that prints a program's manual page from its
// command tree (M16.4); `make man` writes them.
const manpageCommand = "__manpage"

// manProse holds what a program's page says beyond its commands, in man(7). The part
// before manOptions replaces the root command's text, the rest follows the commands.
//
//go:embed man/*.man
var manProse embed.FS

const manOptions = ".\\\" options\n"

func addManpage(root *cobra.Command) {
	root.AddCommand(&cobra.Command{
		Use: manpageCommand, Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return Manpage(cmd.OutOrStdout(), root) },
	})
}

// Manpage writes one page in man(7) for root with all its commands. It needs no
// configuration and starts nothing.
func Manpage(w io.Writer, root *cobra.Command) error {
	var b strings.Builder

	name := root.Name()

	fmt.Fprintf(&b, ".\\\" Generated from the command tree; do not edit.\n.TH %s 8 \"\" \"SwitchPost %s\" \"SwitchPost\"\n", roff.Escape(strings.ToUpper(name)), roff.Escape(buildinfo.Effective()))
	fmt.Fprintf(&b, ".SH NAME\n%s \\- %s\n.SH SYNOPSIS\n", roff.Escape(name), roff.Escape(strings.TrimSuffix(root.Short, ".")))

	var uses []string

	for _, c := range visible(root) {
		c.InitDefaultHelpFlag()

		if c.Runnable() {
			uses = append(uses, ".B "+roff.Escape(c.UseLine())+"\n")
		}
	}

	b.WriteString(strings.Join(uses, ".br\n"))

	b.WriteString(".SH DESCRIPTION\n")

	prose, err := manProse.ReadFile("man/" + name + ".man")
	intro, rest, ok := strings.Cut(string(prose), manOptions)

	switch {
	case err != nil:
		manText(&b, root)
	case !ok:
		return fmt.Errorf("man/%s.man has no line %q", name, manOptions)
	default:
		b.WriteString(intro)
	}

	var flags strings.Builder
	if manFlags(&flags, root); flags.Len() > 0 {
		b.WriteString(".SH OPTIONS\n" + flags.String())
	}

	if all := visible(root); len(all) > 1 {
		b.WriteString(".SH COMMANDS\n")

		for _, c := range all[1:] {
			fmt.Fprintf(&b, ".SS %s\n", roff.Escape(strings.TrimPrefix(c.CommandPath(), name+" ")))
			manText(&b, c)
			manFlags(&b, c)
		}
	}

	b.WriteString(".SH EXIT STATUS\n.TP\n.B 0\nThe command did what it says; a configuration it checked is valid.\n.TP\n.B 1\nIt failed, or the answer is no.\n.TP\n.B 2\nIt was called wrongly.\n")

	if root.Flags().Lookup("config") != nil {
		b.WriteString(".SH ENVIRONMENT\n.TP\n.B SWITCHPOST_ENV\nThe environment when the main configuration file has no \\fBcore.env_ref\\fR.\n.TP\n.B SWITCHPOST_LOGGING_FORMAT, SWITCHPOST_LOGGING_LEVEL\nReplace \\fBlogging.format\\fR and \\fBlogging.level\\fR; the options \\fB\\-\\-log\\-format\\fR and \\fB\\-\\-log\\-level\\fR replace both.\n")
	}

	if rest == "" {
		rest = ".SH SEE ALSO\n.BR switchpost.yaml (5)\n"
	}

	b.WriteString(rest + ".PP\nThe handbook at https://switchpost.de and the docs directory of the source.\n.SH LICENSE\nGNU General Public License, version 3 only. There is no warranty.\n")

	_, err = io.WriteString(w, b.String())

	return err
}

// visible are c and its commands, each before its own.
func visible(c *cobra.Command) []*cobra.Command {
	out := []*cobra.Command{c}

	subs := slices.Clone(c.Commands())
	slices.SortFunc(subs, func(x, y *cobra.Command) int { return strings.Compare(x.Name(), y.Name()) })

	for _, s := range subs {
		if s.IsAvailableCommand() && s.Name() != "help" {
			out = append(out, visible(s)...)
		}
	}

	return out
}

func manText(b *strings.Builder, c *cobra.Command) {
	text := c.Long
	if text == "" {
		text = strings.TrimSuffix(c.Short, ".") + "."
	}

	for i, p := range strings.Split(strings.TrimSpace(text), "\n\n") {
		if i > 0 { // a heading starts a paragraph itself
			b.WriteString(".PP\n")
		}

		b.WriteString(roff.Escape(p) + "\n")
	}

	if c.Example != "" {
		fmt.Fprintf(b, ".PP\n.nf\n%s\n.fi\n", roff.Escape(strings.TrimSpace(c.Example)))
	}
}

func manFlags(b *strings.Builder, c *cobra.Command) {
	// A page has each inherited option once, with the command that defines it.
	c.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" || c.InheritedFlags().Lookup(f.Name) != nil {
			return
		}

		b.WriteString(".TP\n")

		if f.Shorthand != "" {
			fmt.Fprintf(b, "\\fB\\-%s\\fR, ", roff.Escape(f.Shorthand))
		}

		fmt.Fprintf(b, "\\fB\\-\\-%s\\fR", roff.Escape(f.Name))

		if t := f.Value.Type(); t != "bool" {
			fmt.Fprintf(b, " \\fI%s\\fR", roff.Escape(t))
		}

		fmt.Fprintf(b, "\n%s", roff.Escape(f.Usage))

		if d := f.DefValue; d != "" && d != "false" && d != "[]" && d != "0" {
			fmt.Fprintf(b, " (default %s)", roff.Escape(d))
		}

		b.WriteString("\n")
	})
}
