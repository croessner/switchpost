package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// referenceCommand is the hidden command that prints the command
// reference of a program from its command tree (release gate 10); `make
// generate-cli` writes it to docs/cli and `make check-cli` compares.
const referenceCommand = "__cli-reference"

// addReference adds the hidden reference command to root.
func addReference(root *cobra.Command) {
	root.AddCommand(&cobra.Command{
		Use:    referenceCommand,
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Reference(cmd.OutOrStdout(), root)
		},
	})
}

// Reference writes root's command tree as Markdown: each visible
// command with its usage, description and flags, in a stable order and
// without the build version, so the output changes only with the tree.
func Reference(w io.Writer, root *cobra.Command) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# %s command reference\n\n", root.Name())
	b.WriteString("Generated from the command tree by `make generate-cli`; do not edit.\n")

	writeCommand(&b, root)

	_, err := io.WriteString(w, b.String())

	return err
}

func writeCommand(b *strings.Builder, c *cobra.Command) {
	// Cobra adds the help flag when a command runs; add it here, so the
	// usage line does not depend on which command ran before.
	c.InitDefaultHelpFlag()

	fmt.Fprintf(b, "\n## %s\n\n", c.CommandPath())

	if c.Short != "" {
		fmt.Fprintf(b, "%s.\n\n", strings.TrimSuffix(c.Short, "."))
	}

	if c.Long != "" {
		fmt.Fprintf(b, "%s\n\n", strings.TrimSpace(c.Long))
	}

	fmt.Fprintf(b, "```text\n%s\n```\n", c.UseLine())

	writeFlags(b, "Flags", c.NonInheritedFlags())
	writeFlags(b, "Inherited flags", c.InheritedFlags())

	if c.Example != "" {
		fmt.Fprintf(b, "\nExamples:\n\n```text\n%s\n```\n", strings.TrimSpace(c.Example))
	}

	subs := slices.Clone(c.Commands())
	slices.SortFunc(subs, func(x, y *cobra.Command) int { return strings.Compare(x.Name(), y.Name()) })

	for _, s := range subs {
		if s.IsAvailableCommand() && s.Name() != "help" {
			writeCommand(b, s)
		}
	}
}

func writeFlags(b *strings.Builder, title string, fs *pflag.FlagSet) {
	var rows []string

	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "version" || f.Name == "help" {
			return
		}

		name := "--" + f.Name
		if f.Shorthand != "" {
			name = "-" + f.Shorthand + ", " + name
		}

		if t := f.Value.Type(); t != "bool" {
			name += " " + t
		}

		usage := f.Usage
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "[]" && f.DefValue != "0" {
			usage += fmt.Sprintf("; default `%s`", f.DefValue)
		}

		rows = append(rows, fmt.Sprintf("| `%s` | %s |", name, strings.ReplaceAll(usage, "|", "\\|")))
	})

	if len(rows) == 0 {
		return
	}

	fmt.Fprintf(b, "\n%s:\n\n| Flag | Meaning |\n|---|---|\n%s\n", title, strings.Join(rows, "\n"))
}
