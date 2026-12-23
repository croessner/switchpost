//go:build unix

// Package managecli are the commands that every role program has for its running
// role (M16.3): status, the steps of a configuration change, and queries of active
// maps. They talk to the role's management socket and start nothing.
package managecli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/manage"
)

type (
	// Dial finds the running role.
	Dial func(*cobra.Command) (*manage.Client, error)
	// Write prints an answer as JSON or by text.
	Write func(w io.Writer, v any, text func(io.Writer)) error
)

// Print is the Write of a program whose --json flag is asJSON.
func Print(asJSON *bool) Write {
	return func(w io.Writer, v any, text func(io.Writer)) error {
		if *asJSON {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")

			return enc.Encode(v)
		}

		text(w)

		return nil
	}
}

// Add adds the "admin" command of a role other than the queue manager, whose
// program has commands of its own beside these; own adds operations only this role has.
func Add(root *cobra.Command, role string, maps bool, own ...func(Dial, Write) *cobra.Command) {
	var (
		socket string
		uid    int64
		asJSON bool
	)

	adm := &cobra.Command{Use: "admin", Short: "Query and change the running role over its management socket", Args: cobra.NoArgs}
	f := cli.AddClientFlags(adm)
	adm.PersistentFlags().StringVar(&socket, "socket", "", "management socket (default: "+manage.Socket(role)+" in the instance's runtime directory)")
	adm.PersistentFlags().Int64Var(&uid, "server-uid", -1, "user ID the role runs as, which its socket must belong to (default: your own)")
	adm.PersistentFlags().BoolVar(&asJSON, "json", false, "write the API's JSON answer")

	dial := func(cmd *cobra.Command) (*manage.Client, error) {
		c := &manage.Client{Socket: socket, Server: ipc.ServerUID(uid), Instance: f.Selected(), Hint: "name the user the role runs as with --server-uid"}

		// The configuration on disk may be what is wrong: with --socket it is not
		// needed.
		if socket != "" {
			return c, nil
		}

		name, ic, err := f.Instance(cmd, role)
		if err != nil {
			return nil, err
		}

		c.Socket, c.Instance = filepath.Join(ic.RuntimeDirectory, manage.Socket(role)), name

		return c, nil
	}

	adm.AddCommand(Commands(dial, Print(&asJSON), maps)...)
	adm.AddCommand(status(dial, Print(&asJSON)))

	for _, c := range own {
		adm.AddCommand(c(dial, Print(&asJSON)))
	}

	root.AddCommand(adm)
}

func status(dial Dial, write Write) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show the instance, its active configuration and your permissions", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := dial(cmd)
			if err != nil {
				return err
			}

			s, err := c.Status(cmd.Context())
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), s, func(w io.Writer) {
				_, _ = fmt.Fprintf(w, "%s of instance %s, generation %s, revision %s, permissions %v\n", s.Role, s.Instance, s.Generation, s.Revision, s.Permissions)
			})
		},
	}
}

// step is one command of a configuration change.
type step struct {
	use, short string
	// decides: the step needs a reason and the generation the operator saw.
	decides bool
	run     func(cmd *cobra.Command, c *manage.Client, reason, generation, revision string) (any, error)
}

var steps = []step{
	{"config-check", "Plan the configuration on disk against the active generation without changing anything", false,
		func(cmd *cobra.Command, c *manage.Client, _, _, _ string) (any, error) {
			return c.CheckConfig(cmd.Context())
		}},
	{"config-prepare", "Build the configuration on disk and keep it ready, without serving it", false,
		func(cmd *cobra.Command, c *manage.Client, _, _, _ string) (any, error) {
			return c.Prepare(cmd.Context())
		}},
	{"config-discard", "Drop a prepared configuration", false,
		func(cmd *cobra.Command, c *manage.Client, _, _, _ string) (any, error) {
			return c.Discard(cmd.Context())
		}},
	{"config-history", "List what happened to the configuration since the start, newest first", false,
		func(cmd *cobra.Command, c *manage.Client, _, _, _ string) (any, error) {
			return c.ConfigHistory(cmd.Context())
		}},
	{"activate --reason TEXT --generation N [--revision R]", "Activate the configuration on disk, or the prepared one of a revision", true,
		func(cmd *cobra.Command, c *manage.Client, reason, generation, revision string) (any, error) {
			if revision != "" {
				return c.Publish(cmd.Context(), reason, generation, revision)
			}

			return c.Activate(cmd.Context(), reason, generation)
		}},
	{"rollback --reason TEXT --generation N", "Return to the configuration before the active one", true,
		func(cmd *cobra.Command, c *manage.Client, reason, generation, _ string) (any, error) {
			return c.Rollback(cmd.Context(), reason, generation)
		}},
}

// Commands are the steps of a configuration change and, where the role has them,
// map queries.
func Commands(dial Dial, write Write, maps bool) []*cobra.Command {
	var out []*cobra.Command

	for _, s := range steps {
		var reason, generation, revision string

		cmd := &cobra.Command{Use: s.use, Short: s.short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			if s.decides && (reason == "" || generation == "") {
				return cli.UsageError(errors.New("--reason and --generation are required"))
			}

			c, err := dial(cmd)
			if err != nil {
				return err
			}

			v, err := s.run(cmd, c, reason, generation, revision)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), v, func(w io.Writer) { writeAny(w, v) })
		}}

		if s.decides {
			cmd.Flags().StringVar(&reason, "reason", "", "audited reason (1 to 200 characters)")
			cmd.Flags().StringVar(&generation, "generation", "", "the generation config-check showed; another active one is refused")
		}

		if cmd.Name() == "activate" {
			cmd.Flags().StringVar(&revision, "revision", "", "publish the prepared configuration of this revision instead of the one on disk")
		}

		out = append(out, cmd)
	}

	if maps {
		out = append(out, mapCommand(dial, write))
	}

	return out
}

func writeAny(w io.Writer, v any) {
	switch x := v.(type) {
	case manage.ConfigPlan:
		writePlan(w, x)
	case manage.ConfigHistory:
		for _, c := range x.Changes {
			_, _ = fmt.Fprintf(w, "%s %s %s generation %s revision %s", c.At.Format("2006-01-02T15:04:05Z"), c.Operation, c.Outcome, c.Generation, c.Revision)

			if c.By != "" {
				_, _ = fmt.Fprintf(w, " by %s: %q", c.By, c.Reason)
			}

			if c.Error != "" {
				_, _ = fmt.Fprintf(w, " error %q", c.Error)
			}

			_, _ = fmt.Fprintln(w)
		}
	}
}

func writePlan(w io.Writer, p manage.ConfigPlan) {
	_, _ = fmt.Fprintf(w, "generation %s, revision %s, activated %t, %d changed\n", p.Generation, p.Revision, p.Activated, len(p.Changed))

	for _, c := range p.Changed {
		_, _ = fmt.Fprintf(w, "  changed %s\n", c)
	}

	for _, r := range p.Restart {
		_, _ = fmt.Fprintf(w, "  needs a restart: %s\n", r)
	}

	for _, f := range p.Findings {
		_, _ = fmt.Fprintf(w, "  warning %s at %s (binding %s, reason %s)\n", f.Finding, f.Path, f.Binding, f.Reason)
	}
}

func mapCommand(dial Dial, write Write) *cobra.Command {
	return &cobra.Command{
		Use: "map NAME KEY", Short: "Ask a map of the active generation for one key, as it stands",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 {
				return cli.UsageError(errors.New("name a lookup.maps entry and a key"))
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := dial(cmd)
			if err != nil {
				return err
			}

			a, err := c.Map(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}

			if err := write(cmd.OutOrStdout(), a, func(w io.Writer) {
				_, _ = fmt.Fprintf(w, "%s (live %t)\n", a.Result, a.Live)

				for _, v := range a.Values {
					_, _ = fmt.Fprintf(w, "  %s\n", v)
				}
			}); err != nil {
				return err
			}

			if a.Result == manage.MapFailed {
				return fmt.Errorf("the map did not answer: %s", a.Detail)
			}

			return nil
		},
	}
}

// Decisions is the command that reads a session's recorded decisions.
func Decisions(dial Dial, write Write) *cobra.Command {
	var session, queueID string

	cmd := &cobra.Command{
		Use: "decisions --session ID | --queue-id ID", Short: "Show what a session decided, as it was recorded then", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (session == "") == (queueID == "") {
				return cli.UsageError(errors.New("name --session or --queue-id"))
			}

			c, err := dial(cmd)
			if err != nil {
				return err
			}

			r, err := c.Decisions(cmd.Context(), session, queueID)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), r, func(w io.Writer) { writeRecord(w, r) })
		},
	}

	cmd.Flags().StringVar(&session, "session", "", "session ID, as the log and a reject footer name it")
	cmd.Flags().StringVar(&queueID, "queue-id", "", "queue ID of a message the session sent")

	return cmd
}

func writeRecord(w io.Writer, r manage.SessionRecord) {
	ended := "still open"
	if r.Ended != nil {
		ended = "ended " + r.Ended.Format("2006-01-02T15:04:05Z")
	}

	_, _ = fmt.Fprintf(w, "session %s on listener %s from %s, started %s, %s\n", r.Session, r.Listener, r.Client, r.Started.Format("2006-01-02T15:04:05Z"), ended)

	last := ""

	for _, d := range r.Decisions {
		if g := fmt.Sprintf("generation %d, revision %s", d.Generation, d.Revision); g != last {
			_, _ = fmt.Fprintln(w, g)
			last = g
		}

		WriteDecision(w, d)
	}

	if r.Truncated {
		_, _ = fmt.Fprintln(w, "  the session decided more than its record holds")
	}
}

// WriteDecision writes one decision as a line.
func WriteDecision(w io.Writer, d manage.Decision) {
	parts := []string{" "}

	for _, p := range []string{d.Stage, d.Kind, d.Map, d.Rule, d.About} {
		if p != "" {
			parts = append(parts, p)
		}
	}

	_, _ = fmt.Fprintf(w, "%s: %s", strings.Join(parts, " "), d.Result)

	if d.Observed {
		_, _ = fmt.Fprint(w, " (observed only)")
	}

	if d.Code != 0 {
		_, _ = fmt.Fprintf(w, " %d %s", d.Code, d.Enhanced)
	}

	if d.Text != "" {
		_, _ = fmt.Fprintf(w, " %q", d.Text)
	}

	_, _ = fmt.Fprintln(w)
}
