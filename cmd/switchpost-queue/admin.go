package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue/admin"
)

// writeAnswer writes v as indented JSON or as text does.
func writeAnswer(w io.Writer, asJSON bool, v any, text func(io.Writer)) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")

		return enc.Encode(v)
	}

	text(w)

	return nil
}

// bareClient asks socket without a configuration: a broken candidate on
// disk must not lock the operator out of the running queue manager. The
// socket's owner is still checked.
func bareClient(cmd *cobra.Command, socket string, uid int64, instance string) *admin.Client {
	_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "switchpost-queue: the configuration on disk cannot be used; asking --socket without it")

	return &admin.Client{Socket: socket, Server: ipc.ServerUID(uid), Instance: instance,
		Hint: "without a usable configuration the socket must belong to your own user or to --queue-uid"}
}

// addAdminCommands adds the "admin" client commands to the queue program. They
// talk to the running queue manager of the selected instance over its
// management socket and start nothing.
func addAdminCommands(root *cobra.Command) {
	var (
		socket, remote, tlsProfile, serverName string
		asJSON                                 bool
		queueUID                               int64
	)

	adm := &cobra.Command{
		Use:   "admin",
		Short: "Query and change a running queue manager over its management socket",
		Args:  cobra.NoArgs,
	}
	f := cli.AddClientFlags(adm)
	adm.PersistentFlags().StringVar(&socket, "socket", "", "management socket (default: admin.sock in the instance's runtime directory)")
	adm.PersistentFlags().Int64Var(&queueUID, "queue-uid", -1, "with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own)")
	adm.PersistentFlags().BoolVar(&asJSON, "json", false, "write the API's JSON answer")
	adm.PersistentFlags().StringVar(&remote, "remote", "", "host:port of an admin.remote listener, called over mutual TLS instead of the socket")
	adm.PersistentFlags().StringVar(&tlsProfile, "tls-profile", "", "with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server")
	adm.PersistentFlags().StringVar(&serverName, "server-name", "", "with --remote: the name the server certificate must carry (default: the host of --remote)")

	client := func(cmd *cobra.Command) (*admin.Client, error) {
		if remote != "" {
			return remoteClient(cmd, f, remote, tlsProfile, serverName)
		}

		name, ic, err := f.Instance(cmd, "queue")
		if err != nil && socket != "" {
			return bareClient(cmd, socket, queueUID, f.Selected()), nil
		}

		if err != nil {
			return nil, err
		}

		path := socket
		if path == "" {
			path = filepath.Join(ic.RuntimeDirectory, admin.Socket)
		}

		c := &admin.Client{Socket: path, Server: ipc.ServerUID(ic.IPC.QueueUID), Instance: name}
		if ic.IPC.QueueUID < 0 {
			// Without core.queue_uid only the queue user itself reaches
			// its socket.
			c.Hint = "core.queue_uid is unset, so the socket must belong to your own user; set it to the queue manager's user ID"
		}

		return c, nil
	}

	write := func(w io.Writer, v any, text func(io.Writer)) error { return writeAnswer(w, asJSON, v, text) }

	status := statusCommand(client, write)

	inspect := &cobra.Command{
		Use:   "inspect QUEUE-ID",
		Short: "Show a job's recipients, their state and the job version",
		Args:  oneArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client(cmd)
			if err != nil {
				return err
			}

			j, err := c.Job(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), j, func(w io.Writer) { writeJob(w, j) })
		},
	}

	var hfrom, hlimit int

	history := &cobra.Command{
		Use:   "history QUEUE-ID",
		Short: "Show a job's recorded recipient outcomes with their evidence IDs, a page of recipients at a time",
		Args:  oneArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			if hfrom < 0 || cmd.Flags().Changed("limit") && (hlimit < 1 || hlimit > admin.MaxPage) {
				return cli.UsageError(fmt.Errorf("--from must not be negative and --limit must be 1 to %d", admin.MaxPage))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			h, err := c.History(cmd.Context(), args[0], hfrom, hlimit)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), h, func(w io.Writer) { writeHistory(w, h) })
		},
	}

	history.Flags().IntVar(&hfrom, "from", 0, "first recipient index of the page (the previous page's next)")
	history.Flags().IntVar(&hlimit, "limit", 0, "recipients per page (1 to 100, default 50)")
	adm.AddCommand(listCommand(client, write), configCommand("check", client, write), configCommand("activate", client, write), history, explainCommand(client, write), copyFailuresCommand(client, write))
	adm.AddCommand(status, inspect, mutateCommand("hold", "Hold recipients of a job (all when none is named)", client, write),
		mutateCommand("release", "Release a hold of recipients of a job (all when none is named)", client, write))
	root.AddCommand(adm)
}

func mutateCommand(name, short string, client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	var m admin.Mutation

	cmd := &cobra.Command{
		Use:   name + " QUEUE-ID --reason TEXT --version VERSION",
		Short: short,
		Args:  oneArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			if m.Reason == "" || m.ExpectedVersion == "" {
				return cli.UsageError(errors.New("--reason and --version are required"))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			call := c.Hold
			if name == "release" {
				call = c.Release
			}

			r, err := call(cmd.Context(), args[0], m)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), r, func(w io.Writer) {
				_, _ = fmt.Fprintf(w, "%s: %d recipients changed %v, version %s\n", name, len(r.Changed), r.Changed, r.Version)
			})
		},
	}
	cmd.Flags().StringVar(&m.Reason, "reason", "", "audited reason (1 to 200 characters)")
	cmd.Flags().StringVar(&m.ExpectedVersion, "version", "", "the job version inspect showed; a changed job is refused")
	cmd.Flags().IntSliceVar(&m.Recipients, "recipient", nil, "recipient index (repeatable; default every recipient)")

	if name == "release" {
		cmd.Flags().StringVar(&m.Lock, "lock", "", "the lock to release: operator (default) or quarantine, the hold of the acceptance")
	}

	return cmd
}

func writeJob(w io.Writer, j admin.Job) {
	_, _ = fmt.Fprintf(w, "queue ID %s version %s accepted %s size %d held %t\nfrom <%s>\n", j.QueueID, j.Version, j.AcceptedAt.Format("2006-01-02T15:04:05Z"), j.Size, j.Held, j.From)

	if j.Hold != nil {
		_, _ = fmt.Fprintf(w, "held at acceptance by %s: %q\n", j.Hold.Source, j.Hold.Reason)
	}

	for _, r := range j.Recipients {
		_, _ = fmt.Fprintf(w, "%3d <%s> route %s state %s attempts %d", r.Index, r.Address, r.Route, r.State, r.Attempts)

		if !r.Due.IsZero() {
			_, _ = fmt.Fprintf(w, " due %s", r.Due.Format("2006-01-02T15:04:05Z"))
		}

		if r.Reason != "" {
			_, _ = fmt.Fprintf(w, " last %d %s %s", r.Code, r.Enhanced, r.Reason)
		}

		if len(r.Locks) > 0 {
			_, _ = fmt.Fprintf(w, " held %s remaining %s", strings.Join(r.Locks, ","), r.Remaining)
		}

		_, _ = fmt.Fprintln(w)
	}
}

func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return cli.UsageError(fmt.Errorf("unexpected argument %q", args[0]))
	}

	return nil
}

func oneArg(_ *cobra.Command, args []string) error {
	if len(args) != 1 {
		return cli.UsageError(errors.New("exactly one queue ID is required"))
	}

	return nil
}

func listCommand(client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	var o admin.ListOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List one page of queued jobs, optionally by recipient state or hold",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("limit") && (o.Limit < 1 || o.Limit > admin.MaxPage) {
				return cli.UsageError(fmt.Errorf("--limit must be 1 to %d", admin.MaxPage))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			l, err := c.List(cmd.Context(), o)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), l, func(w io.Writer) {
				for _, j := range l.Jobs {
					states := make([]string, 0, len(j.States))
					for st, n := range j.States {
						states = append(states, fmt.Sprintf("%s=%d", st, n))
					}

					slices.Sort(states)
					_, _ = fmt.Fprintf(w, "%s accepted %s size %d recipients %d held %t %s\n", j.QueueID, j.AcceptedAt.Format("2006-01-02T15:04:05Z"), j.Size, j.Recipients, j.Held, strings.Join(states, " "))
				}

				if l.Next != "" {
					_, _ = fmt.Fprintf(w, "more: --after %s\n", l.Next)
				}
			})
		},
	}
	cmd.Flags().StringVar(&o.After, "after", "", "continue after this queue ID")
	cmd.Flags().IntVar(&o.Limit, "limit", 0, "jobs to scan (1 to 100, default 50)")
	cmd.Flags().StringVar(&o.State, "state", "", "keep jobs with a recipient in this state")
	cmd.Flags().StringVar(&o.Held, "held", "", "true or false: keep held or unheld jobs")

	return cmd
}

func copyFailuresCommand(client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	var (
		after   int64
		limit   int
		pending bool
	)

	cmd := &cobra.Command{
		Use:   "copy-failures",
		Short: "List one page of the durable failure records of automatic copies",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if after < 0 || cmd.Flags().Changed("limit") && (limit < 1 || limit > admin.MaxPage) {
				return cli.UsageError(fmt.Errorf("--after must not be negative and --limit must be 1 to %d", admin.MaxPage))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			l, err := c.CopyFailures(cmd.Context(), after, limit, pending)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), l, func(w io.Writer) {
				for _, f := range l.Failures {
					_, _ = fmt.Fprintf(w, "%d %s recipient %d route %s at %s reason %s code %d %s escalated %t\n", f.Sequence, f.QueueID, f.Recipient, f.Route, f.At.Format("2006-01-02T15:04:05Z"), f.Reason, f.Code, f.Enhanced, f.Escalated)
				}

				if l.Next != 0 {
					_, _ = fmt.Fprintf(w, "more: --after %d\n", l.Next)
				}
			})
		},
	}
	cmd.Flags().Int64Var(&after, "after", 0, "continue after this sequence number")
	cmd.Flags().IntVar(&limit, "limit", 0, "records per page (1 to 100, default 50)")
	cmd.Flags().BoolVar(&pending, "pending", false, "only records the queue manager has not yet escalated")

	return cmd
}

// configCommand is "config-check" (simulate) or "activate": the running
// queue manager plans or activates the configuration on disk.
func configCommand(op string, client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	var reason, generation string

	use, short := "config-check", "Plan the configuration on disk against the running generation without activating it"
	if op == "activate" {
		use, short = "activate --reason TEXT --generation N", "Activate the configuration on disk in the running queue manager"
	}

	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if op == "activate" && (reason == "" || generation == "") {
				return cli.UsageError(errors.New("--reason and --generation are required"))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			var p admin.ConfigPlan
			if op == "activate" {
				p, err = c.Activate(cmd.Context(), reason, generation)
			} else {
				p, err = c.CheckConfig(cmd.Context())
			}

			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), p, func(w io.Writer) {
				_, _ = fmt.Fprintf(w, "generation %s, activated %t, %d changed\n", p.Generation, p.Activated, len(p.Changed))

				for _, c := range p.Changed {
					_, _ = fmt.Fprintf(w, "  changed %s\n", c)
				}

				for _, r := range p.Restart {
					_, _ = fmt.Fprintf(w, "  needs a restart: %s\n", r)
				}

				for _, f := range p.Findings {
					_, _ = fmt.Fprintf(w, "  warning %s at %s (binding %s, reason %s)\n", f.Finding, f.Path, f.Binding, f.Reason)
				}
			})
		},
	}

	if op == "activate" {
		cmd.Flags().StringVar(&reason, "reason", "", "audited reason (1 to 200 characters)")
		cmd.Flags().StringVar(&generation, "generation", "", "the generation config-check planned against; another activation since is refused")
	}

	return cmd
}

// writeHistory prints one line per recorded outcome, oldest first.
func writeHistory(w io.Writer, h admin.History) {
	defer func() {
		if h.Next > 0 {
			_, _ = fmt.Fprintf(w, "next page: --from %d\n", h.Next)
		}
	}()

	for _, e := range h.Events {
		at := "-"
		if !e.At.IsZero() {
			at = e.At.UTC().Format(time.RFC3339)
		}

		_, _ = fmt.Fprintf(w, "%s\t%s\trecipient %d\t%s\t%s\t%d %s\t%s\n", e.ID, at, e.Recipient, e.Route, e.State, e.Code, e.Enhanced, e.Reason)
	}
}

// remoteClient calls an admin.remote listener (M4.5 WP-2d) with the
// client certificate of a TLS profile; the server is always verified.
func remoteClient(cmd *cobra.Command, f *cli.ClientFlags, remote, profile, serverName string) (*admin.Client, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return nil, cli.UsageError(fmt.Errorf("--remote must be host:port: %w", err))
	}

	if profile == "" {
		return nil, cli.UsageError(errors.New("--remote needs --tls-profile with a client certificate"))
	}

	instance, p, err := f.TLSProfile(cmd, "queue", profile)
	if err != nil {
		return nil, err
	}

	if serverName == "" {
		serverName = host
	}

	cfg, err := credfile.ClientTLS(p, serverName)
	if err != nil {
		return nil, err
	}

	if cfg.GetClientCertificate == nil {
		return nil, cli.UsageError(fmt.Errorf("tls.profiles entry %q has no client certificate", profile))
	}

	// The server refuses a request for another instance, so --instance
	// also binds the remote call.
	return &admin.Client{Remote: remote, TLS: cfg, Instance: instance}, nil
}

func statusCommand(client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the instance, generation and the caller's permissions",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client(cmd)
			if err != nil {
				return err
			}

			s, err := c.Status(cmd.Context())
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), s, func(w io.Writer) {
				who := "principal " + s.Principal
				if s.UID != nil {
					who = "uid " + strconv.FormatUint(uint64(*s.UID), 10)
				}

				_, _ = fmt.Fprintf(w, "instance %s, generation %s, %s, permissions %s\n", s.Instance, s.Generation, who, strings.Join(s.Permissions, ","))
			})
		},
	}
}

// explainCommand asks the ops.explain bindings about a page of a job's
// recorded history (M4.5 WP-3); the answer is an inferred assessment.
func explainCommand(client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	var (
		question    string
		from, limit int
	)

	cmd := &cobra.Command{
		Use:   "explain QUEUE-ID [--question TEXT]",
		Short: "Ask the ops.explain Lua bindings about a job's recorded history (inferred, changes nothing)",
		Args:  oneArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 0 || limit > admin.MaxPage {
				return cli.UsageError(fmt.Errorf("--limit must be 1 to %d", admin.MaxPage))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			e, err := c.Explain(cmd.Context(), args[0], question, from, limit)
			if err != nil {
				return err
			}

			return write(cmd.OutOrStdout(), e, func(w io.Writer) {
				_, _ = fmt.Fprintf(w, "inferred explanations of %s (not recorded decisions)\n", e.QueueID)

				for _, x := range e.Explanations {
					_, _ = fmt.Fprintf(w, "  %s: %s %s evidence %s reason %s\n", x.Binding, x.Status, x.Explanation, strings.Join(x.EvidenceIDs, ","), x.Reason)
				}

				if e.Next > 0 {
					_, _ = fmt.Fprintf(w, "next page: --from %d\n", e.Next)
				}
			})
		},
	}

	cmd.Flags().StringVar(&question, "question", "", "optional question for the bindings (at most 200 printable characters)")
	cmd.Flags().IntVar(&from, "from", 0, "first recipient index of the history page")
	cmd.Flags().IntVar(&limit, "limit", 0, "recipients per history page (1 to 100, default 50)")

	return cmd
}
