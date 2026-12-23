// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/queue/admin"
)

// Bulk actions (M16.2; ARCHITECTURE "Delivery slots and overload control"): the
// first call shows how much the filter hits, the second names what the first one
// showed and changes exactly that. Every job is changed by its own audited request
// that expects the version seen, so nothing that moved on meanwhile is touched.

// mutations are the operations on a job's recipients.
var mutations = map[string]struct {
	short string
	call  func(*admin.Client, context.Context, string, admin.Mutation) (admin.Result, error)
}{
	"hold":    {"Hold recipients of a job (all when none is named)", (*admin.Client).Hold},
	"release": {"Release a hold of recipients of a job (all when none is named)", (*admin.Client).Release},
	"retry":   {"Make open recipients of a job due now, or move them to another route", (*admin.Client).Retry},
	"cancel":  {"End open recipients of a job without another attempt", (*admin.Client).Cancel},
}

// mutationFlags are the settings of an operation beside the job and its version.
func mutationFlags(cmd *cobra.Command, name string, m *admin.Mutation) (check func() error) {
	var report, quiet bool

	cmd.Flags().StringVar(&m.Reason, "reason", "", "audited reason (1 to 200 characters)")

	switch name {
	case "release":
		cmd.Flags().StringVar(&m.Lock, "lock", "", "the lock to release: operator (default) or quarantine, the hold of the acceptance")
	case "retry":
		cmd.Flags().StringVar(&m.Route, "route", "", "move the recipients to this route; without it they stay on theirs")
	case "cancel":
		cmd.Flags().BoolVar(&report, "report", false, "send the failure report the sender is owed")
		cmd.Flags().BoolVar(&quiet, "no-report", false, "end them without telling the sender")
	}

	return func() error {
		if m.Reason == "" {
			return cli.UsageError(errors.New("--reason is required"))
		}

		if name == "cancel" {
			if report == quiet {
				return cli.UsageError(errors.New("say with --report or --no-report whether the sender is told"))
			}

			m.Report = &report
		}

		return nil
	}
}

// listFilters are the filters of a listing.
func listFilters(cmd *cobra.Command, o *admin.ListOptions, prefix string) {
	cmd.Flags().StringVar(&o.State, "state", "", "keep jobs with a recipient in this state")
	cmd.Flags().StringVar(&o.Held, "held", "", "true or false: keep held or unheld jobs")
	cmd.Flags().StringVar(&o.Route, prefix+"route", "", "keep jobs with a recipient on this route")
	cmd.Flags().StringVar(&o.Domain, "domain", "", "keep jobs with a recipient at this domain")
	cmd.Flags().DurationVar(&o.OlderThan, "older-than", 0, "keep jobs accepted longer ago, such as 36h")
	cmd.Flags().DurationVar(&o.NewerThan, "newer-than", 0, "keep jobs accepted more recently")
}

// bulkPlan is what a bulk action hits.
type bulkPlan struct {
	Action     string `json:"action"`
	Jobs       int    `json:"jobs"`
	Recipients int    `json:"recipients"`
	Token      string `json:"token"`
	Applied    bool   `json:"applied"`
	Changed    int    `json:"changed"`
	// Skipped are the jobs that changed since they were listed.
	Skipped []string `json:"skipped,omitempty"`
}

func bulkCommand(client func(*cobra.Command) (*admin.Client, error), write func(io.Writer, any, func(io.Writer)) error) *cobra.Command {
	bulk := &cobra.Command{Use: "bulk", Short: "Hold, release, retry or cancel every recipient a filter selects", Args: cobra.NoArgs}

	for _, name := range []string{"hold", "release", "retry", "cancel"} {
		var (
			m       admin.Mutation
			o       admin.ListOptions
			confirm string
		)

		cmd := &cobra.Command{
			Use:   name + " FILTER... --reason TEXT [--confirm TOKEN]",
			Short: "First show what the filter hits, then with the token shown " + name + " exactly that",
			Args:  noArgs,
		}
		check := mutationFlags(cmd, name, &m)
		listFilters(cmd, &o, "on-")
		cmd.Flags().StringVar(&confirm, "confirm", "", "the token of the preview: change what it showed")

		cmd.RunE = func(cmd *cobra.Command, _ []string) error {
			if err := check(); err != nil {
				return err
			}

			if o == (admin.ListOptions{}) {
				return cli.UsageError(errors.New("a bulk action needs a filter"))
			}

			c, err := client(cmd)
			if err != nil {
				return err
			}

			p, err := runBulk(cmd.Context(), c, name, o, m, confirm)
			if werr := write(cmd.OutOrStdout(), p, func(w io.Writer) { writeBulk(w, p) }); err == nil {
				err = werr
			}

			return err
		}

		bulk.AddCommand(cmd)
	}

	return bulk
}

func writeBulk(w io.Writer, p bulkPlan) {
	if !p.Applied {
		_, _ = fmt.Fprintf(w, "%s would reach %d jobs with %d recipients; repeat the command with --confirm %s\n", p.Action, p.Jobs, p.Recipients, p.Token)

		return
	}

	_, _ = fmt.Fprintf(w, "%s: %d recipients of %d jobs changed, %d jobs had moved on and were left\n", p.Action, p.Changed, p.Jobs, len(p.Skipped))

	for _, q := range p.Skipped {
		_, _ = fmt.Fprintf(w, "left %s\n", q)
	}
}

// runBulk lists what the filter hits and, when confirm is the token of exactly
// that, changes it job by job.
func runBulk(ctx context.Context, c *admin.Client, name string, o admin.ListOptions, m admin.Mutation, confirm string) (bulkPlan, error) {
	p := bulkPlan{Action: name}

	var hits []admin.JobSummary

	o.Limit = admin.MaxPage

	for {
		l, err := c.List(ctx, o)
		if err != nil {
			return p, err
		}

		hits = append(hits, l.Jobs...)

		if l.Next == "" {
			break
		}

		o.After = l.Next
	}

	h := sha256.New()
	enc := json.NewEncoder(h)
	_ = enc.Encode([]any{name, m.Lock, m.Route, m.Report}) //nolint:errchkjson // plain values

	for _, j := range hits {
		_ = enc.Encode([]any{j.QueueID, j.Version, j.Matched}) //nolint:errchkjson // plain values
		p.Jobs++

		if p.Recipients += len(j.Matched); len(j.Matched) == 0 {
			p.Recipients += j.Recipients
		}
	}

	p.Token = hex.EncodeToString(h.Sum(nil)[:8])

	switch {
	case confirm == "":
		return p, nil
	case confirm != p.Token:
		return p, errors.New("the queue changed since the preview; look at the new one")
	}

	p.Applied = true

	for _, j := range hits {
		m.ExpectedVersion, m.Recipients = j.Version, j.Matched

		r, err := mutations[name].call(c, ctx, j.QueueID, m)

		var refused *admin.APIError

		switch {
		case errors.As(err, &refused) && (refused.Code == admin.CodeStale || refused.Code == admin.CodeNotFound):
			p.Skipped = append(p.Skipped, j.QueueID)
		case err != nil:
			return p, fmt.Errorf("stopped at %s: %w", j.QueueID, err)
		default:
			p.Changed += len(r.Changed)
		}
	}

	return p, nil
}
