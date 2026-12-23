// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/managecli"
	"github.com/croessner/switchpost/internal/receive"
)

// maxAnswers bounds the answers file, maxMessage a message file.
const (
	maxAnswers = 4 << 20
	maxMessage = 64 << 20
)

// errNotAccepted ends a simulation whose transaction would not be accepted, or
// cannot be decided, with the failure exit code.
type errNotAccepted struct{ result string }

func (e errNotAccepted) Error() string { return "the transaction would be " + e.result }

func simulateCommand() *cobra.Command {
	var (
		sc               receive.Scenario
		client, peer     string
		answers, message string
		asJSON           bool
	)

	cmd := &cobra.Command{
		Use:   "simulate --listener NAME --client ADDRESS --from '<SENDER> [PARAMETERS]' --to '<RECIPIENT> [PARAMETERS]'",
		Short: "Decide a described transaction with the configuration on disk, without any service, queue or count",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := fill(&sc, client, peer, answers, message); err != nil {
				return cli.UsageError(err)
			}

			l, err := cli.LoadPreview(cmd, "receive")
			if err != nil {
				return err
			}

			out, err := receive.Simulate(cmd.Context(), receive.RoleOptions{
				Instance: l.Name, Config: l.Instance, TLS: l.Config.TLS, Nauthilus: l.Config.Nauthilus, Routes: l.Config.Routes, DNS: l.Config.DNS, Gen: l.Gen,
			}, sc)
			if err != nil {
				return err
			}

			if err := managecli.Print(&asJSON)(cmd.OutOrStdout(), out, func(w io.Writer) { writeSimulation(w, out) }); err != nil {
				return err
			}

			if out.Result != "accepted" {
				return errNotAccepted{out.Result}
			}

			return nil
		},
	}

	cli.AddPreviewFlags(cmd)

	f := cmd.Flags()
	f.StringVar(&sc.Listener, "listener", "", "listener the client connects to")
	f.StringVar(&client, "client", "", "client address, after a PROXY header or XCLIENT")
	f.StringVar(&peer, "peer", "", "connecting address of a proxy (default: the client)")
	f.StringVar(&sc.ClientName, "client-name", "", "client host name an XCLIENT peer reports")
	f.StringVar(&sc.Hello, "helo", "", "hello name (without one the client sends no hello, which MAIL refuses)")
	f.BoolVar(&sc.TLS, "tls", false, "the connection is encrypted")
	f.StringVar(&sc.Certificate, "certificate", "", "SHA-256 fingerprint of the client's certificate, as smtpd.tls_client_fingerprint_in has it")
	f.StringVar(&sc.PublicKey, "public-key", "", "SHA-256 fingerprint of its public key, as smtpd.identity_map_ref has it")
	f.BoolVar(&sc.Verified, "verified", false, "the client's certificate verified")
	f.StringVar(&sc.Account, "account", "", "account of a login that succeeded")
	f.StringVar(&sc.From, "from", "", "argument of MAIL FROM, <> for the null reverse-path")
	f.StringArrayVar(&sc.To, "to", nil, "argument of RCPT TO (repeatable)")
	f.StringVar(&message, "message", "", "message file, for the rules after DATA (default: end after RCPT)")
	f.StringVar(&answers, "answers", "", "JSON file with a list of answers of the services outside, in the form the output names open questions")
	f.BoolVar(&asJSON, "json", false, "write JSON")

	return cmd
}

func fill(sc *receive.Scenario, client, peer, answers, message string) error {
	var err error

	if sc.Listener == "" || sc.From == "" || len(sc.To) == 0 {
		return errors.New("--listener, --client, --from and --to are required")
	}

	if sc.Client, err = netip.ParseAddr(client); err != nil {
		return fmt.Errorf("--client: %w", err)
	}

	if peer != "" {
		if sc.Peer, err = netip.ParseAddr(peer); err != nil {
			return fmt.Errorf("--peer: %w", err)
		}
	}

	if answers != "" {
		b, err := readBounded(answers, maxAnswers)
		if err != nil {
			return err
		}

		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&sc.Answers); err != nil {
			return fmt.Errorf("--answers: %w", err)
		}
	}

	if message != "" {
		b, err := readBounded(message, maxMessage)
		if err != nil {
			return err
		}

		// A file has the line ends of its system, SMTP has CRLF.
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		sc.Message = bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
	}

	return nil
}

func readBounded(path string, most int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && int64(len(b)) > most {
		err = fmt.Errorf("%s is larger than %d bytes", path, most)
	}

	return b, err
}

func writeSimulation(w io.Writer, s receive.Simulation) {
	_, _ = fmt.Fprintf(w, "simulation of instance %s with revision %s (nothing was asked, queued or counted): %s\n", s.Instance, s.Revision, s.Result)

	for _, st := range s.Steps {
		_, _ = fmt.Fprintf(w, "%s %s: %s", st.Command, st.About, st.Result)

		if st.Code >= 400 {
			_, _ = fmt.Fprintf(w, " %d %s %q", st.Code, st.Enhanced, st.Text)
		}

		_, _ = fmt.Fprintln(w)

		for _, d := range st.Decisions {
			writeDecision(w, d)
		}

		for _, q := range st.Undefined {
			b, _ := json.Marshal(q)
			_, _ = fmt.Fprintf(w, "  no answer given: %s\n", b)
		}
	}

	for _, r := range s.Recipients {
		_, _ = fmt.Fprintf(w, "recipient %s as %s by route %s", r.Original, r.Effective, r.Route)

		if r.Hidden {
			_, _ = fmt.Fprint(w, " (automatic copy)")
		}

		if r.Removed {
			_, _ = fmt.Fprint(w, " (removed)")
		}

		_, _ = fmt.Fprintln(w)
	}

	if s.Held != "" {
		_, _ = fmt.Fprintf(w, "held: %s\n", s.Held)
	}
}

func writeDecision(w io.Writer, d manage.Decision) { managecli.WriteDecision(w, d) }
