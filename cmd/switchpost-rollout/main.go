// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-rollout signs configurations and brings them to the nodes that
// are to run them. It is a tool of an operator's host and no role.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/cli"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/manifest"
	"github.com/croessner/switchpost/internal/rollout"
)

func main() {
	os.Exit(cli.Run(newRoot(), os.Args[1:], os.Stdout, os.Stderr))
}

func newRoot() *cobra.Command {
	root := cli.NewRoot("switchpost-rollout", "signs configurations and rolls them out to several nodes", func(*cobra.Command) error {
		return errors.New("name a command: keygen, sign, show or apply")
	})
	root.AddCommand(keygenCommand(), signCommand(), showCommand(), applyCommand())

	return root
}

func keygenCommand() *cobra.Command {
	return &cobra.Command{
		Use: "keygen FILE", Short: "Write a new Ed25519 signing key to FILE and print its public key for admin.manifest_keys", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}

			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				return err
			}

			f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}

			if err := errors.Join(pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}), f.Close()); err != nil {
				return err
			}

			_, err = fmt.Fprintln(cmd.OutOrStdout(), base64.StdEncoding.EncodeToString(pub))

			return err
		},
	}
}

func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := credfile.ReadPEM(path)
	if err != nil {
		return nil, fmt.Errorf("--key: %w", err)
	}

	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("--key: no PEM block")
	}

	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("--key: not a PKCS #8 private key")
	}

	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("--key: not an Ed25519 key")
	}

	return key, nil
}

func signCommand() *cobra.Command {
	var (
		configs  []string
		keyFile  string
		sequence int64
		valid    time.Duration
	)

	cmd := &cobra.Command{
		Use: "sign --key FILE --config FILE [--config FILE] MANIFEST", Short: "Compile configurations and write a signed manifest that describes them", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyFile == "" || valid <= 0 {
				return cli.UsageError(errors.New("--key and a --valid above 0 are required"))
			}

			key, err := readKey(keyFile)
			if err != nil {
				return err
			}

			now := time.Now().UTC().Truncate(time.Second)
			m := manifest.Manifest{Sequence: sequence, Created: now, Expires: now.Add(valid), Scripts: map[string]string{}}

			if m.Sequence == 0 {
				m.Sequence = now.Unix()
			}

			for _, path := range configs {
				if err := describe(cmd, path, &m); err != nil {
					return err
				}
			}

			out, err := manifest.Sign(m, key)
			if err != nil {
				return err
			}

			if err := replace(args[0], out); err != nil {
				return err
			}

			return writeManifest(cmd.OutOrStdout(), m)
		},
	}

	cmd.Flags().StringArrayVar(&configs, "config", []string{cli.DefaultConfigPath}, "main configuration file (repeat it for nodes whose settings differ)")
	cmd.Flags().StringVar(&keyFile, "key", "", "Ed25519 signing key (keygen, or PKCS #8 in PEM)")
	cmd.Flags().Int64Var(&sequence, "sequence", 0, "number of the manifest; nodes take none below their active one (default: the time in seconds)")
	cmd.Flags().DurationVar(&valid, "valid", 24*time.Hour, "time in which nodes may take the configuration")

	return cmd
}

// describe adds the configuration at path to m.
func describe(cmd *cobra.Command, path string, m *manifest.Manifest) error {
	g, diags := config.Compile(config.Options{Path: path, Offline: true})
	if err := diags.WriteText(cmd.ErrOrStderr()); err != nil {
		return err
	}

	if g == nil {
		return fmt.Errorf("%s: configuration invalid", path)
	}

	if d := g.Digest(); !slices.Contains(m.Settings, d) {
		m.Settings = append(m.Settings, d)
	}

	for script, d := range g.Scripts() {
		if d == "" {
			return fmt.Errorf("%s: script %s cannot be read", path, script)
		}

		if old, ok := m.Scripts[script]; ok && old != d {
			return fmt.Errorf("%s: another configuration has a different %s", path, script)
		}

		m.Scripts[script] = d
	}

	return nil
}

// replace writes a file beside path and renames it, so that path is always whole.
func replace(path string, data []byte) error {
	tmp := path + ".new"

	if err := os.WriteFile(tmp, data, 0o644); err != nil { //nolint:gosec // a manifest is public
		return err
	}

	return os.Rename(tmp, path)
}

func revisions(m manifest.Manifest) []string {
	out := make([]string, 0, len(m.Settings))
	for _, d := range m.Settings {
		out = append(out, d[:12])
	}

	return out
}

func writeManifest(w io.Writer, m manifest.Manifest) error {
	_, err := fmt.Fprintf(w, "sequence %d, revisions %s, %d scripts, to be taken until %s\n", m.Sequence, strings.Join(revisions(m), " "), len(m.Scripts), m.Expires.Format(time.RFC3339))

	return err
}

func openManifest(path string, keys []string) (manifest.Manifest, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return manifest.Manifest{}, err
	}

	trusted := make([]ed25519.PublicKey, 0, len(keys))

	for _, k := range keys {
		p, err := manifest.ParseKey(k)
		if err != nil {
			return manifest.Manifest{}, cli.UsageError(fmt.Errorf("--trust: %w", err))
		}

		trusted = append(trusted, p)
	}

	return manifest.Open(b, trusted)
}

func showCommand() *cobra.Command {
	var keys []string

	cmd := &cobra.Command{
		Use: "show --trust KEY MANIFEST", Short: "Check a manifest's signature and show what it describes", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := openManifest(args[0], keys)
			if err != nil {
				return err
			}

			return writeManifest(cmd.OutOrStdout(), m)
		},
	}

	cmd.Flags().StringArrayVar(&keys, "trust", nil, "public key in base64 that may have signed it (repeatable)")

	return cmd
}

// applyFlags are the options of apply.
type applyFlags struct {
	nodes, trust          []string
	manifest, reason      string
	ca, cert, key, server string
	settle                time.Duration
	asJSON                bool
}

func applyCommand() *cobra.Command {
	var f applyFlags

	cmd := &cobra.Command{
		Use:   "apply --node INSTANCE@HOST:PORT [--node ...] --reason TEXT",
		Short: "Activate the configuration that lies on the nodes, on all of them or on none",
		Long: "Activate the configuration that lies on the nodes. Every role of every node prepares it first; nothing changes\n" +
			"unless all of them can. The nodes then follow one after the other. If one refuses, does not answer or has lost the\n" +
			"configuration after --settle, every role that changed goes back to the one before. The nodes' admin.remote listeners\n" +
			"are called over mutual TLS and need the activate and inspect permissions.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.reason == "" || len(f.nodes) == 0 || f.ca == "" || f.cert == "" || f.key == "" {
				return cli.UsageError(errors.New("--node, --reason, --ca, --cert and --key are required"))
			}

			o := rollout.Options{Reason: f.reason, Settle: f.settle, Note: func(e rollout.Event) { writeEvent(cmd.OutOrStdout(), e, f.asJSON) }}

			if f.manifest != "" {
				m, err := openManifest(f.manifest, f.trust)
				if err != nil {
					return err
				}

				o.Revisions = revisions(m)
			}

			nodes, err := f.dial()
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()

			return rollout.Apply(ctx, nodes, o)
		},
	}

	cmd.Flags().StringArrayVar(&f.nodes, "node", nil, "instance and admin.remote listener of a node, in the order of the rollout (repeatable)")
	cmd.Flags().StringVar(&f.reason, "reason", "", "audited reason (1 to 200 characters)")
	cmd.Flags().StringVar(&f.manifest, "manifest", "", "refuse nodes whose configuration is none of this manifest's")
	cmd.Flags().StringArrayVar(&f.trust, "trust", nil, "with --manifest: public key in base64 that may have signed it (repeatable)")
	cmd.Flags().StringVar(&f.ca, "ca", "", "CA file that verifies the nodes")
	cmd.Flags().StringVar(&f.cert, "cert", "", "certificate chain of the operator")
	cmd.Flags().StringVar(&f.key, "key", "", "private key of that certificate")
	cmd.Flags().StringVar(&f.server, "server-name", "", "name every node's certificate must carry (default: the host of --node)")
	cmd.Flags().DurationVar(&f.settle, "settle", 10*time.Second, "time a node runs the configuration before it is looked at again and the next one follows")
	cmd.Flags().BoolVar(&f.asJSON, "json", false, "write each step as a line of JSON")

	return cmd
}

func (f applyFlags) dial() ([]rollout.Node, error) {
	out := make([]rollout.Node, 0, len(f.nodes))
	seen := map[string]bool{}

	for _, n := range f.nodes {
		instance, addr, ok := strings.Cut(n, "@")
		host, _, err := net.SplitHostPort(addr)

		if !ok || err != nil || instance == "" || seen[n] {
			return nil, cli.UsageError(fmt.Errorf("--node %q: name each node once as INSTANCE@HOST:PORT", n))
		}

		seen[n] = true

		if f.server != "" {
			host = f.server
		}

		tc, err := credfile.ClientTLS(config.TLSProfile{CAFile: f.ca, Certificates: []config.TLSCertificate{{Chain: config.SecretFile(f.cert), PrivateKey: config.SecretFile(f.key)}}}, host)
		if err != nil {
			return nil, err
		}

		node := rollout.Node{Name: n, Roles: map[string]rollout.Role{}}
		for _, role := range rollout.Order {
			node.Roles[role] = &manage.Client{Remote: addr, TLS: tc, Instance: instance, Role: role}
		}

		out = append(out, node)
	}

	return out, nil
}

func writeEvent(w io.Writer, e rollout.Event, asJSON bool) {
	if asJSON {
		_ = json.NewEncoder(w).Encode(e)

		return
	}

	_, _ = fmt.Fprintf(w, "%s %s %s", e.Node, e.Role, e.Step)

	switch {
	case e.Error != "":
		_, _ = fmt.Fprintf(w, ": %s", e.Error)
	case e.Revision != "":
		_, _ = fmt.Fprintf(w, ": generation %s, revision %s", e.Generation, e.Revision)
	}

	_, _ = fmt.Fprintln(w)
}
