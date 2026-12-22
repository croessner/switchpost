// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// authfake serves a synthetic Nauthilus AuthService for rehearsals: it
// checks the caller's Basic service credential and answers password
// checks from a file of test identities. It never talks to a real
// Nauthilus and logs no credential.
func authfake(args []string) error {
	fs := flag.NewFlagSet("authfake", flag.ExitOnError)
	listen := fs.String("listen", ":9443", "address to listen on")
	cert := fs.String("cert", "", "PEM file with the private key and certificate chain (required)")
	service := fs.String("service", "", "file with the service credential as user:password (required)")
	users := fs.String("users", "", `JSON file of test identities: {"login": {"password": "...", "account": "..."}} (required)`)
	tokens := fs.String("token-listen", "", "address of an HTTPS token endpoint (/oidc/token) that gives the service credential, as client ID and secret, an access token; empty serves none")
	_ = fs.Parse(args)

	if *cert == "" || *service == "" || *users == "" {
		return errors.New("authfake: -cert, -service and -users are required")
	}

	c, err := tls.LoadX509KeyPair(*cert, *cert)
	if err != nil {
		return fmt.Errorf("authfake: %w", err)
	}

	user, pass, err := serviceCredential(*service)
	if err != nil {
		return err
	}

	ids, err := identities(*users)
	if err != nil {
		return err
	}

	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}

	s := nauthilustest.New(user, pass, ids, c)
	s.Serve(l)

	if *tokens != "" {
		if err := serveTokens(*tokens, c, s); err != nil {
			return err
		}
	}

	fmt.Printf("authfake listening on %s with %d identities\n", l.Addr(), len(ids))

	select {}
}

// serveTokens serves the token endpoint of s in the background.
func serveTokens(addr string, cert tls.Certificate, s *nauthilustest.Server) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/oidc/token", s.Token)

	h := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}

	go func() { fmt.Fprintln(os.Stderr, "authfake: token endpoint:", h.ServeTLS(l, "", "")) }()

	return nil
}

// serviceCredential reads "user:password" from the first line of path.
func serviceCredential(path string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("authfake: %w", err)
	}

	line, _, _ := strings.Cut(string(data), "\n")

	user, pass, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
	if !ok || user == "" || pass == "" {
		return "", "", errors.New("authfake: the service file holds no user:password line")
	}

	return user, pass, nil
}

// identities reads the test identities; each needs a password and an
// account.
func identities(path string) (map[string]nauthilustest.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("authfake: %w", err)
	}

	var raw map[string]struct {
		Password string `json:"password"`
		Account  string `json:"account"`
	}

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("authfake: %s: %w", path, err)
	}

	out := make(map[string]nauthilustest.Identity, len(raw))

	for login, id := range raw {
		if login == "" || id.Password == "" || id.Account == "" {
			return nil, fmt.Errorf("authfake: %s: every identity needs a login, a password and an account", path)
		}

		out[login] = nauthilustest.Identity{Password: id.Password, Account: id.Account}
	}

	return out, nil
}
