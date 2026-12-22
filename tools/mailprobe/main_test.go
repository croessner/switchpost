// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startSink serves a peer on a loopback port and returns its address.
func startSink(t *testing.T, p *peer) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go p.serve(c)
		}
	}()

	return l.Addr().String()
}

// TestSendSinkCheck sends through a sink that defers at first and checks
// that every accepted message arrived exactly once.
func TestSendSinkCheck(t *testing.T) {
	dir := t.TempDir()

	recv, err := openJournal(filepath.Join(dir, "received.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	hold := filepath.Join(dir, "defer")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	addr := startSink(t, &peer{j: recv, name: "sink", deferFile: hold})

	go func() {
		time.Sleep(1500 * time.Millisecond)

		_ = os.Remove(hold)
	}()

	sent := filepath.Join(dir, "sent.jsonl")
	if err := send([]string{"-server", addr, "-run", "t1", "-to", "a@example.test,b@example.test", "-count", "20", "-workers", "3", "-out", sent, "-retry-for", "20s"}); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	if err := check([]string{"-sent", sent, "-run", "t1", filepath.Join(dir, "received.jsonl")}, &out); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}

	if !strings.HasPrefix(out.String(), "accepted=20 arrived=20 missing=0 duplicated=0") {
		t.Fatalf("summary %q", out.String())
	}

	rs, err := load(sent, "t1")
	if err != nil {
		t.Fatal(err)
	}

	retried := false

	for _, r := range rs {
		retried = retried || r.Attempts > 1
	}

	if !retried {
		t.Fatal("no message was offered again after the deferral")
	}
}

// TestCompare covers missing, duplicated and unexpected messages.
func TestCompare(t *testing.T) {
	accepted := []record{{MessageID: "<r.1@x>"}, {MessageID: "<r.2@x>"}, {MessageID: "<r.3@x>"}}

	var out strings.Builder

	err := compare(accepted, map[string][]string{"<r.1@x>": {"a"}, "<r.2@x>": {"a", "b"}, "<r.9@x>": {"a"}}, &out)
	if err == nil {
		t.Fatal("check passed with a missing and a duplicated message")
	}

	if !strings.HasPrefix(out.String(), "accepted=3 arrived=3 missing=1 duplicated=1 unexpected=1") {
		t.Fatalf("summary %q", out.String())
	}

	if err := compare(accepted[:1], map[string][]string{"<r.1@x>": {"a", "a"}}, &out); err == nil {
		t.Fatal("check passed with a duplicated message")
	}

	out.Reset()

	if err := compare(accepted[:1], map[string][]string{"<r.1@x>": {"a"}, "<r.9@x>": {"a"}}, &out); err != nil {
		t.Fatalf("an unexpected message alone failed the check: %v", err)
	}
}

// TestLMTPReplies expects one final reply per recipient over LMTP.
func TestLMTPReplies(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "lmtp", lmtp: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	s := &session{r: bufio.NewReader(c), w: c}
	for _, step := range [][2]string{{"", "220"}, {"LHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"RCPT TO:<c@x>", "250"}, {"DATA", "354"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Fatal(step[0], err)
		}
	}

	if err := s.expect("Message-ID: <m@x>\r\n\r\nbody\r\n.", "250"); err != nil {
		t.Fatal(err)
	}

	if err := s.expect("", "250"); err != nil {
		t.Fatal("second recipient reply:", err)
	}
}
