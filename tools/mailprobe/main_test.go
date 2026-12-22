// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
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

	if !strings.HasPrefix(out.String(), "accepted=40 arrived=40 missing=0 duplicated=0") {
		t.Fatalf("summary %q", out.String())
	}

	rs, err := load(sent, "t1", false)
	if err != nil {
		t.Fatal(err)
	}

	retried := false

	for _, r := range rs {
		retried = retried || r.Attempts > 1

		if r.Millis <= 0 {
			t.Errorf("%s: no transaction time", r.MessageID)
		}
	}

	if !retried {
		t.Fatal("no message was offered again after the deferral")
	}
}

// TestCompare counts per recipient of each message: missing, duplicated
// and unexpected deliveries, and recipients split over transactions.
func TestCompare(t *testing.T) {
	ab := []string{"a@x", "b@x"}
	accepted := []record{{MessageID: "<r.1@x>", To: ab}, {MessageID: "<r.2@x>", To: ab}}

	cases := []struct {
		name    string
		arrived []record
		summary string
		ok      bool
	}{
		{"exact", []record{{MessageID: "<r.1@x>", To: ab}, {MessageID: "<r.2@x>", To: ab}}, "accepted=4 arrived=4 missing=0 duplicated=0 unexpected=0", true},
		{"split", []record{{MessageID: "<r.1@x>", To: ab[:1]}, {MessageID: "<r.1@x>", To: ab[1:]}, {MessageID: "<r.2@x>", To: ab}}, "accepted=4 arrived=4 missing=0", true},
		{"one recipient missing", []record{{MessageID: "<r.1@x>", To: ab[:1]}, {MessageID: "<r.2@x>", To: ab}}, "accepted=4 arrived=3 missing=1 duplicated=0", false},
		{"duplicate only", []record{{MessageID: "<r.1@x>", To: ab}, {MessageID: "<r.2@x>", To: ab}, {MessageID: "<r.2@x>", To: ab[1:]}}, "accepted=4 arrived=4 missing=0 duplicated=1", false},
		{"unexpected only", []record{{MessageID: "<r.1@x>", To: ab}, {MessageID: "<r.2@x>", To: ab}, {MessageID: "<r.9@x>", To: ab[:1]}}, "accepted=4 arrived=5 missing=0 duplicated=0 unexpected=1", true},
	}

	if err := compare(append(accepted, accepted[0]), accepted, io.Discard); err == nil {
		t.Error("a message accepted twice under one identity passed")
	}

	if err := compare([]record{{MessageID: "<r.1@x>", To: []string{"A@X"}}}, []record{{MessageID: "<r.1@x>", To: []string{"a@x"}}}, io.Discard); err == nil {
		t.Error("a delivery to another local part passed")
	}

	if err := compare([]record{{MessageID: "<r.1@x>", To: []string{"A@X"}}}, []record{{MessageID: "<r.1@x>", To: []string{"A@x"}}}, io.Discard); err != nil {
		t.Errorf("the domain's case decided: %v", err)
	}

	for _, c := range cases {
		var out strings.Builder

		err := compare(accepted, c.arrived, &out)
		if (err == nil) != c.ok || !strings.HasPrefix(out.String(), c.summary) {
			t.Errorf("%s: err %v, summary %q", c.name, err, out.String())
		}
	}
}

// TestWellFormed accepts only a three-digit code from 2xx to 5xx.
func TestWellFormed(t *testing.T) {
	for reply, want := range map[string]bool{"250 ok": true, "250": true, "451-x\n451 y": true, "550 no": true, "25": false, "2500 x": false, "650 x": false, "1xx": false, "x50 ok": false, "451-a\n250 b": false, "250-a\n250-b": false, "250 a\n250 b": false, "250-a\n250 b": true} {
		if got := wellFormed(reply); got != want {
			t.Errorf("wellFormed(%q) = %v", reply, got)
		}
	}
}

// TestSinkJournalFailure defers a message whose record cannot be written.
func TestSinkJournalFailure(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	_ = j.f.Close()

	c, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "sink"}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	s := &session{r: bufio.NewReader(c), w: c}
	for _, step := range [][2]string{{"", "220"}, {"EHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"DATA", "354"}, {"Message-ID: <m@x>\r\n\r\nbody\r\n.", "451"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Fatal(step[0], err)
		}
	}
}

// TestSendFlags refuses a run that would send nothing.
func TestSendFlags(t *testing.T) {
	for _, args := range [][]string{{"-count", "0"}, {"-workers", "0"}, {"-workers", "-1"}} {
		if err := send(append([]string{"-run", "x", "-to", "a@x", "-out", filepath.Join(t.TempDir(), "s")}, args...)); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// TestUnclearFinalReply never offers a message again after a final reply
// that is neither 250 nor a well-formed refusal.
func TestUnclearFinalReply(t *testing.T) {
	addr, sessions := fakePeer(t, "250 ok", "299 odd")

	_, err := offer(sendConfig{server: addr, helo: "x", from: "a@x", to: []string{"b@x"}, size: 10, retryFor: 10 * time.Second}, 1)
	if !errors.Is(err, errUnknown) {
		t.Fatalf("err = %v, want the lost final reply", err)
	}

	if n := len(sessions); n != 1 {
		t.Fatalf("%d sessions, want one", n)
	}
}

// TestTransactionTime ends the transaction time at the final reply after
// the content, so a slow reply to QUIT does not count.
func TestTransactionTime(t *testing.T) {
	addr, _ := fakePeer(t, "250 ok", "250 ok", 1500*time.Millisecond)

	r, err := offer(sendConfig{server: addr, helo: "x", from: "a@x", to: []string{"b@x"}, size: 10, retryFor: 10 * time.Second}, 1)
	if err != nil {
		t.Fatal(err)
	}

	if r.Millis <= 0 || r.Millis >= 1000 {
		t.Fatalf("transaction time %v ms", r.Millis)
	}
}

// TestRcpt251 takes the forwarding reply 251 as an accepted recipient.
func TestRcpt251(t *testing.T) {
	addr, sessions := fakePeer(t, "251 2.1.5 will forward", "250 ok")

	if _, err := offer(sendConfig{server: addr, helo: "x", from: "a@x", to: []string{"b@x"}, size: 10, retryFor: 10 * time.Second}, 1); err != nil {
		t.Fatal(err)
	}

	if n := len(sessions); n != 1 {
		t.Fatalf("%d sessions, want one", n)
	}
}

// fakePeer serves a scripted SMTP peer that answers RCPT with rcpt and the
// end of data with final, and counts its sessions; a quitDelay holds the
// reply to QUIT.
func fakePeer(t *testing.T, rcpt, final string, quitDelay ...time.Duration) (string, chan struct{}) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	sessions := make(chan struct{}, 10)

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			sessions <- struct{}{}

			go func() {
				defer c.Close()

				r := bufio.NewReader(c)
				_, _ = c.Write([]byte("220 x\r\n"))

				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}

					switch {
					case strings.HasPrefix(line, "DATA"):
						_, _ = c.Write([]byte("354 go\r\n"))
					case line == ".\r\n":
						_, _ = c.Write([]byte(final + "\r\n"))
					case strings.HasPrefix(line, "RCPT"):
						_, _ = c.Write([]byte(rcpt + "\r\n"))
					case strings.HasPrefix(line, "QUIT") && len(quitDelay) > 0:
						time.Sleep(quitDelay[0])

						_, _ = c.Write([]byte("221 bye\r\n"))
					case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "QUIT"):
						_, _ = c.Write([]byte("250 ok\r\n"))
					}
				}
			}()
		}
	}()

	return l.Addr().String(), sessions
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

// TestStaleSocket refuses a regular file and a socket in use, and removes a
// socket nobody serves.
func TestStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "mp")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	file := filepath.Join(dir, "journal")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := staleSocket(file); err == nil {
		t.Fatal("a regular file was accepted")
	}

	if _, err := os.Stat(file); err != nil {
		t.Fatal("the regular file was removed")
	}

	sock := filepath.Join(dir, "s")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	if err := staleSocket(sock); err == nil {
		t.Fatal("a socket in use was accepted")
	}

	// A dial refused for lack of permission may hide a live peer.
	if os.Geteuid() != 0 {
		if err := os.Chmod(sock, 0); err != nil {
			t.Fatal(err)
		}

		if err := staleSocket(sock); err == nil {
			t.Fatal("a socket without permission was taken as stale")
		}

		if _, err := os.Lstat(sock); err != nil {
			t.Fatal("a socket without permission was removed")
		}

		if err := os.Chmod(sock, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ul, ok := l.(*net.UnixListener)
	if !ok {
		t.Fatal("no unix listener")
	}

	ul.SetUnlinkOnClose(false)

	_ = l.Close()

	if err := staleSocket(sock); err != nil {
		t.Fatalf("stale socket: %v", err)
	}

	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the stale socket stayed")
	}
}

// TestRunOf takes the whole run name of a probe's Message-ID only.
func TestRunOf(t *testing.T) {
	for id, want := range map[string]string{"<a.1@mailprobe.invalid>": "a", "<a.b.12@mailprobe.invalid>": "a.b", "<a.@mailprobe.invalid>": "", "<a.x@mailprobe.invalid>": "", "<a.1@other.invalid>": "", "a.1@mailprobe.invalid": "", "<.1@mailprobe.invalid>": ""} {
		if got := runOf(id); got != want {
			t.Errorf("runOf(%q) = %q, want %q", id, got, want)
		}
	}

	dir := t.TempDir()
	sent := filepath.Join(dir, "sent.jsonl")

	j, err := openJournal(sent)
	if err != nil {
		t.Fatal(err)
	}

	if err := j.add(record{MessageID: "<a.b.1@mailprobe.invalid>", To: []string{"x@y"}}); err != nil {
		t.Fatal(err)
	}

	if err := check([]string{"-sent", sent, "-run", "a", sent}, io.Discard); err == nil {
		t.Fatal("run a selected a message of run a.b, or an empty selection passed")
	}

	if err := send([]string{"-run", "a b", "-to", "x@y", "-out", filepath.Join(dir, "s")}); err == nil {
		t.Fatal("a run name with a space was accepted")
	}
}

// TestMalformedFinalReply keeps a final reply without CRLF framing open.
func TestMalformedFinalReply(t *testing.T) {
	for _, raw := range []string{"499 unclear\r\n", "461 x\r\n", "451 deferred\n", "451 de\rferred\r\n", "250-a\n250 b\r\n"} {
		s := &session{r: bufio.NewReader(strings.NewReader(raw))}
		if _, err := final(s); !errors.Is(err, errUnknown) {
			t.Errorf("%q: err = %v, want unknown", raw, err)
		}
	}

	s := &session{r: bufio.NewReader(strings.NewReader("451 4.3.0 later\r\n"))}
	if _, err := final(s); err == nil || errors.Is(err, errUnknown) {
		t.Errorf("a framed 451 was not a temporary refusal: %v", err)
	}
}

// TestSinkProtocol refuses EHLO and HELO on an LMTP sink, LHLO on an SMTP
// sink, and MAIL before a greeting.
func TestSinkProtocol(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		lmtp  bool
		steps [][2]string
	}{
		{true, [][2]string{{"", "220"}, {"EHLO x", "500"}, {"HELO x", "500"}, {"MAIL FROM:<a@x>", "503"}, {"LHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}}},
		{false, [][2]string{{"", "220"}, {"LHLO x", "500"}, {"MAIL FROM:<a@x>", "503"}, {"HELO x", "250"}, {"MAIL FROM:<a@x>", "250"}}},
		{false, [][2]string{{"", "220"}, {"EHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"EHLO x", "250"}, {"DATA", "503"}, {"MAIL FROM:<a@x>", "250"}}},
		{false, [][2]string{{"", "220"}, {"EHLO x", "250"}, {"RCPT TO:<b@x>", "503"}, {"DATA", "503"}, {"MAIL FROM:<>", "250"}, {"MAIL FROM:<>", "503"}, {"RCPT TO:<b@x>", "250"}, {"RSET", "250"}, {"RCPT TO:<b@x>", "503"}}},
	} {
		conn, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "p", lmtp: c.lmtp}))
		if err != nil {
			t.Fatal(err)
		}

		s := &session{r: bufio.NewReader(conn), w: conn}
		for _, step := range c.steps {
			if err := s.expect(step[0], step[1]); err != nil {
				t.Errorf("lmtp=%v %s: %v", c.lmtp, step[0], err)
			}
		}

		_ = conn.Close()
	}
}

// TestSinkRefuseLocal refuses the configured local part with 550 in either
// case and accepts other recipients and local parts that only contain it.
func TestSinkRefuseLocal(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "p", lmtp: true, refuse: "bounce"}))
	if err != nil {
		t.Fatal(err)
	}

	defer conn.Close()

	s := &session{r: bufio.NewReader(conn), w: conn}
	for _, step := range [][2]string{{"", "220"}, {"LHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<Bounce@x>", "550"}, {"RCPT TO:<bounced@x>", "250"}, {"RCPT TO:<b@bounce>", "250"}, {"RCPT TO:<bounce>", "250"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Errorf("%s: %v", step[0], err)
		}
	}
}

// dialGreeted connects to a sink and reads its greeting.
func dialGreeted(t *testing.T, addr string) (*session, net.Conn) {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	s := &session{r: bufio.NewReader(conn), w: conn}
	if err := s.expect("", "220"); err != nil {
		t.Fatal(err)
	}

	return s, conn
}

// tlsSink starts a sink that offers STARTTLS with a certificate for
// sink.test; it returns the address, the CA and the journal path.
func tlsSink(t *testing.T) (string, *testpki.CA, string) {
	t.Helper()

	ca := testpki.NewCA(t, "sink-ca")
	leaf := ca.Server(t, "sink.test")
	path := filepath.Join(t.TempDir(), "r.jsonl")

	j, err := openJournal(path)
	if err != nil {
		t.Fatal(err)
	}

	conf := &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}

	return startSink(t, &peer{j: j, name: "p", tls: conf}), ca, path
}

// TestSinkMaxSize: the sink announces -max-size with SIZE, and its
// default without one.
func TestSinkMaxSize(t *testing.T) {
	for max, want := range map[int64]string{0: "SIZE 52428800", 104857600: "SIZE 104857600"} {
		j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
		if err != nil {
			t.Fatal(err)
		}

		ps, _ := dialGreeted(t, startSink(t, &peer{j: j, name: "q", maxSize: max}))
		if reply, err := ps.ehlo(); err != nil || !strings.Contains(reply, want) {
			t.Errorf("max %d: %q %v", max, reply, err)
		}
	}
}

// TestSinkRefusesOversize: content over -max-size gets one refusal, no
// record, and leaves the session usable.
func TestSinkRefusesOversize(t *testing.T) {
	for _, content := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "r.jsonl")

		j, err := openJournal(path)
		if err != nil {
			t.Fatal(err)
		}

		s, _ := dialGreeted(t, startSink(t, &peer{j: j, name: "p", maxSize: 40, content: content}))
		for _, step := range [][2]string{{"EHLO x", "250"},
			{"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@y>", "250"}, {"DATA", "354"}, {"Message-ID: <big@x>\r\n\r\n" + strings.Repeat("x", 40) + "\r\n.", "552"},
			{"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@y>", "250"}, {"DATA", "354"}, {"Message-ID: <small@x>\r\n\r\nx\r\n.", "250"}} {
			if err := s.expect(step[0], step[1]); err != nil {
				t.Fatalf("%.20s: %v", step[0], err)
			}
		}

		if recs, err := load(path, "", true); err != nil || len(recs) != 1 || recs[0].MessageID != "<small@x>" {
			t.Fatalf("content=%v: %+v %v", content, recs, err)
		}
	}
}

// TestSinkStartTLSOffer offers STARTTLS only with a certificate and ends
// the session on a command pipelined after STARTTLS (RFC 3207 §4.2).
func TestSinkStartTLSOffer(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	ps, _ := dialGreeted(t, startSink(t, &peer{j: j, name: "q"}))
	if reply, err := ps.ehlo(); err != nil || strings.Contains(reply, "STARTTLS") {
		t.Fatalf("EHLO without a certificate: %q %v", reply, err)
	}

	if err := ps.expect("STARTTLS", "502"); err != nil {
		t.Fatal(err)
	}

	// A plaintext command after the 220 goes into the handshake, which
	// fails: it is never answered.
	addr, _, _ := tlsSink(t)

	pp, conn := dialGreeted(t, addr)
	if err := pp.expect("STARTTLS", "220"); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "NOOP\r\n"); err != nil {
		t.Fatal(err)
	}

	// The sink must end the session, not merely stay silent.
	reply, err := pp.read()

	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("plaintext command after STARTTLS: reply %q, error %v", reply, err)
	}

	// A command already buffered with STARTTLS ends the session.
	r := bufio.NewReader(strings.NewReader("STARTTLS\r\nNOOP\r\n"))
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	var got []string

	ss := &sinkSession{p: &peer{tls: &tls.Config{MinVersion: tls.VersionTLS12}}, r: r, w: func(s string) { got = append(got, s) }}
	if ss.command("STARTTLS") || len(got) != 1 || !strings.HasPrefix(got[0], "554") {
		t.Fatalf("pipelined STARTTLS: %q", got)
	}
}

// TestSinkStartTLS requires a new greeting after the handshake, refuses a
// second STARTTLS and journals a message received over TLS as such.
func TestSinkStartTLS(t *testing.T) {
	addr, ca, path := tlsSink(t)

	s, conn := dialGreeted(t, addr)
	if reply, err := s.ehlo(); err != nil || !strings.Contains(reply, "STARTTLS") {
		t.Fatalf("EHLO with a certificate: %q %v", reply, err)
	}

	if err := s.expect("STARTTLS", "220"); err != nil {
		t.Fatal(err)
	}

	tc := tls.Client(conn, &tls.Config{RootCAs: ca.Pool(), ServerName: "sink.test", MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}

	s = &session{r: bufio.NewReader(tc), w: tc}
	for _, step := range [][2]string{{"MAIL FROM:<a@x>", "503"}, {"EHLO x", "250"}, {"STARTTLS", "503"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"DATA", "354"}, {"Message-ID: <tls@x>\r\n\r\nbody\r\n.", "250"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Fatalf("%s: %v", step[0], err)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var rec record
	if err := json.Unmarshal(data, &rec); err != nil || !rec.TLS || rec.MessageID != "<tls@x>" {
		t.Fatalf("journal %s: %v", data, err)
	}
}

// ehlo sends EHLO and returns the whole reply.
func (s *session) ehlo() (string, error) {
	if _, err := io.WriteString(s.w, "EHLO x\r\n"); err != nil {
		return "", err
	}

	return s.read()
}

// TestSinkBareLF refuses content with a bare LF line end and journals
// nothing for it.
func TestSinkBareLF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.jsonl")

	j, err := openJournal(path)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "p"}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	s := &session{r: bufio.NewReader(conn), w: conn}
	for _, step := range [][2]string{{"", "220"}, {"EHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"DATA", "354"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := io.WriteString(conn, "Message-ID: <r.1@mailprobe.invalid>\r\n\r\nbody\n.\n.\r\n"); err != nil {
		t.Fatal(err)
	}

	if err := s.expect("", "554"); err != nil {
		t.Fatal(err)
	}

	recs, err := load(path, "", true)
	if err != nil || len(recs) != 0 {
		t.Fatalf("records %d, err %v; want none", len(recs), err)
	}
}

// TestJournalSyncFailure cuts off a record that was not synced and keeps
// <, > and & readable in the records it keeps.
func TestJournalSyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.jsonl")

	j, err := openJournal(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := j.add(record{MessageID: "<a.1@mailprobe.invalid>", To: []string{"x@y"}}); err != nil {
		t.Fatal(err)
	}

	orig := syncFile

	t.Cleanup(func() { syncFile = orig })

	syncFile = func(*os.File) error { return errors.New("disk gone") }

	if err := j.add(record{MessageID: "<a.2@mailprobe.invalid>", To: []string{"x@y"}}); err == nil {
		t.Fatal("a failed sync was reported as success")
	}

	syncFile = orig

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(b), "a.2@") || !strings.Contains(string(b), `"<a.1@mailprobe.invalid>"`) {
		t.Fatalf("journal = %q, want only the synced record, unescaped", b)
	}
}

// TestSinkBareLFLMTP refuses malformed content once per accepted LMTP
// recipient.
func TestSinkBareLFLMTP(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "r.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", startSink(t, &peer{j: j, name: "p", lmtp: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	s := &session{r: bufio.NewReader(conn), w: conn}
	for _, step := range [][2]string{{"", "220"}, {"LHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@x>", "250"}, {"RCPT TO:<c@x>", "250"}, {"DATA", "354"}} {
		if err := s.expect(step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := io.WriteString(conn, "Subject: x\nbody\r\n.\r\n"); err != nil {
		t.Fatal(err)
	}

	for i := range 2 {
		if err := s.expect("", "554"); err != nil {
			t.Fatalf("reply %d: %v", i+1, err)
		}
	}
}

// TestSinkContent: a sink with content journals the message as
// received, dot-unstuffed; without it, none.
func TestSinkContent(t *testing.T) {
	for _, keep := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "r.jsonl")

		j, err := openJournal(path)
		if err != nil {
			t.Fatal(err)
		}

		s, _ := dialGreeted(t, startSink(t, &peer{j: j, name: "p", content: keep}))
		for _, step := range [][2]string{{"EHLO x", "250"}, {"MAIL FROM:<a@x>", "250"}, {"RCPT TO:<b@y>", "250"}, {"DATA", "354"},
			{"Message-ID: <h1@x>\r\n..X-Dot: 1\r\nDKIM2-Signature: i=1;\r\n d=x\r\n\r\nbody line \xe9\r\n.", "250"}} {
			if err := s.expect(step[0], step[1]); err != nil {
				t.Fatalf("%s: %v", step[0], err)
			}
		}

		recs, err := load(path, "", true)
		if err != nil || len(recs) != 1 {
			t.Fatalf("%v %v", recs, err)
		}

		want := ""
		if keep {
			want = "Message-ID: <h1@x>\r\n.X-Dot: 1\r\nDKIM2-Signature: i=1;\r\n d=x\r\n\r\nbody line \xe9\r\n"
		}

		if got := string(recs[0].Content); got != want {
			t.Fatalf("keep=%v: content %q, want %q", keep, got, want)
		}
	}
}

// TestLoadLargeContent reads back a journal record whose content is
// longer than a line scanner's default limit, and refuses a cut record.
func TestLoadLargeContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "received.jsonl")
	want := record{MessageID: "<t1.1@probe.test>", Content: bytes.Repeat([]byte("X-Long: \"value\"\r\n"), 10000)}

	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}

	raw = append(raw, '\n')
	if err := os.WriteFile(path, append(raw, raw...), 0o600); err != nil {
		t.Fatal(err)
	}

	if recs, err := load(path, "", true); err != nil || len(recs) != 2 || !bytes.Equal(recs[1].Content, want.Content) {
		t.Fatalf("%d records, %v", len(recs), err)
	}

	if recs, err := load(path, "", false); err != nil || len(recs) != 2 || recs[0].Content != nil {
		t.Fatalf("%d records, %v; content kept", len(recs), err)
	}

	if err := os.WriteFile(path, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := load(path, "", true); err == nil {
		t.Fatal("cut record accepted")
	}
}
