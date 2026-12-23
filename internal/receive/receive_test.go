//go:build unix

package receive

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/cleanup"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "rc")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

func serve(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		fn(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func instance(run string) config.Instance {
	var ic config.Instance

	ic.Hostname, ic.Postmaster, ic.RuntimeDirectory = "mx.example.test", "admin@example.test", run
	ic.MaxConnections, ic.MaxHandshakes = 10, 100
	ic.Listeners = map[string]config.Listener{"mx": {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 25, MaxConnections: 10}}
	ic.Limits = config.SessionLimits{MaxMessageBytes: 1 << 20, MaxAcceptedRecipients: 100, MaxDataLineBytes: 1000, MaxSessionMessages: 10, MaxCommandBufferBytes: 16384, MaxPipelinedCommands: 32}
	ic.Timeouts = config.SessionTimeouts{Command: config.Duration(5 * time.Second), Data: config.Duration(5 * time.Second), Session: config.Duration(time.Minute)}
	ic.InboundDomains = []config.InboundDomain{{Domain: "Example.test", Route: "mailbox"}}
	ic.HandoffTimeout = config.Duration(2 * time.Second)
	ic.CleanupParallel, ic.CleanupWaiting, ic.CleanupWait = 4, 4, config.Duration(time.Second)
	ic.Staging.MaxConcurrent, ic.MaxFinalRecipient = 4, 100
	// cleanup.staging is required; the role prepares its directory.
	ic.Staging.Directory = filepath.Join(run, "staging")
	// The loader defaults the serving users to -1 (the own user); a
	// literal configuration must say so.
	ic.IPC.CleanupUID, ic.IPC.QueueUID = -1, -1

	return ic
}

// pipeline runs queue, cleanup and receive in process and returns the
// SMTP address and the store.
func pipeline(t *testing.T) (string, *filestore.Store) {
	t.Helper()

	addrs, st := pipelineWith(t, nil, nil)

	return addrs["mx"], st
}

// pipelineWith is pipeline with a changed instance and TLS profiles; it
// returns the address of every listener by name.
func pipelineWith(t *testing.T, mutate func(*config.Instance), profiles map[string]config.TLSProfile) (map[string]string, *filestore.Store) {
	t.Helper()

	return pipelineOpts(t, mutate, func(o *RoleOptions) { o.TLS = profiles })
}

// pipelineOpts is pipelineWith with changed receive role options.
func pipelineOpts(t *testing.T, mutate func(*config.Instance), opts func(*RoleOptions)) (map[string]string, *filestore.Store) {
	t.Helper()

	run := filepath.Join(shortDir(t), "run")
	policy := queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour}

	st, err := filestore.Open(filestore.Config{Dir: filepath.Join(filepath.Dir(run), "spool"), Retry: policy})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = st.Close() })

	in, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(run, cleanup.QueueSocket)})
	if err != nil {
		t.Fatal(err)
	}

	de, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(run, "queue-deliver.sock")})
	if err != nil {
		t.Fatal(err)
	}

	svc := service.New(service.Config{Store: st.Contract(), Instance: "mx1", Retry: policy})

	serve(t, func(ctx context.Context) { _ = svc.Run(ctx, in, de) })

	ic := instance(run)
	if mutate != nil {
		mutate(&ic)
	}

	cready := make(chan struct{})

	serve(t, func(ctx context.Context) {
		_ = cleanup.RunRole(ctx, cleanup.RoleOptions{Instance: "mx1", Config: ic, Log: quiet, Ready: func() { close(cready) }})
	})

	<-cready

	return startReceiveAll(t, ic, opts), st
}

// startReceiveAll runs receive and returns each listener's address.
func startReceiveAll(t *testing.T, ic config.Instance, opts func(*RoleOptions)) map[string]string {
	t.Helper()

	addrs := map[string]string{}
	bound := make(chan [2]string, len(ic.Listeners)+2)
	ready := make(chan struct{})

	o := RoleOptions{
		Instance: "mx1", Config: ic, Log: quiet, Ready: func() { close(ready) },
		Listen: func(network, _ string) (net.Listener, error) { return net.Listen(network, "127.0.0.1:0") },
		Bound:  func(name string, a net.Addr) { bound <- [2]string{name, a.String()} },
	}
	if opts != nil {
		opts(&o)
	}

	failed := make(chan error, 1)

	serve(t, func(ctx context.Context) { failed <- RunRole(ctx, o) })

	select {
	case <-ready:
	case err := <-failed:
		t.Fatalf("receive did not start: %v", err)
	}

	services := 0
	if ic.JMAPSubmit.Enabled {
		services++
	}

	if ic.GRPCRelay.Listen != "" {
		services++
	}

	for range len(ic.Listeners) + services {
		b := <-bound
		addrs[b[0]] = b[1]
	}

	return addrs
}

func startReceive(t *testing.T, ic config.Instance) string {
	t.Helper()

	addr := make(chan string, 1)
	ready := make(chan struct{})

	serve(t, func(ctx context.Context) {
		_ = RunRole(ctx, RoleOptions{
			Instance: "mx1", Config: ic, Log: quiet, Ready: func() { close(ready) },
			Listen: func(network, _ string) (net.Listener, error) { return net.Listen(network, "127.0.0.1:0") },
			Bound:  func(_ string, a net.Addr) { addr <- a.String() },
		})
	})

	<-ready

	return <-addr
}

// smtpClient is an independent minimal client: it writes raw lines and
// reads raw replies, so it does not share the server's parser.
type smtpClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dial(t *testing.T, addr string) *smtpClient {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	s := &smtpClient{t: t, c: c, r: bufio.NewReader(c)}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))

	if got := s.reply(); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("greeting %q", got)
	}

	return s
}

// reply returns the last line of a reply, or "" on EOF.
func (s *smtpClient) reply() string {
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return ""
		}

		if len(line) < 4 || line[3] != '-' {
			return strings.TrimRight(line, "\r\n")
		}
	}
}

func (s *smtpClient) cmd(line string) string {
	s.t.Helper()

	if _, err := s.c.Write([]byte(line + "\r\n")); err != nil {
		s.t.Fatal(err)
	}

	return s.reply()
}

func expect(t *testing.T, got, prefix string) {
	t.Helper()

	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("got %q, want %s", got, prefix)
	}
}

const content = "Subject: synthetic\r\n\r\nbody line\r\n..dot line\r\n"

func TestAcceptAndQueue(t *testing.T) {
	addr, st := pipeline(t)
	c := dial(t, addr)

	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@EXAMPLE.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<someone@foreign.example>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<Postmaster>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")

	j, ok := st.Job(queue.QueueID(qid))
	if !ok || len(j.Rcpts) != 2 {
		t.Fatalf("job %+v", j)
	}

	r0, r1 := j.Env.Recipients[0], j.Env.Recipients[1]
	if r0.Effective != "user@EXAMPLE.test" || r0.Route != "mailbox" || r1.Original != "<Postmaster>" || r1.Effective != "admin@example.test" {
		t.Fatalf("recipients %+v", j.Env.Recipients)
	}

	if j.Env.From != "sender@example.org" {
		t.Fatalf("from %q", j.Env.From)
	}

	// Dot transparency was removed and the Received field added.
	want := "Subject: synthetic\r\n\r\nbody line\r\n.dot line\r\n"
	if !strings.HasSuffix(readContent(t, st, qid), want) {
		t.Fatal("stored content differs")
	}

	expect(t, c.cmd("QUIT"), "221")
}

func readContent(t *testing.T, st *filestore.Store, qid string) string {
	t.Helper()

	b := readStored(t, st, qid)
	if !strings.HasPrefix(b, "Received: from client.example.test ([127.0.0.1])\r\n\tby mx.example.test with ESMTP id "+qid) {
		t.Fatalf("trace field: %q", strings.SplitN(b, "\r\n", 2)[0])
	}

	return b
}

// readStored returns the stored content of qid.
func readStored(t *testing.T, st *filestore.Store, qid string) string {
	t.Helper()

	for _, cd := range st.Candidates(10) {
		if string(cd.QID) != qid {
			continue
		}

		l, err := st.Lease(cd)
		if err != nil {
			t.Fatal(err)
		}

		rc, _, _, err := st.OpenContent(queue.Token(l.Token))
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()

		b, _ := io.ReadAll(rc)

		return string(b)
	}

	t.Fatal("no candidate")

	return ""
}

// Invalid framing publishes nothing; the session continues.
func TestMalformedNotQueued(t *testing.T) {
	addr, st := pipeline(t)
	c := dial(t, addr)

	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: x\r\n\r\nbare\nLF\r\n."), "554 5.6.0")

	if len(st.Candidates(10)) != 0 {
		t.Fatal("malformed content queued")
	}

	// The next transaction on the same session and cleanup connection works.
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(content+"."), "250 2.0.0")
}

// fakeCleanup accepts Begin and then behaves as told after the end frame.
func fakeCleanup(t *testing.T, path string, after func(c *ipc.Conn)) {
	t.Helper()

	l, err := ipc.Listen(ipc.ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}

	serve(t, func(ctx context.Context) {
		go func() {
			<-ctx.Done()

			_ = l.Close()
		}()

		for {
			c, _, err := l.Accept()
			if err != nil {
				return
			}

			go func() {
				defer c.Close()

				if _, err := ipc.ServerHandshake(c, time.Now(), time.Second, "mx1", "", cleanupwire.RoleReceive); err != nil {
					return
				}

				m, err := c.ReadMessage()
				if err != nil || m.Op != cleanupwire.OpBegin {
					return
				}

				_ = c.WriteMessage(cleanupwire.OpReady, cleanupwire.Ready{QueueID: "Q1"})
				_ = c.Flush()

				cr := c.Content(cleanupwire.OpEnd)
				if _, err := io.Copy(io.Discard, cr); err != nil {
					return
				}

				after(c)
			}()
		}
	})
}

// Receive answers 250 only for Released and 451 only for Aborted; an
// unknown outcome closes the connection without a reply (design r2 §2).
func TestOutcomeTable(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(c *ipc.Conn)
		want  string
	}{
		{"released", func(c *ipc.Conn) {
			_ = c.WriteMessage(cleanupwire.OpReleased, cleanupwire.Released{QueueID: "Q1"})
			_ = c.Flush()
		}, "250 2.0.0 Queued as Q1"},
		{"aborted", func(c *ipc.Conn) {
			_ = c.WriteMessage(cleanupwire.OpAborted, nil)
			_ = c.Flush()
		}, "451 4.3.0"},
		{"connection lost", func(*ipc.Conn) {}, ""},
		{"unexpected error", func(c *ipc.Conn) {
			_ = c.WriteMessage(cleanupwire.OpError, cleanupwire.Error{Code: cleanupwire.CodeUnavailable})
			_ = c.Flush()
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := filepath.Join(shortDir(t), "run")
			fakeCleanup(t, filepath.Join(run, CleanupSocket), tc.after)

			c := dial(t, startReceive(t, instance(run)))

			expect(t, c.cmd("EHLO client.example.test"), "250 ")
			expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
			expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
			expect(t, c.cmd("DATA"), "354")

			got := c.cmd(content + ".")
			if tc.want == "" {
				if got != "" {
					t.Fatalf("reply without a known outcome: %q", got)
				}

				return
			}

			expect(t, got, tc.want)
		})
	}
}

// Cleanup unreachable at DATA: 451 before 354, nothing sent.
func TestCleanupGoneBeforeData(t *testing.T) {
	run := filepath.Join(shortDir(t), "run")
	ic := instance(run)

	l, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(run, CleanupSocket)})
	if err != nil {
		t.Fatal(err)
	}

	// Answer the readiness probe, then go away.
	go func() {
		c, _, err := l.Accept()
		if err == nil {
			_, _ = ipc.ServerHandshake(c, time.Now(), time.Second, "mx1", "", cleanupwire.RoleReceive)
			_ = c.Close()
		}

		_ = l.Close()
	}()

	c := dial(t, startReceive(t, ic))

	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "451 4.3.0")
}

func TestRoleRefusals(t *testing.T) {
	ic := instance("")

	if err := RunRole(context.Background(), RoleOptions{Config: ic, Log: quiet}); err == nil {
		t.Fatal("started without a runtime directory")
	}
}

// A connection over the listener limit gets 421 before any session.
func TestConnectionLimit(t *testing.T) {
	run := filepath.Join(shortDir(t), "run")
	fakeCleanup(t, filepath.Join(run, CleanupSocket), func(*ipc.Conn) {})

	ic := instance(run)
	ic.Listeners = map[string]config.Listener{"mx": {Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 25, MaxConnections: 1}}
	addr := startReceive(t, ic)

	_ = dial(t, addr)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	line, _ := bufio.NewReader(c).ReadString('\n')
	expect(t, line, "421 4.3.2")
}

// smtpd.timeouts.data bounds each read, not the transfer: the deadline
// receive gives cleanup reaches past the session end, so a slow but
// valid DATA phase is not cut off.
func TestBeginDeadlineCoversSession(t *testing.T) {
	run := filepath.Join(shortDir(t), "run")
	ic := instance(run)

	l, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(run, CleanupSocket)})
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan time.Time, 1)

	serve(t, func(ctx context.Context) {
		context.AfterFunc(ctx, func() { _ = l.Close() })

		for {
			c, _, err := l.Accept()
			if err != nil {
				return
			}

			go func() {
				defer c.Close()

				if _, err := ipc.ServerHandshake(c, time.Now(), time.Second, "mx1", "", cleanupwire.RoleReceive); err != nil {
					return
				}

				m, err := c.ReadMessage()
				if err != nil || m.Op != cleanupwire.OpBegin {
					return
				}

				var b cleanupwire.Begin
				if ipc.DecodeBody(m, &b) == nil {
					got <- b.Deadline
				}

				_ = c.WriteMessage(cleanupwire.OpError, cleanupwire.Error{Code: cleanupwire.CodeBusy})
				_ = c.Flush()
			}()
		}
	})

	t0 := time.Now()
	c := dial(t, startReceive(t, ic))

	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "451 4.3.0") // saturation is not storage

	d := <-got
	if min := t0.Add(ic.Timeouts.Session.Std() + ic.HandoffTimeout.Std()); d.Before(min) {
		t.Fatalf("begin deadline %v before the session end plus handoff", d.Sub(t0))
	}
}

// TestBothWildcards: 0.0.0.0 and :: serve one port together, each its own family.
func TestBothWildcards(t *testing.T) {
	a, err := net.Listen(listenNetwork("0.0.0.0"), "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = a.Close() }()

	b, err := net.Listen(listenNetwork("::"), net.JoinHostPort("::", strconv.Itoa(a.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}

	_ = b.Close()
}
