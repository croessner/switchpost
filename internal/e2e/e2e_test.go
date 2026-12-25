//go:build e2e && unix

// Package e2e runs the four role programs as separate processes on one
// synthetic configuration, with an independent SMTP client and independent
// SMTP and LMTP peers that do not use the smtp package (M1.3 acceptance,
// design WP-I).
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/failpoint"
)

var roles = []string{"queue", "cleanup", "deliver", "receive"}

// binaries builds the role programs once per test run.
var (
	buildOnce sync.Once
	binDir    string
	buildErr  error
)

func build(t *testing.T) string {
	t.Helper()

	buildOnce.Do(func() {
		binDir, buildErr = os.MkdirTemp("", "sp-e2e-bin")
		if buildErr != nil {
			return
		}

		// The load measurement builds as production does: no failpoints.
		tags := "failpoints"
		if loadOut() != "" {
			tags = ""
		}

		// switchpost-lua and switchpost-mcp are no roles: receive starts the one
		// next to itself, a test the other.
		for _, r := range append(slices.Clone(roles), "lua", "mcp") {
			out, err := exec.Command("go", "build", "-tags", tags, "-o", filepath.Join(binDir, "switchpost-"+r), "github.com/croessner/switchpost/cmd/switchpost-"+r).CombinedOutput()
			if err != nil {
				buildErr = fmt.Errorf("build %s: %w: %s", r, err, out)

				return
			}
		}
	})

	if buildErr != nil {
		t.Fatal(buildErr)
	}

	return binDir
}

// handedOut holds the ports freePort returned: the kernel may hand a
// closed port out again, and two listeners of one configuration must
// never share one (h39 TestAuthOutage).
var handedOut = struct {
	sync.Mutex
	ports map[int]bool
}{ports: map[int]bool{}}

func freePort(t *testing.T) int {
	t.Helper()

	handedOut.Lock()
	defer handedOut.Unlock()

	// Below the range the kernel takes for port 0 and for outgoing connections, one
	// of which could else hold the port when the role binds it.
	for range 100 {
		port := 15000 + rand.IntN(17000)
		if handedOut.ports[port] {
			continue
		}

		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}

		_ = l.Close()
		handedOut.ports[port] = true

		return port
	}

	t.Fatal("no fresh port")

	return 0
}

// env is one running system.
type env struct {
	t      *testing.T
	dir    string
	config string
	smtp   string // receive's address
	lmtp   *peer
	relay  *peer
	mx     *peer
	down   string // a next hop nobody listens on until a test starts a peer there
	procs  map[string]*exec.Cmd
	fail   map[string]string // role -> failpoint for its next start
	logs   map[string]*os.File

	// The evidence of a run (M1 exit evidence): the independent SMTP and
	// LMTP dialogues and the restart ledger, in order, without content.
	noteMu  sync.Mutex
	clients atomic.Int32
	notes   []string

	// store is the queue store under test (SWITCHPOST_E2E_STORE).
	store storeUnderTest
	// alt maps a process name to another configuration file.
	alt map[string]string
	// nofile maps a process name to the open file limit it starts with.
	nofile map[string]int
}

// note appends a line to the run's evidence.
func (e *env) note(who, line string) {
	e.noteMu.Lock()
	defer e.noteMu.Unlock()

	e.notes = append(e.notes, fmt.Sprintf("%s %-8s %s", time.Now().UTC().Format("15:04:05.000"), who, line))
}

// keepEvidence copies the dialogues, the restart ledger and the role logs
// to $SWITCHPOST_E2E_EVIDENCE/<test> when that variable is set.
func (e *env) keepEvidence() {
	root := os.Getenv("SWITCHPOST_E2E_EVIDENCE")
	if root == "" {
		return
	}

	dst := filepath.Join(root, strings.NewReplacer("/", "_", " ", "_").Replace(e.t.Name()))
	if _, err := os.Stat(dst); err == nil {
		dst += "-" + filepath.Base(e.dir) // the test's second system
	}

	if err := os.MkdirAll(dst, 0o700); err != nil {
		e.t.Errorf("evidence: %v", err)

		return
	}

	e.noteMu.Lock()
	text := strings.Join(e.notes, "\n") + "\n"
	e.noteMu.Unlock()

	_ = os.WriteFile(filepath.Join(dst, "dialogues-and-ledger.txt"), []byte(text), 0o600)

	for _, r := range roles {
		if b, err := os.ReadFile(filepath.Join(e.dir, r+".log")); err == nil {
			_ = os.WriteFile(filepath.Join(dst, r+".log"), b, 0o600)
		}
	}
}

const configTemplate = `core.postmaster: "postmaster@example.test"
logging.format: json
%[7]s
routing.routes:
  mailbox:
    routing.transport: lmtp
    smtp.next_hop: "unix:%[1]s/lmtp.sock"
    smtp.final_delivery: true
  relay:
    routing.transport: smtp
    smtp.next_hop: "%[2]s"
  mx:
    routing.transport: smtp
    smtp.next_hop: "%[4]s"
  down:
    routing.transport: smtp
    smtp.next_hop: "127.0.0.1:%[8]d"

core.instances:
  mx1:
    core.hostname: "mx.example.test"
    core.runtime_directory: "%[1]s/run"
    smtpd.max_connections: 40
    smtpd.listeners:
      test:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: %[3]d
    smtpd.limits:
      smtpd.max_message_bytes: 65536
      smtpd.max_accepted_recipients: 5
    # The load and crash tests reconnect and submit thousands of
    # recipients from the loopback client within a minute; the admission
    # limits have tests of their own.
    smtpd.admission:
      smtpd.max_connection_starts: 100000
      smtpd.rcpt_exempt_client_ip_in: ["127.0.0.1/32"]
    smtpd.inbound_domains:
      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox
      - smtpd.domain: "relay.example.test"
        smtpd.route_ref: relay
      - smtpd.domain: "example.net"
        smtpd.route_ref: mx
      - smtpd.domain: "example.org"
        smtpd.route_ref: relay
      - smtpd.domain: "down.example.test"
        smtpd.route_ref: down
    cleanup.staging:
      cleanup.directory: "%[1]s/staging"
    queue.store:
%[6]s    queue.retry:
      queue.initial_interval: "%[5]s"
    prometheus.textfile: "%[1]s/metrics/queue.prom"
    smtp.ehlo_name: "mx.example.test"
    smtp.max_parallel: 4
    smtp.target_outage:
      smtp.pause: "15s"
`

// mustReplace replaces the one anchor in a configuration; a missing
// anchor stops the test at its cause.
func mustReplace(cfg, anchor, with string) string {
	if !strings.Contains(cfg, anchor) {
		panic("configuration anchor missing: " + anchor)
	}

	return strings.Replace(cfg, anchor, with, 1)
}

func start(t *testing.T) *env {
	t.Helper()

	return startWith(t, "1m")
}

// startWith starts a system whose first retry comes after interval.
func startWith(t *testing.T, interval string) *env {
	t.Helper()

	return startConfig(t, interval, nil)
}

// startConfig is startWith with an edit of the generated configuration;
// edit receives the run directory.
func startConfig(t *testing.T, interval string, edit func(cfg, dir string) string) *env {
	t.Helper()

	// SWITCHPOST_E2E_ROLES names another build's programs
	// (contrib/skew-qual).
	bin := os.Getenv("SWITCHPOST_E2E_ROLES")
	if bin == "" {
		bin = build(t)
	}

	dir, err := os.MkdirTemp("/tmp", "spe")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	e := &env{t: t, dir: dir, procs: map[string]*exec.Cmd{}, logs: map[string]*os.File{}, fail: map[string]string{}, store: newStore(t, dir)}
	// Registered first, so it runs last: after every role has stopped.
	t.Cleanup(e.keepEvidence)

	e.lmtp = &peer{lmtp: true, note: func(l string) { e.note("lmtp", l) }}
	e.lmtp.listen(t, "unix", filepath.Join(dir, "lmtp.sock"))
	e.relay = &peer{note: func(l string) { e.note("relay", l) }}
	relayAddr := e.relay.listen(t, "tcp", "127.0.0.1:0")
	e.mx = &peer{note: func(l string) { e.note("mx", l) }}
	mxAddr := e.mx.listen(t, "tcp", "127.0.0.1:0")

	if err := os.Mkdir(filepath.Join(dir, "metrics"), 0o700); err != nil {
		t.Fatal(err)
	}

	port := freePort(t)
	e.smtp = fmt.Sprintf("127.0.0.1:%d", port)
	downPort := freePort(t)
	e.down = fmt.Sprintf("127.0.0.1:%d", downPort)
	e.config = filepath.Join(dir, "switchpost.yaml")

	cfg := fmt.Sprintf(configTemplate, dir, relayAddr, port, mxAddr, interval, e.store.block, e.store.profiles, downPort)
	if edit != nil {
		cfg = edit(cfg, dir)
	}

	if err := os.WriteFile(e.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, r := range roles {
		e.run(bin, r)
	}

	t.Cleanup(e.stopAll)

	// Ready when receive accepts connections.
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", e.smtp, time.Second)
		if err == nil {
			_ = c.Close()

			break
		}

		if time.Now().After(deadline) {
			e.dumpLogs()
			t.Fatal("receive did not come up")
		}

		time.Sleep(100 * time.Millisecond)
	}

	return e
}

func (e *env) restart(role string) {
	e.t.Helper()

	e.run(build(e.t), role)
}

// arm restarts role so that it kills itself at point.
func (e *env) arm(role, point string) {
	e.t.Helper()

	e.kill(role)
	e.fail[role] = point
	e.restart(role)
}

// exited waits until role has died on its own.
func (e *env) exited(role string) {
	e.t.Helper()

	cmd := e.procs[role]
	done := make(chan struct{})

	go func() { _ = cmd.Wait(); close(done) }()

	select {
	case <-done:
		delete(e.procs, role)
		e.note("ledger", role+" died at its failpoint")
	case <-time.After(15 * time.Second):
		e.t.Fatalf("%s did not reach its failpoint", role)
	}
}

// kill ends a role without any cleanup.
func (e *env) kill(role string) {
	e.t.Helper()

	cmd := e.procs[role]
	delete(e.procs, role)
	e.note("ledger", "kill "+role)

	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

func (e *env) run(bin, role string) {
	e.t.Helper()

	log, err := os.OpenFile(filepath.Join(e.dir, role+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		e.t.Fatal(err)
	}

	// A second process of a role is named with a digit, as "deliver2".
	config := e.config
	if c, ok := e.alt[role]; ok {
		config = c
	}

	cmd := exec.Command(filepath.Join(bin, "switchpost-"+strings.TrimRight(role, "0123456789")), "--config", config, "--instance", "mx1")
	if n := e.nofile[role]; n > 0 {
		// The shell lowers the limit and becomes the role.
		cmd = exec.Command("/bin/sh", append([]string{"-c", fmt.Sprintf(`ulimit -n %d && exec "$0" "$@"`, n)}, cmd.Args...)...)
	}

	cmd.Stdout, cmd.Stderr = log, log
	cmd.Env = os.Environ()

	what := "start " + role
	if point := e.fail[role]; point != "" {
		cmd.Env = append(cmd.Env, failpoint.Env+"="+point)
		what += " armed at " + point

		delete(e.fail, role)
	}

	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}

	e.note("ledger", what)

	e.procs[role], e.logs[role] = cmd, log

	// The queue recovers before the others connect; receive waits for
	// cleanup on its own.
	if role == "queue" {
		e.waitSocket("queue-deliver.sock")
	}
}

func (e *env) waitSocket(name string) {
	e.t.Helper()

	path := filepath.Join(e.dir, "run", name)

	for range 200 {
		// A socket file can be stale after a crash: wait until it accepts.
		if c, err := net.Dial("unix", path); err == nil {
			_ = c.Close()

			return
		}

		time.Sleep(50 * time.Millisecond)
	}

	e.dumpLogs()
	e.t.Fatalf("socket %s missing", name)
}

// stop sends SIGTERM and returns the exit error and the time it took.
func (e *env) stop(role string) (time.Duration, error) {
	cmd := e.procs[role]
	if cmd == nil {
		return 0, nil
	}

	delete(e.procs, role)
	e.note("ledger", "stop "+role)

	t0 := time.Now()
	_ = cmd.Process.Signal(syscall.SIGTERM)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		return time.Since(t0), err
	case <-time.After(45 * time.Second):
		_ = cmd.Process.Kill()

		return time.Since(t0), errors.New("did not stop within 45s")
	}
}

// stopAll stops the roles in the documented order: receive, cleanup,
// deliver, queue.
func (e *env) stopAll() {
	for _, r := range []string{"receive", "cleanup", "deliver2", "deliver", "queue2", "queue"} {
		_, _ = e.stop(r)
	}

	for r := range e.procs {
		_, _ = e.stop(r)
	}

	for _, l := range e.logs {
		_ = l.Close()
	}
}

func (e *env) dumpLogs() {
	for _, r := range roles {
		b, _ := os.ReadFile(filepath.Join(e.dir, r+".log"))
		e.t.Logf("%s log:\n%s", r, b)
	}
}

// client is an independent SMTP client over a raw socket.
type client struct {
	t    *testing.T
	c    net.Conn
	r    *bufio.Reader
	note func(string)
}

// record notes a dialogue line; content is recorded by its size only.
func record(note func(string), dir, line string) {
	if note == nil {
		return
	}

	if strings.Contains(line, "\n") || len(line) > 200 {
		line = fmt.Sprintf("<content, %d octets>", len(line))
	}

	note(dir + " " + line)
}

// dialWhenReady waits until a restarted cleanup accepts, then dials.
func (e *env) dialWhenReady() *client {
	e.t.Helper()

	e.waitSocket("cleanup.sock")

	// A receive started at the same time may not listen yet.
	for range 100 {
		c, err := net.Dial("tcp", e.smtp)
		if err == nil {
			_ = c.Close()

			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	return e.dial()
}

func (e *env) dial() *client {
	e.t.Helper()

	c, err := net.Dial("tcp", e.smtp)
	if err != nil {
		e.t.Fatal(err)
	}

	e.t.Cleanup(func() { _ = c.Close() })

	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	n := e.clients.Add(1)
	cl := &client{t: e.t, c: c, r: bufio.NewReader(c), note: func(l string) { e.note(fmt.Sprintf("client%d", n), l) }}
	expect(e.t, cl.reply(), "220 ")
	expect(e.t, cl.cmd("EHLO client.example.test"), "250 ")

	return cl
}

func (c *client) reply() string {
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return ""
		}

		record(c.note, "S:", strings.TrimRight(line, "\r\n"))

		if len(line) < 4 || line[3] != '-' {
			return strings.TrimRight(line, "\r\n")
		}
	}
}

func (c *client) cmd(line string) string {
	c.t.Helper()

	c.write(line)

	return c.reply()
}

// write sends a line without waiting for a reply.
func (c *client) write(line string) {
	c.t.Helper()

	record(c.note, "C:", line)

	if _, err := c.c.Write([]byte(line + "\r\n")); err != nil {
		c.t.Fatal(err)
	}
}

func expect(t *testing.T, got, prefix string) {
	t.Helper()

	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("got %q, want %s", got, prefix)
	}
}

// peer is an independent SMTP or LMTP sink that records each message.
type peer struct {
	lmtp bool

	mu       sync.Mutex
	messages []delivery
	// hold, when set, delays the replies after the terminator until it is
	// closed: the peer has the message but the sender does not know.
	hold chan struct{}
	// stall, when set, stops reading after the 354 reply until it is
	// closed: the sender is blocked mid-content.
	stall chan struct{}
	// before354, when set, delays the 354 reply to DATA until it is
	// closed: the sender waits before any content, so no risk marker is
	// recorded yet.
	before354 chan struct{}
	// refuse maps a recipient address to the reply after the content (LMTP)
	// instead of 250; unset recipients are accepted.
	refuse map[string]string
	// rcpt, when set, gives the reply to RCPT for an address.
	rcpt func(addr string) string
	// limits, when set before the first session, is advertised as the
	// LIMITS keyword's parameters (RFC 9422), for example "RCPTMAX=1".
	limits string
	// note, when set, records the dialogue (content by size only).
	note func(string)
	// keep, when set before the first session, reduces the content the peer
	// remembers: a long run must not hold every message.
	keep func(string) string
}

type delivery struct {
	from string
	to   []string
	data string
	at   time.Time // when the content was complete
}

func (p *peer) listen(t *testing.T, network, addr string) string {
	t.Helper()

	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	t.Cleanup(func() { cancel(); _ = l.Close() })

	go func() {
		for ctx.Err() == nil {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go p.session(c)
		}
	}()

	return l.Addr().String()
}

func (p *peer) session(c net.Conn) {
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	r := bufio.NewReader(c)
	w := func(s string) {
		record(p.note, "S:", s)

		_, _ = c.Write([]byte(s + "\r\n"))
	}

	w("220 peer.example.test ready")

	var d delivery

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}

		raw := strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(raw)
		record(p.note, "C:", raw)

		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "LHLO"):
			w("250-peer.example.test")
			w("250-8BITMIME")
			w("250-ENHANCEDSTATUSCODES")

			if p.limits != "" {
				w("250-LIMITS " + p.limits)
			}

			w("250 PIPELINING")
		case strings.HasPrefix(up, "MAIL FROM:"):
			d = delivery{from: strings.Trim(strings.Fields(raw[10:])[0], "<>")}

			w("250 2.1.0 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			w(p.rcptReply(&d, strings.Trim(strings.Fields(raw[8:])[0], "<>")))
		case up == "DATA":
			p.pause(&p.before354)

			w("354 go")

			p.pause(&p.stall)

			var b strings.Builder

			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}

				if l == ".\r\n" {
					break
				}

				b.WriteString(strings.TrimPrefix(l, "."))
			}

			d.data = b.String()
			d.at = time.Now()
			record(p.note, "C:", fmt.Sprintf("<content, %d octets>", len(d.data)))

			if p.keep != nil {
				d.data = p.keep(d.data)
			}

			p.mu.Lock()
			p.messages = append(p.messages, d)
			p.mu.Unlock()

			n := 1
			if p.lmtp {
				n = len(d.to)
			}

			p.pause(&p.hold)

			for i := range n {
				w(p.final(d.to[min(i, len(d.to)-1)]))
			}
		case up == "QUIT":
			w("221 bye")

			return
		default:
			w("500 5.5.2 unknown")
		}
	}
}

// pause waits until the channel *ch holds, if set, is closed.
func (p *peer) pause(ch *chan struct{}) {
	p.mu.Lock()
	c := *ch
	p.mu.Unlock()

	if c != nil {
		<-c
	}
}

// rcptReply answers RCPT and records an accepted recipient.
func (p *peer) rcptReply(d *delivery, addr string) string {
	p.mu.Lock()
	rcpt := p.rcpt
	p.mu.Unlock()

	if rcpt != nil {
		if rp := rcpt(addr); !strings.HasPrefix(rp, "250") {
			return rp
		}
	}

	d.to = append(d.to, addr)

	return "250 2.1.5 ok"
}

// final is the reply after the content for one recipient.
func (p *peer) final(rcpt string) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	if rp, ok := p.refuse[rcpt]; ok && p.lmtp {
		return rp
	}

	return "250 2.0.0 stored"
}

func (p *peer) wait(t *testing.T, n int) []delivery {
	t.Helper()

	for range 300 {
		p.mu.Lock()
		got := append([]delivery(nil), p.messages...)
		p.mu.Unlock()

		if len(got) >= n {
			return got
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatalf("peer received fewer than %d messages", n)

	return nil
}

func (p *peer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.messages)
}

// body strips the Received field cleanup adds.
func body(t *testing.T, data string) string {
	t.Helper()

	if !strings.HasPrefix(data, "Received: from client.example.test ([127.0.0.1])\r\n\tby mx.example.test with ESMTP id ") {
		t.Fatalf("trace field missing: %q", strings.SplitN(data, "\r\n", 2)[0])
	}

	i := strings.Index(data, "\r\n\t")
	for strings.HasPrefix(data[i:], "\r\n\t") {
		j := strings.Index(data[i+3:], "\r\n")
		i += 3 + j
	}

	return data[i+2:]
}

func send(t *testing.T, c *client, from string, rcpts []string, content string) string {
	t.Helper()

	expect(t, c.cmd("MAIL FROM:<"+from+">"), "250 ")

	for _, r := range rcpts {
		expect(t, c.cmd("RCPT TO:<"+r+">"), "250 ")
	}

	expect(t, c.cmd("DATA"), "354")

	return c.cmd(content + ".")
}

const message = "Subject: e2e\r\nFrom: sender@example.org\r\n\r\nsynthetic line\r\n..leading dot\r\n"

// TestMailPath delivers to the LMTP mailbox route and the SMTP relay route
// and checks every refusal on the way. It runs as one system to keep the
// run short.
func TestMailPath(t *testing.T) {
	e := start(t)
	c := e.dial()

	// Mailbox route over LMTP; the content arrives byte for byte.
	expect(t, send(t, c, "sender@example.org", []string{"User@Example.test", "postmaster@EXAMPLE.TEST"}, message), "250 2.0.0 Queued as ")

	got := e.lmtp.wait(t, 1)
	if want := strings.Replace(message, "..leading", ".leading", 1); body(t, got[0].data) != want {
		t.Fatalf("mailbox content %q", got[0].data)
	}

	if len(got[0].to) != 2 || got[0].to[0] != "User@Example.test" || got[0].to[1] != "postmaster@EXAMPLE.TEST" {
		t.Fatalf("mailbox recipients %v", got[0].to)
	}

	// Bare Postmaster resolves to core.postmaster; a null reverse-path.
	expect(t, send(t, c, "", []string{"Postmaster"}, message), "250 2.0.0")

	got = e.lmtp.wait(t, 2)
	if got[1].from != "" || len(got[1].to) != 1 || got[1].to[0] != "postmaster@example.test" {
		t.Fatalf("postmaster delivery %+v", got[1])
	}

	// Relay route over SMTP.
	expect(t, send(t, c, "sender@example.org", []string{"far@relay.example.test"}, message), "250 2.0.0")

	if r := e.relay.wait(t, 1); len(r[0].to) != 1 || r[0].to[0] != "far@relay.example.test" {
		t.Fatalf("relay delivery %+v", r[0])
	}

	// Refusals: no job and no extra delivery.
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<postmaster@foreign.example>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "550 5.7.1")
	expect(t, c.cmd("DATA"), "503")
	expect(t, c.cmd("RSET"), "250")

	expect(t, c.cmd("MAIL FROM:<a@example.org> SIZE=70000"), "552 5.3.4")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: x\r\n\r\nbare\nLF\r\n."), "554 5.6.0")

	// Smuggling attempt: a bare-LF dot is not a terminator.
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: y\r\n\r\nx\n.\nMAIL FROM:<evil@example.org>\r\n."), "554 5.6.0")

	expect(t, c.cmd("QUIT"), "221")

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 2 {
		t.Fatalf("mailbox deliveries %d, want 2", n)
	}

	if n := e.relay.count(); n != 1 {
		t.Fatalf("relay deliveries %d, want 1", n)
	}
}

// spoolOwnerOnly fails on the spool root or any entry below it that grants group
// or other access.
func spoolOwnerOnly(t *testing.T, root string) {
	t.Helper()

	n := 0

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: mode %v", p, fi.Mode())
		}

		n++

		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("spool walk: %v, %d entries", err, n)
	}
}

// Each role stops on SIGTERM within the budget; a second queue on the
// same store refuses to start; sockets are not world-accessible.
func TestOperations(t *testing.T) {
	e := start(t)

	for _, name := range []string{"cleanup.sock", "queue-ingest.sock", "queue-deliver.sock"} {
		fi, err := os.Lstat(filepath.Join(e.dir, "run", name))
		if err != nil || fi.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s: %v %v", name, err, fi.Mode())
		}
	}

	// Exit evidence: no role but the queue can open the spool. The other
	// roles cannot import the store (tools/importcheck) and run as other
	// users; every file and directory the queue creates in the spool is
	// owner-only.
	send(t, e.dial(), "a@example.org", []string{"ops@example.test"}, message)
	e.lmtp.wait(t, 1)

	if e.store.pg == nil {
		// File store only: the database's files belong to its server.
		spoolOwnerOnly(t, filepath.Join(e.dir, "spool"))
	}

	second := exec.Command(filepath.Join(build(t), "switchpost-queue"), "--config", e.config, "--instance", "mx1")
	if out, err := second.CombinedOutput(); err == nil {
		t.Fatalf("second queue started: %s", out)
	}

	for _, r := range []string{"receive", "cleanup", "deliver", "queue"} {
		took, err := e.stop(r)
		if err != nil || took > 35*time.Second {
			e.dumpLogs()
			t.Fatalf("%s stop: %v after %v", r, err, took)
		}
	}
}

// A deliver process killed after the terminator, while the peer still
// withholds its reply, does not lead to a second delivery when deliver
// comes back: the recipient carries the handoff risk and is never
// replayed at once (POLICY: never blindly replay a possible handoff).
// Long lines and the line limit are refused without delivery.
func TestNoBlindReplay(t *testing.T) {
	e := start(t)
	release := make(chan struct{})

	e.relay.mu.Lock()
	e.relay.hold = release
	e.relay.mu.Unlock()

	c := e.dial()
	expect(t, send(t, c, "sender@example.org", []string{"far@relay.example.test"}, message), "250 2.0.0")

	e.relay.wait(t, 1) // the peer has the content and the terminator

	e.kill("deliver")
	close(release)
	e.restart("deliver")

	time.Sleep(5 * time.Second)

	if n := e.relay.count(); n != 1 {
		t.Fatalf("relay deliveries after restart: %d", n)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: long\r\n\r\n"+strings.Repeat("x", 1200)+"\r\n."), "554 5.6.0")

	time.Sleep(time.Second)

	if n := e.lmtp.count(); n != 0 {
		t.Fatalf("over-long line delivered: %d", n)
	}
}

// Session limits and peer replies end to end: the recipient limit, an
// over-long command line, oversize content without SIZE, the CRLF.LF
// smuggling form, dot-stuffing on the relay route and mixed LMTP replies
// without a blind retry.
func TestLimitsAndPeers(t *testing.T) {
	e := start(t)
	c := e.dial()

	sessionLimits(t, c)

	// Relay route: the peer receives the content unstuffed, byte for byte.
	stuffed := "Subject: dots\r\n\r\n..one\r\n...two\r\nend\r\n"
	expect(t, send(t, c, "a@example.org", []string{"far@relay.example.test"}, stuffed), "250 2.0.0")

	got := e.relay.wait(t, 1)
	if want := "Subject: dots\r\n\r\n.one\r\n..two\r\nend\r\n"; body(t, got[0].data) != want {
		t.Fatalf("relay content %q", got[0].data)
	}

	// Mixed LMTP replies: one stored, one refused, one deferred; nothing
	// is delivered twice.
	e.lmtp.mu.Lock()
	e.lmtp.refuse = map[string]string{"gone@example.test": "550 5.1.1 no such user", "later@example.test": "451 4.2.0 try later"}
	e.lmtp.mu.Unlock()

	expect(t, send(t, c, "a@example.org", []string{"ok@example.test", "gone@example.test", "later@example.test"}, message), "250 2.0.0")
	e.lmtp.wait(t, 1)

	time.Sleep(3 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("lmtp deliveries %d, want 1", n)
	}
}

func sessionLimits(t *testing.T, c *client) {
	t.Helper()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	for i := range 5 {
		expect(t, c.cmd(fmt.Sprintf("RCPT TO:<u%d@example.test>", i)), "250 ")
	}

	expect(t, c.cmd("RCPT TO:<u5@example.test>"), "452 4.5.3")
	expect(t, c.cmd("RSET"), "250 ")

	expect(t, c.cmd("NOOP "+strings.Repeat("x", 600)), "500 ")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<big@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	big := "Subject: big\r\n\r\n" + strings.Repeat(strings.Repeat("y", 70)+"\r\n", 1000)
	expect(t, c.cmd(big+"."), "552 ")

	// RFC 5321 §6.3: 101 Received fields are refused at the end of DATA,
	// after 354, and nothing is queued (the cleanup tests pass 100).
	hops := func(n int) string {
		return strings.Repeat("Received: from a\r\n\tby b; Mon, 21 Dec 2026 10:00:00 +0000\r\n", n) + "Subject: hops\r\n\r\nx\r\n"
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<hops@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(hops(101)+"."), "554 5.4.6")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<smuggle@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	c.write("Subject: s\r\n\r\nx\r\n.\nMAIL FROM:<evil@example.org>\r\n") // still content
	expect(t, c.cmd("."), "554 5.6.0")
}

// receivedID returns the id clause of the first Received field.
func receivedID(t *testing.T, data string) string {
	t.Helper()

	i := strings.Index(data, " id ")
	if i < 0 {
		t.Fatalf("no Received id in %q", data[:min(len(data), 200)])
	}

	rest := data[i+4:]

	return rest[:strings.IndexAny(rest, " ;\r")]
}

// eof asserts that the server closes the connection without a reply
// within d: an unknown outcome is never answered.
func (c *client) eof(d time.Duration) {
	c.t.Helper()

	_ = c.c.SetReadDeadline(time.Now().Add(d))

	line, err := c.r.ReadString('\n')
	if !errors.Is(err, io.EOF) {
		c.t.Fatalf("want a close without reply, got %q, %v", line, err)
	}

	record(c.note, "S:", "<closed without reply>")
}

// sendNoReply sends a message and asserts the close without a reply.
func sendNoReply(t *testing.T, c *client, rcpts []string, wait time.Duration) {
	t.Helper()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	for _, r := range rcpts {
		expect(t, c.cmd("RCPT TO:<"+r+">"), "250 ")
	}

	expect(t, c.cmd("DATA"), "354")
	c.write(message + ".")
	c.eof(wait)
}

// spool lists the queue's content: published content and, with a ".part"
// suffix, prepared acceptances.
func (e *env) spool() []string {
	e.t.Helper()

	if e.store.pg != nil {
		return e.store.content(e.t)
	}

	entries, err := os.ReadDir(filepath.Join(e.dir, "spool", "content"))
	if err != nil {
		e.t.Fatal(err)
	}

	var out []string
	for _, x := range entries {
		out = append(out, x.Name())
	}

	return out
}

// eventually waits until cond holds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()

	for range 200 {
		if cond() {
			return
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatalf("%s did not happen", what)
}

// sendAsync submits a message from another goroutine. A failed helper
// there ends only that goroutine, so the channel is closed without a value
// and result stops the test in its own goroutine.
func sendAsync(t *testing.T, e *env, rcpt []string) <-chan string {
	t.Helper()

	got := make(chan string, 1)

	go func() {
		defer close(got)

		got <- send(t, e.dialWhenReady(), "a@example.org", rcpt, message)
	}()

	return got
}

// result waits for a sendAsync reply.
func result(t *testing.T, got <-chan string) string {
	t.Helper()

	reply, ok := <-got
	if !ok {
		t.FailNow()
	}

	return reply
}

// queuedID returns the queue ID of a 250 reply.
func queuedID(t *testing.T, reply string) string {
	t.Helper()

	expect(t, reply, "250 2.0.0 Queued as ")

	return strings.TrimPrefix(reply, "250 2.0.0 Queued as ")
}

// M1.4: crashes at the publication boundary, cancellation and the
// resolution of a commit whose reply was lost. Each case asserts the
// client's reply (or a close without one), the queue's spool and how
// often the peer receives the message.
func TestPublicationCrashes(t *testing.T) {
	rcpt := []string{"crash@example.test"}

	for _, tc := range []struct {
		name string
		run  func(*testing.T, []string)
	}{
		{"cleanup dies before publication", crashCleanupDiesBeforePublication},
		{"cleanup dies after publication", crashCleanupDiesAfterPublication},
		{"queue dies after its commit", crashQueueDiesAfterItsCommit},
		{"queue stays down after its commit", crashQueueStaysDownAfterItsCommit},
		{"queue dies before its release record", crashQueueDiesBeforeItsReleaseRecord},
		{"client cancels during content", crashClientCancelsDuringContent},
		{"queue dies during content", crashQueueDiesDuringContent},
		{"queue dies after a delivery", crashQueueDiesAfterADelivery},
		{"receive dies during content", crashReceiveDiesDuringContent},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, rcpt) })
	}
}

func crashCleanupDiesBeforePublication(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	e.arm("cleanup", failpoint.CleanupBeforePublish)

	sendNoReply(t, e.dialWhenReady(), rcpt, 10*time.Second)
	e.exited("cleanup")

	// Nothing is published: no content file, only the prepared part,
	// and no delivery.
	for _, f := range e.spool() {
		if !strings.HasSuffix(f, ".part") {
			t.Fatalf("published content %s", f)
		}
	}

	e.restart("cleanup")

	id := queuedID(t, send(t, e.dialWhenReady(), "a@example.org", rcpt, message))
	got := e.lmtp.wait(t, 1)

	if receivedID(t, got[0].data) != id {
		t.Fatal("the crashed submission was delivered")
	}

	checkAccounting(t, e)
}

func crashCleanupDiesAfterPublication(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	e.arm("cleanup", failpoint.CleanupAfterRelease)

	sendNoReply(t, e.dialWhenReady(), rcpt, 10*time.Second)
	e.exited("cleanup")
	e.restart("cleanup")

	// The publication stands and is delivered once. The client did
	// not learn it and submits again: a second, separate publication
	// with its own queue ID (the documented duplicate risk across
	// submissions, not a second publication of one acceptance).
	first := receivedID(t, e.lmtp.wait(t, 1)[0].data)
	second := queuedID(t, send(t, e.dialWhenReady(), "a@example.org", rcpt, message))

	both := e.lmtp.wait(t, 2)
	if first == second || receivedID(t, both[1].data) != second {
		t.Fatalf("deliveries %s, %s; resubmission %s", first, receivedID(t, both[1].data), second)
	}

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 2 {
		t.Fatalf("deliveries %d, want 2", n)
	}

	checkAccounting(t, e)
}

func crashQueueDiesAfterItsCommit(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	e.arm("queue", failpoint.QueueAfterPublish)

	got := sendAsync(t, e, rcpt)

	e.exited("queue")
	e.restart("queue")

	// Cleanup clarifies the lost reply on a fresh connection: the
	// client gets 250, and the acceptance is published exactly once
	// under the queue ID the client was given.
	id := queuedID(t, result(t, got))
	d := e.lmtp.wait(t, 1)

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 1 || receivedID(t, d[0].data) != id {
		t.Fatalf("deliveries %d, id %s, want 1 of %s", n, receivedID(t, d[0].data), id)
	}

	checkAccounting(t, e)
}

func crashQueueStaysDownAfterItsCommit(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	e.arm("queue", failpoint.QueueAfterPublish)

	done := make(chan struct{})
	ok := false

	go func() {
		defer close(done)

		// The commit is possible, so no refusal may follow: the
		// session closes without a reply once receive stops waiting.
		sendNoReply(t, e.dialWhenReady(), rcpt, 90*time.Second)

		ok = true
	}()

	e.exited("queue")
	<-done

	if !ok {
		t.FailNow()
	}

	e.restart("queue")

	// The unresolved commit was durable: delivered exactly once.
	e.lmtp.wait(t, 1)
	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("deliveries %d, want 1", n)
	}

	checkAccounting(t, e)
}

func crashQueueDiesBeforeItsReleaseRecord(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	e.arm("queue", failpoint.QueueBeforeReleaseRecord)

	got := sendAsync(t, e, rcpt)

	e.exited("queue")
	e.restart("queue")

	// The content was in place but not released: never a 250 without
	// a publication, and never a refusal followed by a delivery.
	reply := result(t, got)

	time.Sleep(3 * time.Second)

	n := e.lmtp.count()
	// Recovery finds the acceptance still prepared: the conditional abort
	// succeeds, the client gets 451 and the renamed content is gone.
	if !strings.HasPrefix(reply, "451 4.3.0") || n != 0 || len(e.spool()) != 0 {
		t.Fatalf("reply %q, deliveries %d, spool %v", reply, n, e.spool())
	}

	checkAccounting(t, e)
}

func crashClientCancelsDuringContent(t *testing.T, _ []string) {
	t.Helper()

	e := start(t)
	c := e.dial()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<crash@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	c.write("Subject: cut\r\n\r\npartial")

	eventually(t, "a prepared part", func() bool { return len(e.spool()) == 1 })

	_ = c.c.Close()

	// The abort removes the prepared content; nothing is delivered.
	eventually(t, "the abort", func() bool { return len(e.spool()) == 0 })

	if n := e.lmtp.count(); n != 0 {
		t.Fatalf("cancelled message delivered: %d", n)
	}

	checkAccounting(t, e)
}

// crashQueueDiesDuringContent: the queue goes while content still
// arrives. The end of data gets a temporary refusal, never a 250, and
// nothing of the message stays or is delivered.
func crashQueueDiesDuringContent(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	c := e.dial()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<crash@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	c.write("Subject: cut\r\n\r\npartial")

	eventually(t, "a prepared part", func() bool { return len(e.spool()) == 1 })
	e.kill("queue")
	e.restart("queue")

	expect(t, c.cmd("rest\r\n."), "451 4.3.0")
	eventually(t, "the abort", func() bool { return len(e.spool()) == 0 })

	id := queuedID(t, send(t, e.dialWhenReady(), "a@example.org", rcpt, message))
	if got := e.lmtp.wait(t, 1); receivedID(t, got[0].data) != id {
		t.Fatal("the cut message was delivered")
	}

	checkAccounting(t, e)
}

// crashQueueDiesAfterADelivery: a completed recipient stays completed
// across the queue's crash and restart.
func crashQueueDiesAfterADelivery(t *testing.T, rcpt []string) {
	t.Helper()

	e := start(t)
	id := queuedID(t, send(t, e.dialWhenReady(), "a@example.org", rcpt, message))

	e.lmtp.wait(t, 1)
	eventually(t, "the result", func() bool { return len(e.spool()) == 0 })
	e.kill("queue")
	e.restart("queue")

	next := queuedID(t, send(t, e.dialWhenReady(), "a@example.org", rcpt, message))
	got := e.lmtp.wait(t, 2)

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 2 || receivedID(t, got[0].data) != id || receivedID(t, got[1].data) != next {
		t.Fatalf("deliveries %d, want %s and %s once each", n, id, next)
	}

	checkAccounting(t, e)
}

// checkAccounting compares the stored counters with a recount once the
// queue is idle; the file store counts anew at every start.
func checkAccounting(t *testing.T, e *env) {
	t.Helper()

	if e.store.pg != nil {
		eventually(t, "counters that match the rows", func() bool { return countersMatch(t, e) })
	}
}

func crashReceiveDiesDuringContent(t *testing.T, _ []string) {
	t.Helper()

	e := start(t)
	c := e.dial()

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<crash@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	c.write("Subject: cut\r\n\r\npartial")

	eventually(t, "a prepared part", func() bool { return len(e.spool()) == 1 })
	e.kill("receive")

	// Cleanup lost receive before the end frame: it aborts, nothing
	// is published.
	eventually(t, "the abort", func() bool { return len(e.spool()) == 0 })

	if n := e.lmtp.count(); n != 0 {
		t.Fatalf("message delivered without its end: %d", n)
	}

	checkAccounting(t, e)
}

// Role programs built without the failpoints tag carry no failpoint: the
// crash hooks of these tests cannot be armed in a release build.
func TestReleaseBuildHasNoFailpoints(t *testing.T) {
	dir := t.TempDir()

	for _, r := range roles {
		bin := filepath.Join(dir, r)
		if out, err := exec.Command("go", "build", "-o", bin, "github.com/croessner/switchpost/cmd/switchpost-"+r).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v: %s", r, err, out)
		}

		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Contains(b, []byte(failpoint.Env)) {
			t.Fatalf("%s: release build reads %s", r, failpoint.Env)
		}
	}
}

// logRecord is one line of a role's JSON operational log.
type logRecord map[string]any

func (e *env) logLines(role, msg string) []logRecord {
	e.t.Helper()

	b, err := os.ReadFile(filepath.Join(e.dir, role+".log"))
	if err != nil {
		e.t.Fatal(err)
	}

	var out []logRecord

	for _, line := range strings.Split(string(b), "\n") {
		var r logRecord
		if json.Unmarshal([]byte(line), &r) == nil && r["msg"] == msg {
			out = append(out, r)
		}
	}

	return out
}

// M1.5, ARCHITECTURE "Example with two recipients" (Q17): Anna's route
// accepts, Ben's relay answers 451 4.7.1 at RCPT. Anna's success and
// Ben's temporary failure are durable; after a restart of every role only
// Ben is delivered. Both attempts are traced in the queue's log and in
// its bounded metrics.
func TestQ17TwoRecipients(t *testing.T) {
	e := startWith(t, "3s")

	var refusals atomic.Int32

	e.relay.mu.Lock()
	e.relay.rcpt = func(addr string) string {
		if addr == "ben@example.org" && refusals.Add(1) == 1 {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"anna@example.net", "ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	e.mx.wait(t, 1)

	for refusals.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}

	// The deferral is durable once the queue logged it.
	for range 200 {
		if len(e.logLines("queue", "recipient outcome")) == 2 {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	// The metrics file is rewritten every second.
	var before []byte

	for range 100 {
		before, _ = os.ReadFile(filepath.Join(e.dir, "metrics", "queue.prom"))
		if bytes.Contains(before, []byte(`outcome="deferred"} 1`)) {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	e.stopAll()

	// Ben's retry must come from the restarted roles, not from before
	// the stop.
	if n := e.relay.count(); n != 0 {
		t.Fatalf("relay deliveries before the restart: %d", n)
	}

	for _, r := range roles {
		e.restart(r)
	}

	got := e.relay.wait(t, 1)
	if len(got[0].to) != 1 || got[0].to[0] != "ben@example.org" {
		t.Fatalf("relay delivery %+v", got[0].to)
	}

	time.Sleep(2 * time.Second)

	if n := e.mx.count(); n != 1 {
		t.Fatalf("anna delivered %d times", n)
	}

	q17Trace(t, e, qid, string(before))
}

// q17Trace checks the log trace of both attempts and the metrics.
func q17Trace(t *testing.T, e *env, qid, before string) {
	t.Helper()

	var trace []string

	for _, r := range e.logLines("queue", "recipient outcome") {
		if r["queue_id"] != qid {
			continue
		}

		trace = append(trace, fmt.Sprintf("%v/%v/%v/%v", r["recipient"], r["route"], r["attempt"], r["outcome"]))

		if r["outcome"] == "deferred" && (r["code"] != float64(451) || r["enhanced"] != "4.7.1" || r["next_attempt"] == nil) {
			t.Fatalf("deferral not traced: %v", r)
		}
	}

	sort.Strings(trace)

	if want := []string{"0/mx/1/relayed", "1/relay/1/deferred", "1/relay/2/relayed"}; !slices.Equal(trace, want) {
		t.Fatalf("trace %v, want %v", trace, want)
	}

	after, err := os.ReadFile(filepath.Join(e.dir, "metrics", "queue.prom"))
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		`switchpost_queue_recipient_outcomes_total{route="mx",outcome="relayed"} 1`,
		`switchpost_queue_recipient_outcomes_total{route="relay",outcome="deferred"} 1`,
		"switchpost_queue_published_total 1",
	} {
		if !strings.Contains(before, want) {
			t.Errorf("metrics before the restart lack %q", want)
		}
	}

	if !strings.Contains(string(after), `switchpost_queue_recipient_outcomes_total{route="relay",outcome="relayed"} 1`) {
		t.Errorf("metrics after the restart lack Ben's delivery:\n%s", after)
	}

	for _, m := range []string{before, string(after)} {
		if strings.Contains(m, "@") || strings.Contains(m, "example") {
			t.Fatalf("address in metrics:\n%s", m)
		}
	}
}

// TestFailureReport (M3.5 WP-2): a recipient the relay refuses for good
// produces one failure report to the envelope sender, over the sender's
// route, with the null reverse-path; it names the refused recipient only
// and returns the header section without the body.
func TestFailureReport(t *testing.T) {
	e := start(t)

	e.relay.mu.Lock()
	e.relay.rcpt = func(addr string) string {
		if addr == "gone@example.org" {
			return "550 5.1.1 no such user"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"gone@example.org", "kept@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	got := e.lmtp.wait(t, 1)
	d := got[0]

	if d.from != "" || len(d.to) != 1 || d.to[0] != "sender@example.test" {
		t.Fatalf("report envelope from %q to %v", d.from, d.to)
	}

	for _, want := range []string{
		"report-type=delivery-status", "Auto-Submitted: auto-replied", "X-SwitchPost-Queue-ID: " + qid,
		"Final-Recipient: rfc822; gone@example.org", "Action: failed", "Status: 5.1.1", "Diagnostic-Code: smtp; 550 5.1.1",
	} {
		if !strings.Contains(d.data, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	if strings.Contains(d.data, "kept@example.org") {
		t.Error("the report names the delivered recipient")
	}

	if strings.Contains(d.data, "synthetic line") || !strings.Contains(d.data, "Subject: e2e") {
		t.Error("the report returns the body or lacks the header section")
	}

	if len(e.logLines("queue", "delivery status report published")) != 1 {
		t.Error("no report log line")
	}

	// One report only: the obligation is discharged.
	time.Sleep(3 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("mailbox deliveries %d, want 1", n)
	}
}

// TestReturnFullReport (M3.5 WP-5a, RFC 3461 §4.3): with RET=FULL the
// failure report returns the whole original as message/rfc822, within
// the default dsn.max_full_message_bytes.
func TestReturnFullReport(t *testing.T) {
	e := start(t)

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "550 5.1.1 no such user" }
	e.relay.mu.Unlock()

	c := e.dial()
	expect(t, c.cmd("MAIL FROM:<sender@example.test> RET=FULL"), "250 ")
	expect(t, c.cmd("RCPT TO:<gone@example.org>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(message+"."), "250 2.0.0 Queued as ")

	d := e.lmtp.wait(t, 1)[0]
	if d.from != "" || len(d.to) != 1 || d.to[0] != "sender@example.test" {
		t.Fatalf("report envelope from %q to %v", d.from, d.to)
	}

	for _, want := range []string{"Content-Type: message/rfc822", "Subject: e2e", "synthetic line", "Status: 5.1.1"} {
		if !strings.Contains(d.data, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	if strings.Contains(d.data, "text/rfc822-headers") {
		t.Error("the report returns headers only")
	}
}

// TestReportTemplate (M3.5 WP-5b, ARCHITECTURE "Optional templates for
// failures and delays"): the instance's dsn.template_ref shapes the
// failure report's subject and text through the running queue role.
func TestReportTemplate(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		cfg = strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+"\n    dsn.template_ref: kunde\n", 1)

		return cfg + "dsn.templates:\n  kunde:\n    dsn.failure:\n      dsn.subject: \"Zustellung fehlgeschlagen {queue_id}\"\n" +
			"      dsn.body: \"Ihre Nachricht an {recipient} wurde abgelehnt ({status_code}).\"\n"
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "550 5.1.1 no such user" }
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"gone@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	d := e.lmtp.wait(t, 1)[0]
	for _, want := range []string{"Subject: Zustellung fehlgeschlagen " + qid + "\r\n", "Ihre Nachricht an gone@example.org wurde abgelehnt (5.1.1).", "Status: 5.1.1"} {
		if !strings.Contains(d.data, want) {
			t.Errorf("report lacks %q:\n%s", want, d.data)
		}
	}
}

// TestDoubleBounce (M3.5 WP-4, ARCHITECTURE "Administrative
// double-bounce alert"): the failure report to a sender whose mailbox
// refuses it causes one administrative alert to the inherited
// core.postmaster, which carries no part of the original and is no DSN.
func TestDoubleBounce(t *testing.T) {
	e := start(t)

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "550 5.1.1 no such user" }
	e.relay.mu.Unlock()

	e.lmtp.mu.Lock()
	e.lmtp.rcpt = func(addr string) string {
		if addr == "sender@example.test" {
			return "550 5.1.1 mailbox gone"
		}

		return "250 2.1.5 ok"
	}
	e.lmtp.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"gone@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	got := e.lmtp.wait(t, 1)
	d := got[0]

	if d.from != "" || len(d.to) != 1 || d.to[0] != "postmaster@example.test" {
		t.Fatalf("alert envelope from %q to %v", d.from, d.to)
	}

	for _, want := range []string{"Subject: Undeliverable delivery status notification", "Auto-Submitted: auto-generated", "Original queue ID: " + qid, "Report recipient: <sender@example.test>", "(5.1.1)"} {
		if !strings.Contains(d.data, want) {
			t.Errorf("alert lacks %q", want)
		}
	}

	if strings.Contains(d.data, "synthetic line") || strings.Contains(d.data, "Subject: e2e") || strings.Contains(d.data, "delivery-status") {
		t.Error("the alert carries the original or is a DSN")
	}

	// One alert only.
	time.Sleep(3 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("mailbox deliveries %d, want 1", n)
	}
}

// TestSuccessReport (M3.5 WP-3, RFC 3461 §6.2.1): NOTIFY=SUCCESS on a
// recipient relayed to a hop without DSN returns a "relayed" report to
// the envelope sender, naming the ORCPT; a recipient without NOTIFY gets
// none.
func TestSuccessReport(t *testing.T) {
	e := start(t)
	c := e.dial()

	expect(t, c.cmd("MAIL FROM:<sender@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<told@example.org> NOTIFY=SUCCESS ORCPT=rfc822;told@example.org"), "250 ")
	expect(t, c.cmd("RCPT TO:<quiet@example.org>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(message+"."), "250 2.0.0 Queued as ")

	d := e.lmtp.wait(t, 1)[0]
	if d.from != "" || len(d.to) != 1 || d.to[0] != "sender@example.test" {
		t.Fatalf("report envelope from %q to %v", d.from, d.to)
	}

	for _, want := range []string{
		"Subject: Delivery Status Notification", "Original-Recipient: rfc822;told@example.org",
		"Final-Recipient: rfc822; told@example.org", "Action: relayed", "Status: 2.0.0",
	} {
		if !strings.Contains(d.data, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	if strings.Contains(d.data, "quiet@example.org") || strings.Contains(d.data, "synthetic line") {
		t.Error("the report names a recipient that asked for none or returns the body")
	}
}

// TestDelayNotice (M3.5 WP-3b): a relay recipient the next hop keeps
// deferring gets one delay notice at the sender's mailbox once the
// configured interval passed; later retries send no second one.
func TestDelayNotice(t *testing.T) {
	e := startConfig(t, "1s", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+"\n    dsn.delay_notice:\n      dsn.after: 2s\n", 1)
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "451 4.2.1 try later" }
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"slow@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")

	d := e.lmtp.wait(t, 1)[0]
	if d.from != "" || len(d.to) != 1 || d.to[0] != "sender@example.test" {
		t.Fatalf("notice envelope from %q to %v", d.from, d.to)
	}

	for _, want := range []string{"Action: delayed", "Status: 4.2.1", "Final-Recipient: rfc822; slow@example.org", "Will-Retry-Until: "} {
		if !strings.Contains(d.data, want) {
			t.Errorf("notice lacks %q", want)
		}
	}

	time.Sleep(4 * time.Second)

	if n := e.lmtp.count(); n != 1 {
		t.Fatalf("mailbox deliveries %d, want 1", n)
	}
}

// TestExpandedReport (M3.5 WP-3c): an alias at a served domain that
// expands to two mailboxes answers NOTIFY=SUCCESS with one expanded
// report under the alias address; the targets are delivered and never
// named in the report.
func TestExpandedReport(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+`
    lookup.alias_map_ref: aliases
    lookup.maps:
      aliases:
        lookup.type: static
        lookup.entries:
          "team@example.test": ["anna@example.test", "ben@example.test"]
`, 1)
	})
	c := e.dial()

	expect(t, c.cmd("MAIL FROM:<sender@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<team@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;team@example.test"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(message+"."), "250 2.0.0 Queued as ")

	var report, targets []string

	for _, d := range e.lmtp.wait(t, 2) {
		if d.from == "" {
			report = append(report, d.data)
			targets = append(targets, d.to...)

			continue
		}

		targets = append(targets, d.to...)
	}

	slices.Sort(targets)

	if len(report) != 1 || !slices.Equal(targets, []string{"anna@example.test", "ben@example.test", "sender@example.test"}) {
		t.Fatalf("reports %d, recipients %v", len(report), targets)
	}

	for _, want := range []string{"Action: expanded", "Final-Recipient: rfc822; team@example.test", "Original-Recipient: rfc822;team@example.test", "Status: 2.0.0"} {
		if !strings.Contains(report[0], want) {
			t.Errorf("report lacks %q", want)
		}
	}

	if strings.Contains(report[0], "anna@") || strings.Contains(report[0], "ben@") {
		t.Error("the report names an alias target")
	}

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 2 {
		t.Fatalf("deliveries %d, want 2", n)
	}
}

// TestConfidentialForward (M12.5): with lookup.alias_forward_return a
// forwarded copy leaves with a return address of the alias's domain and
// without the originator's DSN parameters. The requested success report, and
// one about a later refusal, come from here, name the alias and never the
// destination; a bounce to the return address reaches its mailbox.
func TestConfidentialForward(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+`
    routing.defaults:
      routing.relayhost_ref: relay
    lookup.alias_map_ref: aliases
    lookup.alias_forward_domains: ["secret.test"]
    lookup.alias_forward_return: forward-bounces
    lookup.maps:
      aliases:
        lookup.type: static
        lookup.entries:
          "team@example.test": ["anna@secret.test"]
          "gone@example.test": ["ben@secret.test"]
`, 1)
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(a string) string {
		if strings.HasPrefix(a, "ben@") {
			return "550 5.1.1 <ben@secret.test>: no such user at mx.secret.test"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	for i, alias := range []string{"team@example.test", "gone@example.test"} {
		c := e.dial()
		expect(t, c.cmd("MAIL FROM:<sender@example.test> ENVID=E1"), "250 ")
		expect(t, c.cmd("RCPT TO:<"+alias+"> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;"+alias), "250 ")
		expect(t, c.cmd("DATA"), "354")
		expect(t, c.cmd(message+"."), "250 2.0.0 Queued as ")

		got := e.lmtp.wait(t, i+1)
		d := got[len(got)-1]

		if d.from != "" || !slices.Equal(d.to, []string{"sender@example.test"}) || !strings.Contains(d.data, "Final-Recipient: rfc822; "+alias) {
			t.Errorf("%s: report from %q to %v\n%s", alias, d.from, d.to, d.data)
		}

		if strings.Contains(d.data, "secret.test") {
			t.Errorf("%s: the report shows the destination\n%s", alias, d.data)
		}
	}

	if d := e.relay.wait(t, 1)[0]; d.from != "forward-bounces@example.test" || !slices.Equal(d.to, []string{"anna@secret.test"}) {
		t.Errorf("forwarded from %q to %v", d.from, d.to)
	}

	expect(t, send(t, e.dial(), "", []string{"forward-bounces@example.test"}, message), "250 ")

	if got := e.lmtp.wait(t, 3); !slices.Equal(got[2].to, []string{"forward-bounces@example.test"}) {
		t.Errorf("bounce went to %v", got[2].to)
	}
}

// TestAcceptanceHold (M13.1): a message an access map holds is accepted and
// not delivered, also after every role was killed and started again. With the
// hold area full the next one is refused temporarily, while other mail goes
// on. The release by name delivers it.
func TestAcceptanceHold(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+`
    queue.hold:
      queue.max_messages: 1
    lookup.maps:
      suspicious:
        lookup.type: static
        lookup.entries:
          "bad@example.org": ["HOLD known sender"]
    smtpd.mail_from_rules:
      - smtpd.id: suspicious
        smtpd.use: access_map
        smtpd.map_ref: suspicious
    smtpd.mail_from_default: permit
`, 1) + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, queue_mutate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	reply := send(t, e.dial(), "bad@example.org", []string{"user@example.test"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	expect(t, send(t, e.dial(), "bad@example.org", []string{"user@example.test"}, message), "452 4.3.1")
	expect(t, send(t, e.dial(), "good@example.org", []string{"user@example.test"}, message), "250 ")

	e.lmtp.wait(t, 1)

	for _, r := range roles {
		e.kill(r)
	}

	for _, r := range roles {
		e.restart(r)
	}

	expect(t, send(t, e.dialWhenReady(), "good@example.org", []string{"user@example.test"}, message), "250 ")

	if got := e.lmtp.wait(t, 2); got[0].from == "bad@example.org" || got[1].from == "bad@example.org" {
		t.Fatal("a held message was delivered")
	}

	j := e.inspect(qid)
	if !j.Held || !slices.Equal(j.Recipients[0].Locks, []string{"quarantine"}) || j.Hold.Source != "rule:suspicious" || j.Hold.Reason != "known sender" {
		t.Fatalf("inspect: %+v", j)
	}

	e.adminOK(`"changed": [`, "release", qid, "--reason", "checked", "--version", j.Version, "--lock", "quarantine")

	if got := e.lmtp.wait(t, 3); got[2].from != "bad@example.org" {
		t.Errorf("after the release: %+v", got[2].from)
	}
}

// TestSoftBounce (M3.5 WP-6b): with core.soft_bounce, a relay refusal at
// RCPT is 450 4.7.1, and a permanent refusal by the next hop is retried
// instead of bounced: the second attempt delivers and the sender gets no
// report. The queue's log keeps the observed refusal.
func TestSoftBounce(t *testing.T) {
	e := startConfig(t, "1s", func(cfg, _ string) string {
		return strings.Replace(cfg, `    core.hostname: "mx.example.test"`+"\n", `    core.hostname: "mx.example.test"`+"\n    core.soft_bounce: true\n", 1)
	})

	var refusals atomic.Int32

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if refusals.Add(1) == 1 {
			return "550 5.1.1 no such user"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	c := e.dial()
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<someone@unserved.invalid>"), "450 4.7.0 Relaying denied")
	expect(t, c.cmd("QUIT"), "221")

	reply := send(t, e.dial(), "sender@example.test", []string{"gone@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")

	e.relay.wait(t, 1)

	if refusals.Load() < 2 {
		t.Fatalf("relay asked %d times", refusals.Load())
	}

	var soft []logRecord

	for range 100 {
		soft = soft[:0]

		for _, r := range e.logLines("queue", "recipient outcome") {
			if r["soft_bounce"] == true {
				soft = append(soft, r)
			}
		}

		if len(soft) > 0 {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	if len(soft) != 1 || soft[0]["outcome"] != "failed" || soft[0]["state"] != "deferred" || soft[0]["code"] != float64(550) {
		t.Fatalf("soft bounce log %v", soft)
	}

	time.Sleep(2 * time.Second)

	if n := e.lmtp.count(); n != 0 {
		t.Fatalf("%d mailbox deliveries, want no report", n)
	}
}
