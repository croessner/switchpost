//go:build e2e && linux

package e2e

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// UsersEnv enables TestRolesAsSeparateUsers. contrib/e2e/run.sh sets it in
// a root container without network, after creating the role users.
const UsersEnv = "SWITCHPOST_E2E_USERS"

// Role users and the instance group, as created by contrib/e2e/run.sh.
const instanceGID = 2000

var roleUID = map[string]uint32{"receive": 2001, "cleanup": 2002, "queue": 2003, "deliver": 2004}

const usersConfig = `core.postmaster: "postmaster@example.test"
logging.format: json

routing.routes:
  mailbox:
    routing.transport: lmtp
    smtp.next_hop: "unix:%[1]s/peer/lmtp.sock"
    smtp.final_delivery: true

core.instances:
  mx1:
    core.hostname: "mx.example.test"
    core.runtime_directory: "%[1]s/run"
    core.ipc:
      core.cleanup_peer_uids: [2001]
      core.queue_ingest_peer_uids: [2002]
      core.queue_deliver_peer_uids: [2004]
      core.cleanup_uid: 2002
      core.queue_uid: 2003
    smtpd.listeners:
      test:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: %[2]d
    smtpd.inbound_domains:
      - smtpd.domain: "example.test"
        smtpd.route_ref: mailbox
    cleanup.staging:
      cleanup.directory: "%[1]s/staging"
    queue.store:
      queue.type: file
      queue.directory: "%[1]s/spool"
    smtp.ehlo_name: "mx.example.test"
`

// M1 exit evidence, shown rather than inspected: every role runs as its own
// user in one instance group. Mail flows through all four roles, receive,
// cleanup and deliver are denied the spool by the operating system, and a
// role that is not a listed peer is refused at the socket.
func TestRolesAsSeparateUsers(t *testing.T) {
	if os.Getenv(UsersEnv) != "1" {
		t.Skip("runs only in the root container of contrib/e2e/run.sh")
	}

	if os.Geteuid() != 0 {
		t.Fatalf("%s=1 needs root to start the roles as their users", UsersEnv)
	}

	bin := build(t)
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}

	dir := userDir(t)
	layout(t, dir)

	e := &env{t: t, dir: dir, procs: map[string]*exec.Cmd{}, logs: map[string]*os.File{}, fail: map[string]string{}}
	t.Cleanup(e.keepEvidence)

	e.lmtp = &peer{lmtp: true, note: func(l string) { e.note("lmtp", l) }}
	e.lmtp.listen(t, "unix", filepath.Join(dir, "peer", "lmtp.sock"))
	mustChmod(t, filepath.Join(dir, "peer", "lmtp.sock"), 0o666)

	port := freePort(t)
	e.smtp = fmt.Sprintf("127.0.0.1:%d", port)
	e.config = filepath.Join(dir, "switchpost.yaml")

	if err := os.WriteFile(e.config, fmt.Appendf(nil, usersConfig, dir, port), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, r := range roles {
		startAs(t, e, bin, r)
	}

	t.Cleanup(e.stopAll)
	waitListening(t, e.smtp)

	id := queuedID(t, send(t, e.dialWhenReady(), "a@example.test", []string{"user@example.test"}, message))
	if got := e.lmtp.wait(t, 1); receivedID(t, got[0].data) != id {
		t.Fatal("delivered message is not the accepted one")
	}

	spool := filepath.Join(dir, "spool")
	for _, r := range []string{"receive", "cleanup", "deliver"} {
		for _, target := range []string{spool, filepath.Join(spool, "journal")} {
			out, err := asUser(r, "ls", target)
			if err == nil || !strings.Contains(out, "Permission denied") {
				t.Errorf("%s listed %s: %v %q", r, target, err, out)
			}
		}

		e.note("ledger", r+" denied the spool")
	}

	// Deliver is a listed peer of its own socket only: the ingest socket
	// closes on it before any byte.
	run := filepath.Join(dir, "run")
	if got := dialAs(t, "deliver", filepath.Join(run, "queue-deliver.sock")); got != "open" {
		t.Errorf("deliver at queue-deliver.sock: %s", got)
	}

	if got := dialAs(t, "deliver", filepath.Join(run, "queue-ingest.sock")); got != "closed" {
		t.Errorf("deliver at queue-ingest.sock: %s, want closed", got)
	}

	e.note("ledger", "deliver refused at queue-ingest.sock")

	squat(t, e, run)
}

// squat stops the queue and lets deliver's user bind the free ingest
// socket name in the shared runtime directory. Cleanup must refuse that
// server before sending a byte, so the client gets a temporary refusal and
// nothing is accepted.
func squat(t *testing.T, e *env, run string) {
	t.Helper()

	if _, err := e.stop("queue"); err != nil {
		t.Fatalf("stop queue: %v", err)
	}

	cmd := exec.Command(helper(t), "listen", filepath.Join(run, "queue-ingest.sock"))
	cmd.SysProcAttr = credential("deliver")

	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	line := make([]byte, 10)
	if _, err := io.ReadFull(out, line); err != nil || string(line) != "listening\n" {
		t.Fatalf("squatter: %q %v", line, err)
	}

	e.note("ledger", "queue stopped; deliver's user binds queue-ingest.sock")

	// Receive asks cleanup for a transaction at DATA; cleanup cannot
	// reach a queue it trusts, so the refusal comes at DATA or after it.
	c := e.dial()
	expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	reply := c.cmd("DATA")
	if strings.HasPrefix(reply, "354") {
		reply = c.cmd(message + ".")
	}

	if !strings.HasPrefix(reply, "451 ") {
		t.Fatalf("reply with a squatted queue socket: %q", reply)
	}

	if !strings.Contains(readFile(t, filepath.Join(e.dir, "cleanup.log")), "server refused") {
		t.Errorf("cleanup did not report the refused server:\n%s", readFile(t, filepath.Join(e.dir, "cleanup.log")))
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()

	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// layout creates the instance's directories as a deployment would: a root
// owned, group writable, sticky runtime directory and one private directory
// per owning role.
func layout(t *testing.T, dir string) {
	t.Helper()

	mustChmod(t, dir, 0o755)

	for _, d := range []struct {
		name string
		uid  uint32
		mode os.FileMode
	}{
		{"run", 0, 0o770 | os.ModeSticky},
		{"spool", roleUID["queue"], 0o700},
		{"staging", roleUID["cleanup"], 0o700},
		{"peer", 0, 0o755},
	} {
		p := filepath.Join(dir, d.name)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}

		gid := 0
		if d.name == "run" {
			gid = instanceGID
		}

		if err := os.Chown(p, int(d.uid), gid); err != nil {
			t.Fatal(err)
		}

		mustChmod(t, p, d.mode)
	}
}

// userDir makes a directory directly under /tmp that the role users can
// traverse (t.TempDir nests in a private directory).
func userDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "spu")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	mustChmod(t, dir, 0o755)

	return dir
}

func mustChmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()

	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// credential runs a child as the role's user in the instance group.
func credential(role string) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: roleUID[role], Gid: instanceGID}}
}

func startAs(t *testing.T, e *env, bin, role string) {
	t.Helper()

	log, err := os.OpenFile(filepath.Join(e.dir, role+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(filepath.Join(bin, "switchpost-"+role), "--config", e.config, "--instance", "mx1")
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = credential(role)

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	e.procs[role], e.logs[role] = cmd, log
	e.note("ledger", fmt.Sprintf("start %s as uid %d", role, roleUID[role]))

	if role == "queue" {
		e.waitSocket("queue-deliver.sock")
	}
}

func waitListening(t *testing.T, addr string) {
	t.Helper()

	for range 200 {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()

			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("%s did not listen", addr)
}

// asUser runs a command as the role's user and returns its output.
func asUser(role string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = credential(role)
	out, err := cmd.CombinedOutput()

	return string(out), err
}

// dialerSource is a helper that connects to a Unix socket and reports
// "closed" when the listener closes without a byte within two seconds, or
// "open" when the connection is still waiting (an admitted peer the
// listener expects to speak first).
const dialerSource = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	if os.Args[1] == "listen" {
		// A squatter: binds the name and accepts, answering nothing.
		l, err := net.Listen("unix", os.Args[2])
		if err != nil {
			fmt.Print("listen: ", err)
			os.Exit(2)
		}
		// An attacker opens the socket to everyone.
		if err := os.Chmod(os.Args[2], 0o666); err != nil {
			fmt.Print("chmod: ", err)
			os.Exit(2)
		}
		fmt.Println("listening")
		for {
			c, err := l.Accept()
			if err != nil {
				os.Exit(1)
			}
			go func() { b := make([]byte, 4096); for { if _, err := c.Read(b); err != nil { return } } }()
		}
	}
	c, err := net.Dial("unix", os.Args[1])
	if err != nil {
		fmt.Print("dial: ", err)
		os.Exit(2)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 1)
	if _, err := c.Read(b); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			fmt.Print("open")
			return
		}
		fmt.Print("closed")
		return
	}
	fmt.Print("data")
}
`

// helper builds the dialer and squatter program.
func helper(t *testing.T) string {
	t.Helper()

	dir := userDir(t)

	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(dialerSource), 0o644); err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(dir, "dial")
	if out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("build dialer: %v %s", err, out)
	}

	return bin
}

// dialAs runs the dialer as the role's user.
func dialAs(t *testing.T, role, sock string) string {
	t.Helper()

	out, err := asUser(role, helper(t), sock)
	if err != nil {
		t.Fatalf("dial %s as %s: %v %q", sock, role, err, out)
	}

	return out
}
