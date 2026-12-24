//go:build shardpostqual

package receive

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// M4.2 WP-3: ShardPost's own submission client (outbound.Relay, which
// its JMAP front-end and its send queue call) against a SwitchPost
// submission listener with smtpd.remove_bcc, run by make shardpost-qual
// with the spqual binary built from a ShardPost export.

// spMessage holds a Bcc field the client did not remove; its 16 KiB
// body makes the message the client's one large write (dropFinal).
var spMessage = "From: jmap@example.test\r\nTo: user@example.test\r\nBcc: hidden@example.test\r\nSubject: jmap\r\n\r\n" +
	strings.Repeat(strings.Repeat("x", 78)+"\r\n", 205)

type spResult struct {
	Stage     string         `json:"stage"`
	Code      int            `json:"code"`
	Accepted  bool           `json:"accepted"`
	Refused   map[string]int `json:"refused"`
	Error     string         `json:"error"`
	InData    bool           `json:"in_data"`
	NoXClient bool           `json:"no_xclient"`
}

type spRun struct {
	bin, dir, addr string
	env            []string
	st             *filestore.Store
	// extra are further flags of every command.
	extra []string
}

func startSPSubmission(t *testing.T) *spRun {
	t.Helper()

	return startSPSubmissionWith(t, nil)
}

// startSPSubmissionWith is startSPSubmission with a changed s587.
func startSPSubmissionWith(t *testing.T, mutate func(*config.Listener)) *spRun {
	t.Helper()

	bin := os.Getenv("SWITCHPOST_SPQUAL")
	if bin == "" {
		t.Skip("SWITCHPOST_SPQUAL: run make shardpost-qual")
	}

	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		l.RemoveBcc = true

		if mutate != nil {
			mutate(&l)
		}

		ic.Listeners["s587"] = l
	})

	dir := t.TempDir()
	for name, b := range map[string]string{"ca.pem": string(ca.PEM), "pass": "service-secret\n", "msg": spMessage} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return &spRun{bin: bin, dir: dir, addr: addrs["s587"], st: st, env: append(os.Environ(), "SSL_CERT_FILE="+filepath.Join(dir, "ca.pem"))}
}

func (r *spRun) run(t *testing.T, cmd, addr, xclient string, to ...string) []byte {
	t.Helper()

	args := []string{cmd, "-addr", addr, "-server-name", "mx.example.test", "-user", "relay@example.test",
		"-pass-file", filepath.Join(r.dir, "pass"), "-from", "jmap@example.test", "-to", strings.Join(to, ","), "-msg", filepath.Join(r.dir, "msg")}
	if xclient != "" {
		args = append(args, "-xclient", xclient)
	}

	args = append(args, r.extra...)

	c := exec.Command(r.bin, args...)
	c.Env = r.env

	var stderr bytes.Buffer // never holds credentials or content

	c.Stderr = &stderr

	out, err := c.Output()
	if err != nil {
		t.Fatalf("spqual %s: %v\n%s", cmd, err, stderr.String())
	}

	return out
}

func (r *spRun) submit(t *testing.T, addr, xclient string, to ...string) spResult {
	t.Helper()

	var res spResult
	if err := json.Unmarshal(r.run(t, "submit", addr, xclient, to...), &res); err != nil {
		t.Fatal(err)
	}

	return res
}

func (r *spRun) jobs() int { return len(r.st.Candidates(100)) }

func TestShardPostSubmission(t *testing.T) {
	t.Run("accepted without Bcc", qualSPAccepted)
	t.Run("xclient refused", qualSPXClient)
	t.Run("mixed rcpt without data", qualSPMixed)
	t.Run("lost final reply", qualSPLostReply)
	t.Run("send queue", qualSPSendQueue)
	t.Run("send queue lost final reply", qualSPSendQueueLost)
	t.Run("delegated login", qualSPDelegated)
	t.Run("cancel at the due time", qualSPRace)
	t.Run("scheduling owner killed", qualSPOwnerRestart)
	t.Run("path change with old submissions", qualSPMigrate)
}

// spDelegated are the flags of the production path: jmap.submission
// with delegate and without xclient_addr.
var spDelegated = []string{"-delegate", "-client-addr", "192.0.2.7", "-no-client-addr"}

func startSPDelegated(t *testing.T, extra ...string) *spRun {
	t.Helper()

	r := startSPSubmissionWith(t, func(l *config.Listener) {
		l.AuthProxyAccounts, l.AuthProxyDomains = []string{"svc-relay"}, []string{"example.test"}
	})
	r.extra = extra

	return r
}

// jobAccount is the account of the only job.
func (r *spRun) jobAccount(t *testing.T) string {
	t.Helper()

	if n := r.jobs(); n != 1 {
		t.Fatalf("%d jobs", n)
	}

	j, ok := r.st.Job(r.st.Candidates(10)[0].QID)
	if !ok {
		t.Fatal("no job")
	}

	return j.Env.Account
}

// jmap.submission.delegate: ShardPost logs in as its service account and
// names the user as PLAIN authorization identity; SwitchPost resolves the
// user and the job carries the user's account. The client's address needs
// XCLIENT ADDR, which this listener does not offer: with it the client
// stops before the login, so the deployment turns xclient_addr off. A
// user outside smtpd.auth_proxy_domains is refused for good, and so is
// the service on a listener that does not let it act for others.
func qualSPDelegated(t *testing.T) {
	r := startSPDelegated(t, spDelegated...)

	if res := r.submit(t, r.addr, "anna@example.test", "user@example.test"); !res.Accepted || res.Code != 250 {
		t.Fatalf("result %+v", res)
	}

	if a := r.jobAccount(t); a != "u-anna" {
		t.Fatalf("job account %q", a)
	}

	if res := r.submit(t, r.addr, "anna@example.org", "user@example.test"); res.Stage != "AUTH" || res.Code != 535 || r.jobs() != 1 {
		t.Fatalf("foreign domain: %+v, %d jobs", res, r.jobs())
	}

	addr := startSPDelegated(t, "-delegate", "-client-addr", "192.0.2.7")
	if res := addr.submit(t, addr.addr, "anna@example.test", "user@example.test"); !res.NoXClient || addr.jobs() != 0 {
		t.Fatalf("with the client's address: %+v, %d jobs", res, addr.jobs())
	}

	plain := startSPSubmission(t)
	plain.extra = spDelegated

	if res := plain.submit(t, plain.addr, "anna@example.test", "user@example.test"); res.Stage != "AUTH" || res.Code != 535 || plain.jobs() != 0 {
		t.Fatalf("listener without proxy accounts: %+v, %d jobs", res, plain.jobs())
	}
}

// Every submission is cancelled around its due time while two workers
// share ShardPost's queue: an accepted cancel means no dispatch, a refused
// one exactly one, and SwitchPost holds one job for each dispatch.
func qualSPRace(t *testing.T) {
	r := startSPSubmission(t)

	var out struct {
		Cancelled, Sent int
		Wrong           []string
	}

	if err := json.Unmarshal(r.run(t, "race", r.addr, "", "user@example.test"), &out); err != nil {
		t.Fatal(err)
	}

	t.Logf("race: %d cancelled, %d sent", out.Cancelled, out.Sent)

	if len(out.Wrong) != 0 || out.Cancelled == 0 || out.Sent == 0 || r.jobs() != out.Sent {
		t.Fatalf("race %+v, %d jobs", out, r.jobs())
	}
}

// A submission queued while ShardPost used XCLIENT, the user and the
// client's address in its record, is sent once over the delegated login.
func qualSPMigrate(t *testing.T) {
	r := startSPDelegated(t, spDelegated...)

	var out struct {
		Dispatches int    `json:"dispatches"`
		State      string `json:"state"`
		Unknown    bool   `json:"unknown"`
	}

	if err := json.Unmarshal(r.run(t, "migrate", r.addr, "anna@example.test", "user@example.test"), &out); err != nil {
		t.Fatal(err)
	}

	if a := r.jobAccount(t); out.Dispatches != 1 || out.State != "final" || out.Unknown || a != "u-anna" {
		t.Fatalf("migrate %+v, account %q", out, a)
	}
}

// The immediate path: accepted, one job, the copy without Bcc and the
// blind recipient still in the envelope.
func qualSPAccepted(t *testing.T) {
	r := startSPSubmission(t)

	res := r.submit(t, r.addr, "", "user@example.test", "hidden@example.test")
	if !res.Accepted || res.Code != 250 || r.jobs() != 1 {
		t.Fatalf("result %+v, %d jobs", res, r.jobs())
	}

	cd := r.st.Candidates(10)[0]
	b := readStored(t, r.st, string(cd.QID))

	if head, _, _ := strings.Cut(b, "\r\n\r\n"); strings.Contains(strings.ToLower(head), "bcc:") || strings.Contains(head, "hidden@") {
		t.Fatalf("Bcc in the queued copy: %q", head)
	}

	if j, ok := r.st.Job(cd.QID); !ok || len(j.Rcpts) != 2 || j.Env.Account != "svc-relay" {
		t.Fatalf("job %+v", j)
	}
}

// XCLIENT LOGIN is neither offered nor trusted: ShardPost stops before
// any transaction.
func qualSPXClient(t *testing.T) {
	r := startSPSubmission(t)

	if res := r.submit(t, r.addr, "anna@example.test", "user@example.test"); !res.NoXClient || r.jobs() != 0 {
		t.Fatalf("result %+v, %d jobs", res, r.jobs())
	}
}

// All-or-none: one refused recipient stops the client before DATA, and
// nothing is queued.
func qualSPMixed(t *testing.T) {
	r := startSPSubmission(t)

	res := r.submit(t, r.addr, "", "user@example.test", "far@remote.test")
	if res.Stage != "RCPT" || res.Refused["far@remote.test"] != 550 || len(res.Refused) != 1 || res.Accepted || r.jobs() != 0 {
		t.Fatalf("result %+v, %d jobs", res, r.jobs())
	}
}

// The final reply is lost after the end of DATA: ShardPost reports
// ErrInData (unknown, never resent blindly) and SwitchPost holds exactly
// one job.
func qualSPLostReply(t *testing.T) {
	r := startSPSubmission(t)

	res := r.submit(t, dropFinalProxy(t, r.addr), "", "user@example.test")
	if !res.InData || res.Accepted {
		t.Fatalf("result %+v", res)
	}

	deadline := time.Now().Add(10 * time.Second)
	for r.jobs() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}

	if n := r.jobs(); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// spQueued is the outcome of the sendqueue command.
type spQueued struct {
	Dispatches int    `json:"dispatches"`
	LateCancel string `json:"late_cancel"`
	Due        struct {
		State    string                       `json:"state"`
		Unknown  bool                         `json:"unknown"`
		Delivery map[string]map[string]string `json:"delivery"`
	} `json:"S0d1"`
	Cancel struct {
		State string `json:"state"`
	} `json:"S0c1"`
}

func (r *spRun) sendQueue(t *testing.T, addr string) spQueued {
	t.Helper()

	var out spQueued
	if err := json.Unmarshal(r.run(t, "sendqueue", addr, "", "user@example.test", "hidden@example.test"), &out); err != nil {
		t.Fatal(err)
	}

	t.Logf("send queue: %+v", out)

	return out
}

// ShardPost's send queue owns sendAt and undo: the due submission is
// dispatched once and queued once, the cancelled one never, and a cancel
// after the dispatch is refused.
func qualSPSendQueue(t *testing.T) {
	r := startSPSubmission(t)
	out := r.sendQueue(t, r.addr)

	if out.Dispatches != 1 || out.Due.State != "final" || out.Due.Unknown || out.Cancel.State != "canceled" || out.LateCancel != "refused" || r.jobs() != 1 {
		t.Fatalf("send queue %+v, %d jobs", out, r.jobs())
	}

	// Every scheduled recipient, the blind one included, has its own
	// outcome.
	if len(out.Due.Delivery) != 2 {
		t.Errorf("delivery %v", out.Due.Delivery)
	}

	for _, rc := range []string{"user@example.test", "hidden@example.test"} {
		if out.Due.Delivery[rc]["delivered"] != "queued" {
			t.Errorf("%s: %v", rc, out.Due.Delivery[rc])
		}
	}
}

// A lost final reply on the scheduled path: one dispatch, an unknown
// outcome, no resubmission, and exactly one job at SwitchPost.
func qualSPSendQueueLost(t *testing.T) {
	r := startSPSubmission(t)
	out := r.sendQueue(t, dropFinalProxy(t, r.addr))

	if out.Dispatches != 1 || !out.Due.Unknown || out.Cancel.State != "canceled" || out.LateCancel != "refused" {
		t.Fatalf("send queue %+v", out)
	}

	deadline := time.Now().Add(10 * time.Second)
	for r.jobs() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}

	if n := r.jobs(); n != 1 {
		t.Fatalf("%d jobs", n)
	}
}

// dropFinalProxy forwards to target and, after the client ended DATA,
// closes both sides before the server's reply reaches the client.
func dropFinalProxy(t *testing.T, target string) string {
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

			go dropFinal(c, target)
		}
	}()

	return l.Addr().String()
}

func dropFinal(c net.Conn, target string) {
	defer func() { _ = c.Close() }()

	s, err := net.Dial("tcp", target)
	if err != nil {
		return
	}

	defer func() { _ = s.Close() }()

	// The session is TLS after STARTTLS, so the end of DATA cannot be
	// read from the bytes. The client's handshake and commands stay far
	// below 8 KiB in total, so the client's bytes pass 8 KiB only inside
	// the 16 KiB message, whatever the read sizes; the server is silent
	// during DATA, so its next bytes after that are the final reply,
	// which never reaches the client. A trigger too
	// early or none at all fails the test (no ErrInData, or accepted);
	// it cannot make it pass.
	var message atomic.Bool

	go func() {
		buf := make([]byte, 64<<10)

		for {
			n, err := s.Read(buf)
			if n > 0 && message.Load() {
				_ = c.Close()
				_ = s.Close()

				return
			}

			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}

			if err != nil {
				_ = c.Close()

				return
			}
		}
	}()

	buf := make([]byte, 64<<10)
	sent := 0

	for {
		n, err := c.Read(buf)
		if sent += n; sent > 8<<10 {
			message.Store(true)
		}

		if n > 0 {
			if _, werr := s.Write(buf[:n]); werr != nil {
				return
			}
		}

		if err != nil {
			return
		}
	}
}

// The process that owns the scheduled submissions is killed while SwitchPost has
// taken one of them and its reply is still out; the records are on ShardPost's RADOS
// store. The next process sends the one due later once, neither of the cancelled
// ones, whichever process cancelled it, and never the open one again: that ends as
// unknown (release gate 7).
func qualSPOwnerRestart(t *testing.T) {
	if os.Getenv("SHARDPOST_TEST_CEPH_MON") == "" {
		t.Skip("needs ShardPost's test cluster")
	}

	r := startSPSubmission(t)
	args := func(cmd, addr string) *exec.Cmd {
		c := exec.Command(r.bin, cmd, "-addr", addr, "-server-name", "mx.example.test", "-user", "relay@example.test",
			"-pass-file", filepath.Join(r.dir, "pass"), "-from", "jmap@example.test", "-to", "unused@example.test", "-msg", filepath.Join(r.dir, "msg"))
		c.Env = r.env

		return c
	}

	first := args("owner-first", holdFinalProxy(t, r.addr))

	var stderr bytes.Buffer // never holds credentials or content

	first.Stderr = &stderr
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}

	for deadline := time.Now().Add(20 * time.Second); r.jobs() == 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}

	_ = first.Process.Kill()
	_ = first.Wait()

	if n := r.jobs(); n != 1 {
		t.Fatalf("%d jobs when the first process was killed\n%s", n, stderr.String())
	}

	second := args("owner-second", r.addr)

	var late bytes.Buffer

	second.Stderr = &late

	raw, err := second.Output()
	if err != nil {
		t.Fatalf("second process: %v\n%s", err, late.String())
	}

	var out struct {
		Dispatches map[string]int `json:"dispatches"`
		Records    map[string]struct {
			State   string `json:"state"`
			Unknown bool   `json:"unknown"`
		} `json:"records"`
	}

	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}

	later, open, undone := out.Records["S0a1"], out.Records["S0c1"], out.Records["S0b2"]
	if len(out.Dispatches) != 1 || out.Dispatches["later@example.test"] != 1 || later.State != "final" || later.Unknown || open.State != "final" || !open.Unknown || undone.State != "canceled" {
		t.Fatalf("after the restart: %+v\n%s", out, late.String())
	}

	if n := r.jobs(); n != 2 {
		t.Fatalf("%d jobs, want the open one and the later one", n)
	}
}

// holdFinalProxy forwards to target and keeps the final reply to a message to itself,
// with both connections open.
func holdFinalProxy(t *testing.T, target string) string {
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

			s, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()

				continue
			}

			t.Cleanup(func() { _ = c.Close(); _ = s.Close() })

			// As in dropFinal: only the message takes more than 8 KiB.
			var message atomic.Bool

			go func() {
				buf, total := make([]byte, 64<<10), 0

				for {
					n, err := c.Read(buf)
					if total += n; total > 8<<10 {
						message.Store(true)
					}

					if _, werr := s.Write(buf[:n]); err != nil || werr != nil {
						return
					}
				}
			}()

			go func() {
				buf := make([]byte, 64<<10)

				for {
					n, err := s.Read(buf)
					if err != nil || message.Load() {
						return
					}

					if _, werr := c.Write(buf[:n]); werr != nil {
						return
					}
				}
			}()
		}
	}()

	return l.Addr().String()
}
