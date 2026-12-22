//go:build shardpostqual

package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

// M4.1 WP-2: SwitchPost's LMTP delivery against ShardPost's own LMTP
// front-end and delivery service (contrib/shardpost-qual, make
// shardpost-qual). SWITCHPOST_SPQUAL names the qualification server built
// from a ShardPost revision; it keeps mail in ShardPost's in-memory
// store. Every address and message is synthetic.

// spServer is one running qualification server.
type spServer struct {
	sock, dump string
	out        *bytes.Buffer
	cmd        *exec.Cmd
	args       []string
}

// stop ends the server, with SIGKILL (nothing of its shutdown runs) or
// with SIGINT, and removes the sockets it leaves.
func (s *spServer) stop(sig os.Signal) {
	_ = s.cmd.Process.Signal(sig)
	_ = s.cmd.Wait()
	_ = os.Remove(s.sock)
	_ = os.Remove(s.dump)
}

// restart starts the server again on the same sockets and settings.
func (s *spServer) restart(t *testing.T) {
	t.Helper()
	s.run(t)
}

// startShardPost starts the server with ShardPost's header settings
// server.lmtp_delivered_to and server.lmtp_return_path.
func startShardPost(t *testing.T, deliveredTo string, returnPath bool, extra ...string) *spServer {
	t.Helper()

	bin := os.Getenv("SWITCHPOST_SPQUAL")
	if bin == "" {
		t.Skip("SWITCHPOST_SPQUAL is not set; run make shardpost-qual")
	}

	dir := shortDir(t)
	s := &spServer{sock: filepath.Join(dir, "lmtp.sock"), dump: filepath.Join(dir, "dump.sock"), out: &bytes.Buffer{}}
	rp := "-return-path=false"

	if returnPath {
		rp = "-return-path=true"
	}

	s.args = append([]string{bin, "-socket", s.sock, "-dump", s.dump, "-delivered-to", deliveredTo, rp}, extra...)
	s.run(t)

	return s
}

// run starts the server process and waits for its LMTP socket.
func (s *spServer) run(t *testing.T) {
	t.Helper()

	cmd := exec.Command(s.args[0], s.args[1:]...)
	cmd.Stdout, cmd.Stderr = s.out, s.out
	s.cmd = cmd

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Signal(os.Interrupt)
			_ = cmd.Wait()
		}

		if t.Failed() {
			t.Logf("shardpost log:\n%s", s.out)
		}
	})

	for range 200 {
		if c, err := net.Dial("unix", s.sock); err == nil {
			_ = c.Close()

			return
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatalf("shardpost did not start:\n%s", s.out)
}

// stored returns the messages in user's INBOX.
func (s *spServer) stored(t *testing.T, user string) []string {
	t.Helper()

	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", s.dump)
	}}}

	resp, err := c.Get("http://spqual/messages?user=" + user)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var out []string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}

	return out
}

// fieldValues are the values of the header fields called name in msg.
func fieldValues(msg, name string) []string {
	head, _, _ := strings.Cut(msg, "\r\n\r\n")

	var out []string

	for _, line := range strings.Split(head, "\r\n") {
		if n, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(n, name) {
			out = append(out, strings.TrimSpace(v))
		}
	}

	return out
}

// qualMessage is the synthetic content; loopMessage already names
// box@example.test in a Delivered-To field.
const (
	qualMessage = "Return-Path: <forged@example.test>\r\nFrom: a@example.test\r\nSubject: qualification\r\n\r\nbody\r\n"
	loopMessage = "Delivered-To: box@example.test\r\nSubject: loop\r\n\r\nbody\r\n"
)

// qualEnv is a message from sender to rcpts given as original=effective,
// with NOTIFY=SUCCESS,FAILURE for every recipient.
func qualEnv(sender string, pairs ...string) queue.Envelope {
	e := queue.Envelope{From: sender}

	for i, p := range pairs {
		o, eff, _ := strings.Cut(p, "=")
		e.Recipients = append(e.Recipients, queue.Recipient{Original: o, Effective: eff, Route: "mbox",
			Via: []queue.Via{{Origin: i, Address: o, Notify: "SUCCESS,FAILURE"}}})
	}

	return e
}

// checkStates compares the final states, codes and success report duty.
func checkStates(t *testing.T, j filestore.Job, want map[int]string) {
	t.Helper()

	for i, w := range want {
		r := j.Rcpts[i]
		got := string(r.State)

		if r.Enhanced != "" {
			got += " " + r.Enhanced
		}

		if got != w {
			t.Errorf("recipient %d: %q, want %q (%+v)", i, got, w, r)
		}

		// A success report is owed for a confirmed final delivery only.
		if r.ReportPending != (r.State == queue.StateDelivered || r.State == queue.StateFailed) {
			t.Errorf("recipient %d: report pending %v in state %s", i, r.ReportPending, r.State)
		}
	}
}

// TestShardPostQualification runs both header pairings of ARCHITECTURE
// "Final delivery and delivery headers per route" against ShardPost.
func TestShardPostQualification(t *testing.T) {
	t.Run("switchpost delivered-to", qualSwitchPostHeaders)
	t.Run("switchpost loop check", qualSwitchPostLoop)
	t.Run("switchpost return-path", qualSwitchPostReturnPath)
	t.Run("retry", qualRetry)
	t.Run("shardpost defaults", qualShardPostHeaders)
	t.Run("shardpost loop check", qualShardPostLoop)
	t.Run("disconnect after first result", qualDisconnect)
	t.Run("chunking and reuse", qualChunkingReuse)
	t.Run("ceph restart", qualCephRestart)
	t.Run("ceph restart after a partial result", qualCephPartial)
}

// M4.5f (moved from M4.1): a mailbox record that SwitchPost confirmed
// survives a restart of ShardPost on its RADOS store, after a graceful
// stop and after SIGKILL, and is stored once. run.sh starts ShardPost's
// own single-node test cluster (hack/ceph-test-cluster.sh, in-memory
// OSD) in the test container; the store outlives the server process,
// not the container.
func qualCephRestart(t *testing.T) {
	if os.Getenv("SHARDPOST_TEST_CEPH_MON") == "" {
		t.Skip("no ShardPost test cluster; run make shardpost-qual")
	}

	// The cluster lives as long as the test container: one run, one
	// mailbox.
	const box = "cephbox"

	sp := startShardPost(t, "none", true, "-ceph")
	f := newFixture(t)
	first := f.publishEnv(qualEnv("a@example.test", "r@example.test="+box+"@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true}}}, nil)

	j := f.waitFinal(first, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	checkStates(t, j, map[int]string{0: "delivered 2.0.0"})

	// SIGKILL right after the confirmed final reply: nothing of the
	// server's shutdown runs.
	sp.stop(os.Kill)
	sp.restart(t)

	if got := sp.stored(t, box); len(got) != 1 || len(fieldValues(got[0], "Delivered-To")) != 1 {
		t.Fatalf("after SIGKILL: %d messages", len(got))
	}

	second := f.publishEnv(qualEnv("a@example.test", "r@example.test="+box+"@example.test"), qualMessage, "")

	j = f.waitFinal(second, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	checkStates(t, j, map[int]string{0: "delivered 2.0.0"})

	// A graceful stop and a third process see both records, once each.
	sp.stop(os.Interrupt)
	sp.restart(t)

	if got := sp.stored(t, box); len(got) != 2 {
		t.Fatalf("after restart: %d messages", len(got))
	}
}

// Release gate 2: one transaction ends with a stored copy for one
// recipient and a temporary failure for the other, and ShardPost is
// killed. After its restart the retry goes to the deferred recipient only;
// each mailbox on the RADOS store holds one copy with its own fields.
func qualCephPartial(t *testing.T) {
	if os.Getenv("SHARDPOST_TEST_CEPH_MON") == "" {
		t.Skip("no ShardPost test cluster; run make shardpost-qual")
	}

	sp := startShardPost(t, "none", true, "-ceph", "-fail-user", "cephlate")
	retry := queue.RetryPolicy{InitialInterval: 3 * time.Second, MaxInterval: 3 * time.Second, MaxAttempts: 20, MaxAge: time.Hour}
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = retry })
	f.retry = &retry
	qid := f.publishEnv(qualEnv("a@example.test", "k@example.test=cephok@example.test", "l@example.test=cephlate@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true}}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].Attempts > 0 })
	checkStates(t, j, map[int]string{0: "delivered 2.0.0", 1: "deferred 4.3.0"})

	sp.stop(os.Kill)

	sp.args = sp.args[:len(sp.args)-2] // without -fail-user
	sp.restart(t)

	j = f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[1].State.Final() })
	checkStates(t, j, map[int]string{0: "delivered 2.0.0", 1: "delivered 2.0.0"})

	if j.Rcpts[0].Attempts != 1 {
		t.Errorf("the delivered recipient was tried %d times", j.Rcpts[0].Attempts)
	}

	for _, box := range []string{"cephok", "cephlate"} {
		got := sp.stored(t, box)
		if len(got) != 1 {
			t.Errorf("%s holds %d messages", box, len(got))

			continue
		}

		if to := fieldValues(got[0], "Delivered-To"); len(to) != 1 || to[0] != box+"@example.test" {
			t.Errorf("%s: Delivered-To %q", box, to)
		}
	}
}

// Pairing 1: SwitchPost adds Delivered-To and X-Original-To,
// ShardPost adds Return-Path (server.lmtp_delivered_to: none).
func qualSwitchPostHeaders(t *testing.T) {
	sp := startShardPost(t, "none", true)
	f := newFixture(t)
	qid := f.publishEnv(qualEnv("a@example.test", "alias@example.test=box@example.test", "ok@example.test=ok@example.test",
		"full@example.test=full@example.test", "reject@example.test=reject@example.test", "temp@example.test=temp@example.test"), qualMessage, "")
	null := f.publishEnv(qualEnv("", "n@example.test=other@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true}}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[2].State.Final() && j.Rcpts[3].State.Final() && j.Rcpts[4].Attempts > 0
	})
	checkStates(t, j, map[int]string{0: "delivered 2.0.0", 1: "delivered 2.0.0", 2: "failed 5.2.2", 3: "failed 5.7.1", 4: "deferred 4.3.0"})

	box := sp.stored(t, "box")
	if len(box) != 1 {
		t.Fatalf("box: %d messages", len(box))
	}

	for name, want := range map[string]string{"Return-Path": "<a@example.test>", "Delivered-To": "box@example.test", "X-Original-To": "alias@example.test"} {
		if got := fieldValues(box[0], name); len(got) != 1 || got[0] != want {
			t.Errorf("box %s: %q, want one %q", name, got, want)
		}
	}

	if strings.Contains(box[0], "ok@") {
		t.Error("box copy names another recipient")
	}

	f.waitFinal(null, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	if got := sp.stored(t, "other"); len(got) != 1 || len(fieldValues(got[0], "Return-Path")) != 1 || fieldValues(got[0], "Return-Path")[0] != "<>" {
		t.Errorf("null sender copy: %q", got)
	}
}

// SwitchPost refuses a looping message before ShardPost sees it.
func qualSwitchPostLoop(t *testing.T) {
	sp := startShardPost(t, "none", true)
	f := newFixture(t)
	loop := f.publishEnv(qualEnv("a@example.test", "l@example.test=box@example.test"), loopMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true}}}, nil)

	lj := f.waitFinal(loop, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if r := lj.Rcpts[0]; r.State != queue.StateFailed || r.Enhanced != "5.4.6" {
		t.Errorf("loop: %+v", r)
	}

	if n := len(sp.stored(t, "box")); n != 0 {
		t.Errorf("loop copy stored: box has %d messages", n)
	}
}

// Pairing 2: ShardPost's defaults add both fields; SwitchPost adds
// none and sends the recipients in one transaction with mixed final
// replies.
func qualShardPostHeaders(t *testing.T) {
	sp := startShardPost(t, "final", true)
	f := newFixture(t)
	qid := f.publishEnv(qualEnv("a@example.test", "alias@example.test=box@example.test", "ok@example.test=ok@example.test",
		"full@example.test=full@example.test", "reject@example.test=reject@example.test", "temp@example.test=temp@example.test"), qualMessage, "")
	null := f.publishEnv(qualEnv("", "n@example.test=other@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[2].State.Final() && j.Rcpts[3].State.Final() && j.Rcpts[4].Attempts > 0
	})
	checkStates(t, j, map[int]string{0: "delivered 2.0.0", 1: "delivered 2.0.0", 2: "failed 5.2.2", 3: "failed 5.7.1", 4: "deferred 4.3.0"})

	box := sp.stored(t, "box")
	if len(box) != 1 {
		t.Fatalf("box: %d messages", len(box))
	}

	for name, want := range map[string]string{"Return-Path": "<a@example.test>", "Delivered-To": "box@example.test"} {
		if got := fieldValues(box[0], name); len(got) != 1 || got[0] != want {
			t.Errorf("box %s: %q, want one %q", name, got, want)
		}
	}

	f.waitFinal(null, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	if got := sp.stored(t, "other"); len(got) != 1 || len(fieldValues(got[0], "Return-Path")) != 1 || fieldValues(got[0], "Return-Path")[0] != "<>" {
		t.Errorf("null sender copy: %q", got)
	}
}

// ShardPost inserts Delivered-To without a loop check (observed at
// the qualified revision): with its defaults a looping message is
// stored with a second Delivered-To. Pairing 1 is the one that checks.
func qualShardPostLoop(t *testing.T) {
	sp := startShardPost(t, "final", true)
	f := newFixture(t)
	qid := f.publishEnv(qualEnv("a@example.test", "box@example.test=box@example.test"), loopMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock}}, nil)

	f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	box := sp.stored(t, "box")
	if len(box) != 1 {
		t.Fatalf("box: %d messages", len(box))
	}

	// Two fields pin the observed behavior: a ShardPost that adds the
	// check fails here, and the documentation is then updated.
	got := fieldValues(box[0], "Delivered-To")
	t.Logf("ShardPost Delivered-To fields on a looping message: %q", got)

	if len(got) != 2 {
		t.Errorf("ShardPost loop behavior changed: Delivered-To %q", got)
	}
}

// Pairing 1 with SwitchPost owning Return-Path as well (ShardPost with
// server.lmtp_return_path: false): one Return-Path, the forged one gone,
// for a normal and a null sender; two aliases of one mailbox, as receive
// keeps them apart on an X-Original-To route, give two copies.
func qualSwitchPostReturnPath(t *testing.T) {
	sp := startShardPost(t, "none", false)
	f := newFixture(t)
	qid := f.publishEnv(qualEnv("a@example.test", "team@example.test=box@example.test", "crew@example.test=box@example.test"), qualMessage, "")
	null := f.publishEnv(qualEnv("", "n@example.test=other@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true, ReturnPath: true}}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })
	checkStates(t, j, map[int]string{0: "delivered 2.0.0", 1: "delivered 2.0.0"})

	box := sp.stored(t, "box")
	if len(box) != 2 {
		t.Fatalf("box: %d messages", len(box))
	}

	seen := map[string]bool{}

	for _, m := range box {
		rp, dt, ot := fieldValues(m, "Return-Path"), fieldValues(m, "Delivered-To"), fieldValues(m, "X-Original-To")
		if len(rp) != 1 || rp[0] != "<a@example.test>" || len(dt) != 1 || dt[0] != "box@example.test" || len(ot) != 1 {
			t.Fatalf("copy fields %q %q %q", rp, dt, ot)
		}

		seen[ot[0]] = true

		if strings.Contains(m, "forged@") {
			t.Error("forged Return-Path kept")
		}
	}

	if !seen["team@example.test"] || !seen["crew@example.test"] {
		t.Errorf("X-Original-To %v", seen)
	}

	f.waitFinal(null, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	if got := sp.stored(t, "other"); len(got) != 1 || len(fieldValues(got[0], "Return-Path")) != 1 || fieldValues(got[0], "Return-Path")[0] != "<>" {
		t.Errorf("null sender copy: %q", got)
	}
}

// A temporary failure at ShardPost is retried with a copy built anew from
// the queued original: one stored copy with one set of fields.
func qualRetry(t *testing.T) {
	sp := startShardPost(t, "none", true)
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.OneRecipient = map[string]bool{"mbox": true}
		c.Retry = fastRetry
	})
	f.retry = &fastRetry
	qid := f.publishEnv(qualEnv("a@example.test", "f@example.test=flaky@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true}}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if r := j.Rcpts[0]; r.State != queue.StateDelivered || r.Attempts != 2 {
		t.Fatalf("recipient %+v", r)
	}

	got := sp.stored(t, "flaky")
	if len(got) != 1 || len(fieldValues(got[0], "Delivered-To")) != 1 || len(fieldValues(got[0], "X-Original-To")) != 1 || len(fieldValues(got[0], "Return-Path")) != 1 {
		t.Fatalf("stored %q", got)
	}
}

// The connection breaks after the first final reply: the confirmed
// recipient is delivered, the other one is uncertain and not sent
// again blindly.
func qualDisconnect(t *testing.T) {
	sp := startShardPost(t, "final", true)
	proxy := cutProxy(t, sp.sock)
	f := newFixture(t)
	qid := f.publishEnv(qualEnv("a@example.test", "ok@example.test=ok@example.test", "box@example.test=box@example.test"), qualMessage, "")
	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + proxy}}, nil)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].Attempts > 0 })
	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateUncertain {
		t.Fatalf("states %+v", j.Rcpts)
	}

	if !j.Rcpts[1].Due.After(time.Now().Add(30 * time.Second)) {
		t.Errorf("uncertain recipient due again at once: %+v", j.Rcpts[1])
	}

	// The confirmed recipient owes its success report, the uncertain one
	// none; ShardPost stored the confirmed copy once.
	if !j.Rcpts[0].ReportPending || j.Rcpts[1].ReportPending {
		t.Errorf("report duty %+v", j.Rcpts)
	}

	if n := len(sp.stored(t, "ok")); n != 1 {
		t.Errorf("ok: %d messages", n)
	}

	t.Logf("box after the cut: %d messages (ShardPost delivers before it answers)", len(sp.stored(t, "box")))
}

// cutProxy listens on a Unix socket, forwards to target and closes both
// sides after the first server line that follows the end of DATA.
func cutProxy(t *testing.T, target string) string {
	t.Helper()

	path := filepath.Join(shortDir(t), "cut.sock")

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			go cutConn(c, target)
		}
	}()

	return path
}

func cutConn(c net.Conn, target string) {
	defer c.Close()

	s, err := net.Dial("unix", target)
	if err != nil {
		return
	}
	defer s.Close()

	var (
		mu      sync.Mutex
		dataEnd bool
		tail    []byte
	)

	go func() {
		buf := make([]byte, 4096)

		for {
			n, err := c.Read(buf)
			if n > 0 {
				mu.Lock()

				tail = append(tail, buf[:n]...)
				if bytes.Contains(tail, []byte("\r\n.\r\n")) {
					dataEnd = true
				}

				if len(tail) > 8 {
					tail = tail[len(tail)-8:]
				}
				mu.Unlock()

				_, _ = s.Write(buf[:n])
			}

			if err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 1)

	for {
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}

		mu.Lock()
		cut := dataEnd && buf[0] == '\n'
		mu.Unlock()

		_, _ = c.Write(buf)

		if cut {
			return
		}
	}
}

// M11.1 and M11.2: ShardPost takes content in BDAT chunks, more than one
// for a large message, and several transactions on one connection; each
// message is stored once and whole.
func qualChunkingReuse(t *testing.T) {
	sp := startShardPost(t, "final", true)
	f := newFixture(t)
	big := "Subject: big\r\n\r\n" + strings.Repeat(".a line that begins with a dot\r\n", 20000)

	var (
		ids []queue.QueueID
		mu  sync.Mutex
		all []*verbConn
	)

	for _, m := range []string{qualMessage, big, qualMessage} {
		ids = append(ids, f.publishEnv(qualEnv("a@example.test", "box@example.test=box@example.test"), m, ""))
	}

	f.delivererCfg(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sp.sock, Chunking: true,
		Reuse: config.ConnectionReuse{Enabled: true, MaxTransactions: 50}}}, func(c *Config) {
		c.Parallel = 1
		c.Dial = func(ctx context.Context, nw, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, nw, addr)
			if err != nil {
				return nil, err
			}

			mu.Lock()
			defer mu.Unlock()

			v := &verbConn{Conn: conn}
			all = append(all, v)

			return v, nil
		}
	})

	for _, id := range ids {
		checkStates(t, f.waitFinal(id, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }), map[int]string{0: "delivered 2.0.0"})
	}

	mu.Lock()
	defer mu.Unlock()

	if len(all) != 1 || all[0].bdat.Load() != 5 {
		t.Errorf("%d connections, %d chunks on the first; want 1 and 5", len(all), all[0].bdat.Load())
	}

	box := sp.stored(t, "box")
	if len(box) != 3 || !slices.ContainsFunc(box, func(m string) bool { return strings.HasSuffix(m, big) }) {
		t.Errorf("%d messages stored, or the large one is not whole", len(box))
	}
}

// verbConn counts the BDAT commands with content.
type verbConn struct {
	net.Conn

	bdat atomic.Int32
}

func (c *verbConn) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("BDAT ")) && !bytes.HasPrefix(p, []byte("BDAT 0 ")) {
		c.bdat.Add(1)
	}

	return c.Conn.Write(p)
}
