//go:build unix

package deliver

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "dl")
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

var policy = queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour}

type fixture struct {
	t     *testing.T
	dir   string
	st    *filestore.Store
	qsock string
	// retry replaces policy for published jobs when set.
	retry *queue.RetryPolicy
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	return newWrappedFixture(t, func(s queue.Store) queue.Store { return s })
}

// newWrappedFixture serves the queue through wrap's store.
func newWrappedFixture(t *testing.T, wrap func(queue.Store) queue.Store) *fixture {
	t.Helper()

	return newQueueFixture(t, wrap, nil)
}

// newQueueFixture serves the queue through wrap's store with mutate's
// changes to the queue configuration.
func newQueueFixture(t *testing.T, wrap func(queue.Store) queue.Store, mutate func(*service.Config)) *fixture {
	t.Helper()

	f := &fixture{t: t, dir: shortDir(t)}

	// The queue's view of the srsmail routes the tests name (M6.1).
	cfg := service.Config{Instance: "mx1", Retry: policy, IdleRetry: 50 * time.Millisecond,
		SRSModes: map[string]string{"forward": "redirect", "returns": "return"}, SRSMarkers: map[string]string{"forward": "X-Sieve-Redirected-From"}}
	if mutate != nil {
		mutate(&cfg)
	}

	st, err := filestore.Open(filestore.Config{Dir: filepath.Join(f.dir, "spool"), Retry: cfg.Retry})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = st.Close() })

	f.st = st
	f.qsock = filepath.Join(f.dir, "run", QueueSocket)

	in, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(f.dir, "run", "qi.sock")})
	if err != nil {
		t.Fatal(err)
	}

	de, err := ipc.Listen(ipc.ListenConfig{Path: f.qsock})
	if err != nil {
		t.Fatal(err)
	}

	cfg.Store = wrap(st.Contract())

	svc := service.New(cfg)

	serve(t, func(ctx context.Context) { _ = svc.Run(ctx, in, de) })

	return f
}

func (f *fixture) publish(from, content, route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	return f.publishEnv(queue.Envelope{From: from}, content, route, rcpts...)
}

func (f *fixture) publishEnv(e queue.Envelope, content, route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	for _, r := range rcpts {
		e.Recipients = append(e.Recipients, queue.Recipient{Original: r, Effective: r, Route: route})
	}

	acc := queue.NewAcceptanceID()
	if _, err := f.st.Prepare(acc, time.Now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	n, sum, err := f.st.WriteContent(acc, strings.NewReader(content))
	if err != nil {
		f.t.Fatal(err)
	}

	p := policy
	if f.retry != nil {
		p = *f.retry
	}

	qid, err := f.st.Publish(acc, e, n, sum, p)
	if err != nil {
		f.t.Fatal(err)
	}

	return qid
}

// deliverer runs the deliver service until the test ends.
func (f *fixture) deliverer(routes map[string]Route) {
	f.t.Helper()
	f.delivererCfg(routes, nil)
}

func (f *fixture) delivererCfg(routes map[string]Route, mutate func(*Config)) {
	f.t.Helper()

	cfg := Config{
		Instance: "mx1", QueueSocket: f.qsock, QueueUID: ipc.ServerUID(-1), LocalName: "out.example.test", Parallel: 2, Routes: routes,
		Client: func(c *smtp.ClientConfig) { c.DataFinalTimeout = 2 * time.Second },
	}

	if mutate != nil {
		mutate(&cfg)
	}

	svc := New(cfg)

	serve(f.t, func(ctx context.Context) { _ = svc.Run(ctx, ctx) })
}

// waitFinal waits until no recipient of qid is open any more.
func (f *fixture) waitFinal(qid queue.QueueID, settled func(filestore.Job) bool) filestore.Job {
	f.t.Helper()

	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		// Active first: a lease that ends between the two reads leaves an
		// active recipient in j, which the second check refuses.
		idle := len(f.st.Active()) == 0
		j, ok := f.st.Job(qid)

		if ok && idle && !activeIn(j) && settled(j) {
			return j
		}

		time.Sleep(20 * time.Millisecond)
	}

	j, _ := f.st.Job(qid)
	f.t.Fatalf("not settled: %+v", j.Rcpts)

	return j
}

func activeIn(j filestore.Job) bool {
	for _, r := range j.Rcpts {
		if r.State == queue.StateActive {
			return true
		}
	}

	return false
}

// peer is an independent minimal SMTP/LMTP server: it does not use the
// smtp package. rcpt decides each RCPT; final gives the replies after the
// content (one per accepted recipient for LMTP); an empty final closes
// without a reply.
type peer struct {
	lmtp  bool
	rcpt  func(addr string) string
	final func(accepted []string) []string
	// tls offers STARTTLS with this server configuration.
	tls *tls.Config
	// greeting replaces the 220 greeting.
	greeting string
	// requireTLS advertises REQUIRETLS inside TLS; mails records the
	// MAIL commands.
	requireTLS bool
	mails      []string
	hellos     []string
	// dsn advertises DSN; rcpts records the RCPT commands; size
	// advertises SIZE.
	dsn   bool
	size  bool
	rcpts []string
	// limits is a LIMITS line (RFC 9422) to advertise; utf8 advertises
	// SMTPUTF8.
	limits string
	utf8   bool
	// auth is the PLAIN initial response the peer accepts inside TLS
	// ("AUTH PLAIN" offered only then); auths records the AUTH commands.
	auth      string
	auths     []string
	authStall bool // never answer AUTH

	mu       sync.Mutex
	tlsSeen  bool
	messages []string
	dots     int
	conns    int
	// origins advertises XCLIENT and XFORWARD with these attributes;
	// origin records the commands.
	origins string
	origin  []string
	quits   int
}

func (p *peer) listen(t *testing.T, network, addr string) string {
	t.Helper()

	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}

	serve(t, func(ctx context.Context) {
		go func() {
			<-ctx.Done()

			_ = l.Close()
		}()

		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			p.mu.Lock()
			p.conns++
			p.mu.Unlock()

			go p.session(c)
		}
	})

	return l.Addr().String()
}

// rcptLine answers an RCPT command and returns the accepted addresses.
func (p *peer) rcptLine(w func(string), line string, accepted []string) []string {
	p.mu.Lock()
	p.rcpts = append(p.rcpts, strings.TrimRight(line, "\r\n"))
	p.mu.Unlock()

	arg, _, _ := strings.Cut(strings.TrimRight(line, "\r\n")[8:], " ")
	addr := strings.TrimRight(strings.TrimPrefix(arg, "<"), ">")
	rp := p.rcpt(addr)

	if strings.HasPrefix(rp, "250") {
		accepted = append(accepted, addr)
	}

	w(rp)

	return accepted
}

// greet sends the greeting; false ends a session the peer refuses.
func (p *peer) greet(w func(string)) bool {
	if p.greeting != "" {
		w(p.greeting)

		return false
	}

	w("220 peer.example.test ready")

	return true
}

func (p *peer) session(raw net.Conn) {
	defer raw.Close()

	var c = raw

	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	upgraded := false

	if !p.greet(w) {
		return
	}

	var accepted []string

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}

		cmd := strings.ToUpper(strings.TrimRight(line, "\r\n"))

		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "LHLO"):
			p.ehlo(w, upgraded, line)
		case strings.HasPrefix(cmd, "AUTH"):
			p.login(w, line, upgraded)
		case strings.HasPrefix(cmd, "MAIL"):
			accepted = nil

			p.mail(w, cmd)
		case strings.HasPrefix(cmd, "RCPT"):
			accepted = p.rcptLine(w, line, accepted)
		case cmd == "DATA":
			if !p.data(r, w, accepted) {
				return
			}
		case cmd == "STARTTLS" && p.tls != nil && !upgraded:
			w("220 2.0.0 go ahead")

			tc := p.upgrade(raw)
			if tc == nil {
				return
			}

			c, r, upgraded = tc, bufio.NewReader(tc), true
		case cmd == "QUIT":
			p.mu.Lock()
			p.quits++
			p.mu.Unlock()
			w("221 bye")

			return
		default:
			w(p.other(line, cmd))
		}
	}
}

// other answers RSET and, where offered, the origin commands.
func (p *peer) other(line, cmd string) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	switch {
	case cmd == "RSET":
		return "250 2.0.0 ok"
	case p.origins != "" && strings.HasPrefix(cmd, "X"):
		p.origin = append(p.origin, strings.TrimRight(line, "\r\n"))

		if strings.HasPrefix(cmd, "XCLIENT") {
			return "220 again"
		}

		return "250 2.0.0 ok"
	}

	return "500 unknown"
}

// login answers AUTH PLAIN with an initial response.
func (p *peer) login(w func(string), line string, upgraded bool) {
	line = strings.TrimRight(line, "\r\n")

	p.mu.Lock()
	p.auths = append(p.auths, line)
	stall := p.authStall
	p.mu.Unlock()

	if stall {
		return
	}

	if upgraded && p.auth != "" && line == "AUTH PLAIN "+p.auth {
		w("235 2.7.0 ok")

		return
	}

	w("535 5.7.8 credentials invalid")
}

func (p *peer) mail(w func(string), cmd string) {
	p.mu.Lock()
	p.mails = append(p.mails, cmd)
	p.mu.Unlock()

	w("250 2.1.0 ok")
}

// data reads the content and answers; false ends the session.
func (p *peer) data(r *bufio.Reader, w func(string), accepted []string) bool {
	w("354 go")

	if !p.content(r) {
		return false
	}

	replies := p.final(accepted)
	if len(replies) == 0 {
		return false // no reply after the terminator
	}

	for _, rp := range replies {
		w(rp)
	}

	return true
}

func (p *peer) ehlo(w func(string), upgraded bool, line string) {
	p.mu.Lock()
	p.hellos = append(p.hellos, strings.TrimRight(line, "\r\n"))
	p.mu.Unlock()

	w("250-peer.example.test")

	if p.tls != nil && !upgraded {
		w("250-STARTTLS")
	}

	if p.requireTLS && upgraded {
		w("250-REQUIRETLS")
	}

	if p.origins != "" {
		w("250-XCLIENT " + p.origins)
		w("250-XFORWARD " + p.origins)
	}

	if p.dsn {
		w("250-DSN")
	}

	if p.size {
		w("250-SIZE 10485760")
	}

	if p.limits != "" {
		w("250-" + p.limits)
	}

	if p.utf8 {
		w("250-SMTPUTF8")
	}

	if p.auth != "" && upgraded {
		w("250-AUTH PLAIN")
	}

	w("250-8BITMIME")
	w("250-ENHANCEDSTATUSCODES")
	w("250 PIPELINING")
}

// upgrade runs the server side of STARTTLS; nil ends the session.
func (p *peer) upgrade(raw net.Conn) *tls.Conn {
	tc := tls.Server(raw, p.tls)
	if tc.Handshake() != nil {
		return nil
	}

	p.mu.Lock()
	p.tlsSeen = true
	p.mu.Unlock()

	return tc
}

// content reads until the terminator and records the message.
func (p *peer) content(r *bufio.Reader) bool {
	var b strings.Builder

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return false
		}

		if line == ".\r\n" {
			break
		}

		b.WriteString(strings.TrimPrefix(line, "."))
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.messages = append(p.messages, b.String())
	p.dots++

	return true
}

func all(rp string) func([]string) []string {
	return func(acc []string) []string {
		out := make([]string, len(acc))
		for i := range out {
			out[i] = rp
		}

		return out
	}
}

const message = "Subject: synthetic\r\n\r\n.leading dot\r\nbody\r\n"

func TestRelayOverSMTP(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test", "y@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })

	for _, r := range j.Rcpts {
		if r.State != queue.StateRelayed {
			t.Fatalf("state %+v", j.Rcpts)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != message {
		t.Fatalf("peer got %q", p.messages)
	}
}

// LMTP decides each recipient separately.
func TestLMTPPerRecipient(t *testing.T) {
	f := newFixture(t)
	sock := filepath.Join(f.dir, "lmtp.sock")
	p := &peer{lmtp: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func(acc []string) []string {
		out := make([]string, len(acc))
		for i, a := range acc {
			switch {
			case strings.HasPrefix(a, "ok@"):
				out[i] = "250 2.1.5 stored"
			case strings.HasPrefix(a, "full@"):
				out[i] = "452 4.2.2 mailbox full"
			default:
				out[i] = "550 5.1.1 unknown"
			}
		}

		return out
	}}
	p.listen(t, "unix", sock)

	qid := f.publish("a@example.test", message, "mbox", "ok@example.test", "full@example.test", "gone@example.test")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: "unix:" + sock}})

	j := f.waitFinal(qid, func(j filestore.Job) bool {
		return j.Rcpts[0].State.Final() && j.Rcpts[2].State.Final() && j.Rcpts[1].Attempts > 0
	})

	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateDeferred || j.Rcpts[2].State != queue.StateFailed {
		t.Fatalf("states %+v", j.Rcpts)
	}

	if j.Rcpts[2].Code != 550 || j.Rcpts[2].Enhanced != "5.1.1" || !j.Rcpts[2].ReportPending {
		t.Fatalf("failed recipient %+v", j.Rcpts[2])
	}
}

// No reply after the terminator: the outcome is uncertain, never relayed
// and never immediately retried.
func TestNoReplyAfterTerminator(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return nil }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })

	if j.Rcpts[0].State != queue.StateUncertain || !j.Rcpts[0].Due.After(time.Now()) {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// Content that does not match the published digest never reaches the
// terminator at the peer.
func TestCorruptContentNotSent(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")

	path := filepath.Join(f.dir, "spool", "content", string(qid))
	if err := os.WriteFile(path, []byte(strings.Replace(message, "body", "BODY", 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })

	if j.Rcpts[0].State != queue.StateDeferred {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.dots != 0 {
		t.Fatal("corrupt content was terminated at the peer")
	}
}

func TestUnknownRouteAndRefusedConnect(t *testing.T) {
	f := newFixture(t)

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	_ = l.Close()

	q1 := f.publish("a@example.test", message, "missing", "x@remote.test")
	q2 := f.publish("", message, "down", "y@remote.test")
	f.deliverer(map[string]Route{"down": {NextHop: closed}})

	for _, qid := range []queue.QueueID{q1, q2} {
		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
		if j.Rcpts[0].State != queue.StateDeferred {
			t.Fatalf("%s: %+v", qid, j.Rcpts[0])
		}
	}
}

func TestMapResult(t *testing.T) {
	rr := smtp.RecipientResult{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseFinal, Reply: smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}}}

	if r := mapResult(3, rr, false); r.Outcome != "relayed" || r.Recipient != 3 || r.Enhanced != "2.1.5" || r.Reason != "smtp.final" {
		t.Fatalf("%+v", r)
	}

	if r := mapResult(0, rr, true); r.Outcome != "delivered" {
		t.Fatalf("%+v", r)
	}

	rr = smtp.RecipientResult{Outcome: smtp.OutcomePermanent, Local: true, Reply: smtp.Reply{Code: 553}}
	if r := mapResult(0, rr, false); r.Outcome != "failed" || r.Reason != "client.local" {
		t.Fatalf("%+v", r)
	}

	if _, ok := path("no-at-sign", false); ok {
		t.Fatal("address without domain accepted")
	}

	if p, ok := path("", true); !ok || !p.Null {
		t.Fatal("null reverse-path")
	}
}

// The risk is durable before the peer sees the terminator; at the end of
// the shutdown budget an attempt waiting for the final reply closes the
// peer connection and reports uncertain instead of waiting (D5).
func TestRiskAndShutdownBudget(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	sawDot := make(chan bool, 1)

	var qid queue.QueueID

	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string {
		j, _ := f.st.Job(qid)
		sawDot <- j.Rcpts[0].Risk

		<-release

		return nil
	}}

	t.Cleanup(func() { close(release) })

	addr := p.listen(t, "tcp", "127.0.0.1:0")
	qid = f.publish("a@example.test", message, "relay", "x@remote.test")

	svc := New(Config{
		Instance: "mx1", QueueSocket: f.qsock, QueueUID: ipc.ServerUID(-1), LocalName: "out.example.test", Parallel: 1,
		Routes: map[string]Route{"relay": {NextHop: addr}},
		Client: func(c *smtp.ClientConfig) { c.DataFinalTimeout = time.Minute },
	})

	ctx, stop := context.WithCancel(context.Background())
	hard, end := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = svc.Run(ctx, hard)
	}()

	if risk := <-sawDot; !risk {
		t.Fatal("terminator reached the peer before the risk was durable")
	}

	stop()

	t0 := time.Now()

	end()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deliver waited for the final reply past the shutdown budget")
	}

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if j.Rcpts[0].State != queue.StateUncertain || time.Since(t0) > 5*time.Second {
		t.Fatalf("state after the budget %+v", j.Rcpts[0])
	}
}

// Without time for the final replies before the fixed end no risk is
// recorded and the terminator is not sent.
func TestShortLeaseStopsBeforeTerminator(t *testing.T) {
	a := &run{l: queuewire.Lease{FixedEnd: time.Now().Add(resultReserve + finalAllowance - time.Second)}, deadline: time.Now().Add(time.Minute)}

	if err := a.risk(nil, nil); !errors.Is(err, errLeaseShort) {
		t.Fatalf("risk near the fixed end: %v", err)
	}
}

// A refusal names the queue's error code, so a stale report shows as
// such in the log.
func TestRefusalNamesCode(t *testing.T) {
	err := expectOp(ipc.Message{Op: queuewire.OpError, Body: []byte(`{"code":"stale"}`)}, nil, queuewire.OpReported)
	if !errors.Is(err, errQueueRefused) || !strings.HasSuffix(err.Error(), ": stale") {
		t.Fatalf("refusal: %v", err)
	}

	if err := expectOp(ipc.Message{Op: queuewire.OpError}, nil, queuewire.OpReported); err != errQueueRefused { //nolint:errorlint // the bare sentinel
		t.Fatalf("refusal without a code: %v", err)
	}
}

// unavailableOnce refuses the first report as unavailable.
type unavailableOnce struct {
	queue.Store

	refused atomic.Bool
}

func (u *unavailableOnce) Report(ctx context.Context, token queue.Token, results []queue.Result) error {
	if u.refused.CompareAndSwap(false, true) {
		return queue.ErrUnavailable
	}

	return u.Store.Report(ctx, token, results)
}

// A report refused because the store was unavailable is repeated, not
// lost (found by the crash test).
func TestReportRepeatedAfterUnavailable(t *testing.T) {
	u := &unavailableOnce{}
	f := newWrappedFixture(t, func(s queue.Store) queue.Store { u.Store = s; return u })
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if !u.refused.Load() || j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].Attempts != 1 {
		t.Fatalf("after an unavailable report: refused %v, %+v", u.refused.Load(), j.Rcpts[0])
	}

	if !transient(refusal{code: queuewire.CodeUnavail}) || transient(refusal{code: queuewire.CodeStale}) || transient(errQueueRefused) {
		t.Fatal("transient classification")
	}
}

// heldAtRisk refuses the handoff-risk marker as held: a hold arrived
// during the attempt.
type heldAtRisk struct{ queue.Store }

func (heldAtRisk) MarkRisk(context.Context, queue.Token, []int) error { return queue.ErrHeld }

// A hold that arrives before the terminator stops the attempt: the peer
// never sees the terminator and the recipient is deferred, not uncertain
// (ARCHITECTURE §5 "Ongoing handoffs").
func TestHoldStopsBeforeTerminator(t *testing.T) {
	f := newWrappedFixture(t, func(s queue.Store) queue.Store { return heldAtRisk{s} })
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.dots != 0 || j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Risk || j.Rcpts[0].Reason != queue.ReasonHeld {
		t.Fatalf("held at the risk marker: %d terminators, %+v", p.dots, j.Rcpts[0])
	}
}

// TestRouteTLS (M3.4 WP-2a): a verify route delivers over STARTTLS to a
// peer with a certificate for its name; an encrypt route to a peer
// without STARTTLS defers with tls.unavailable and sends nothing; a
// verify route to a peer whose certificate names another host defers.
func TestRouteTLS(t *testing.T) {
	ca := testpki.NewCA(t, "route CA")
	leaf := ca.Server(t, "localhost")
	server := &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}

	f := newFixture(t)
	secure := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued"), tls: server}
	plain := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}

	_, port, _ := net.SplitHostPort(secure.listen(t, "tcp", "127.0.0.1:0"))
	plainAddr := plain.listen(t, "tcp", "127.0.0.1:0")

	verify := &smtp.ClientTLS{Config: &tls.Config{ServerName: "localhost", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
	wrongName := &smtp.ClientTLS{Config: &tls.Config{ServerName: "mx.other.test", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
	encrypt := &smtp.ClientTLS{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, Required: true}

	ok := f.publish("a@example.test", message, "verify", "x@remote.test")
	none := f.publish("a@example.test", message, "encrypt", "y@remote.test")
	bad := f.publish("a@example.test", message, "wrong", "z@remote.test")
	f.deliverer(map[string]Route{
		"verify":  {NextHop: "localhost:" + port, TLS: verify},
		"encrypt": {NextHop: plainAddr, TLS: encrypt},
		"wrong":   {NextHop: "localhost:" + port, TLS: wrongName},
	})

	if j := f.waitFinal(ok, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("verify: %+v", j.Rcpts)
	}

	for qid, reason := range map[queue.QueueID]string{none: queuewire.ReasonTLSUnavailable, bad: "tls.name"} {
		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
		if j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reason {
			t.Errorf("%s: %+v", reason, j.Rcpts[0])
		}
	}

	secure.mu.Lock()
	defer secure.mu.Unlock()

	plain.mu.Lock()
	defer plain.mu.Unlock()

	if !secure.tlsSeen || len(secure.messages) != 1 || len(plain.messages) != 0 {
		t.Fatalf("secure %t %d messages, plain %d", secure.tlsSeen, len(secure.messages), len(plain.messages))
	}
}

// checkSuccessObligation: the DSN-capable hop answers NOTIFY=SUCCESS
// itself; the relay to the plain hop owes the success report (RFC 3461
// §6.2.1, M3.5 WP-3).
func checkSuccessObligation(f *fixture, viaDSN, viaPlain queue.QueueID) {
	f.waitFinal(viaDSN, func(j filestore.Job) bool { return !j.Rcpts[0].ReportPending && !j.Rcpts[1].ReportPending })
	f.waitFinal(viaPlain, func(j filestore.Job) bool { return j.Rcpts[0].ReportPending && !j.Rcpts[1].ReportPending })
}

// TestRelayDSNParameters (M3.5 WP-1, RFC 3461 §5): RET, ENVID, NOTIFY and
// ORCPT from the queue go to a next hop that offers DSN and are left out
// for one that does not; an automatic copy gets NOTIFY=NEVER.
func TestRelayDSNParameters(t *testing.T) {
	f := newFixture(t)
	dsnPeer := &peer{dsn: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	plainPeer := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	routes := map[string]Route{"dsn": {NextHop: dsnPeer.listen(t, "tcp", "127.0.0.1:0")}, "plain": {NextHop: plainPeer.listen(t, "tcp", "127.0.0.1:0")}}

	env := func(route string) queue.Envelope {
		return queue.Envelope{From: "a@example.test", Ret: "HDRS", EnvID: "QQ+2B1", Recipients: []queue.Recipient{
			{Original: "x@remote.test", Effective: "x@remote.test", Route: route, Via: []queue.Via{{Origin: 0, Address: "x@remote.test", Notify: "SUCCESS,FAILURE", ORCPT: "rfc822;x@remote.test"}}},
			{Original: "x@remote.test", Effective: "arch@remote.test", Route: route, Via: []queue.Via{{Origin: 0, Address: "x@remote.test", Hidden: true, RuleID: "r"}}},
		}}
	}

	q1 := f.publishEnv(env("dsn"), message, "")
	q2 := f.publishEnv(env("plain"), message, "")
	f.deliverer(routes)

	for _, q := range []queue.QueueID{q1, q2} {
		f.waitFinal(q, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })
	}

	checkSuccessObligation(f, q1, q2)

	dsnPeer.mu.Lock()
	defer dsnPeer.mu.Unlock()

	plainPeer.mu.Lock()
	defer plainPeer.mu.Unlock()

	rcpts := strings.Join(dsnPeer.rcpts, "\n")
	if len(dsnPeer.mails) != 2 || !strings.Contains(dsnPeer.mails[0], " RET=HDRS ENVID=QQ+2B1") ||
		!strings.Contains(rcpts, "RCPT TO:<x@remote.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;x@remote.test") ||
		!strings.Contains(rcpts, "RCPT TO:<arch@remote.test> NOTIFY=NEVER") {
		t.Errorf("DSN peer: %q %q", dsnPeer.mails, dsnPeer.rcpts)
	}

	// A copy leaves with the null reverse-path at either hop; the visible
	// recipient keeps the sender.
	for name, mails := range map[string][]string{"dsn": dsnPeer.mails, "plain": plainPeer.mails} {
		if !slices.ContainsFunc(mails, func(m string) bool { return strings.HasPrefix(m, "MAIL FROM:<>") }) ||
			!slices.ContainsFunc(mails, func(m string) bool { return strings.HasPrefix(m, "MAIL FROM:<A@EXAMPLE.TEST>") }) {
			t.Errorf("%s reverse-paths: %q", name, mails)
		}
	}

	for _, l := range append(slices.Clone(plainPeer.mails), plainPeer.rcpts...) {
		if strings.Contains(l, "NOTIFY") || strings.Contains(l, "RET=") || strings.Contains(l, "ENVID") || strings.Contains(l, "ORCPT") {
			t.Errorf("plain peer got DSN parameters: %q", l)
		}
	}
}

// TestTemporaryReplies: smtp.temporary_replies retries a matching
// permanent reply of the next hop as temporary, with temporary codes;
// other permanent replies and local refusals stay permanent.
func TestTemporaryReplies(t *testing.T) {
	exprs := temporaryReplies([]string{`^data 5\d\d 5\.5\.0 Protocol error`})
	proto := smtp.RecipientResult{Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseContent, Reply: smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 0}, Lines: []string{"5.5.0 Protocol error: bare LF"}}}

	if got := soften(proto, exprs); got.Outcome != smtp.OutcomePermanent {
		t.Errorf("content phase matched a data expression: %+v", got)
	}

	proto.Phase = smtp.PhaseData

	got := soften(proto, exprs)
	if got.Outcome != smtp.OutcomeTemporary || got.Reply.Code != 454 || got.Reply.Enhanced.String() != "4.5.0" {
		t.Errorf("softened: %+v", got)
	}

	if r := mapResult(0, got, false); r.Outcome != "deferred" || r.Code != 454 || r.Enhanced != "4.5.0" {
		t.Errorf("result: %+v", r)
	}

	for name, rr := range map[string]smtp.RecipientResult{
		"other text": {Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseData, Reply: smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 0}, Lines: []string{"5.5.0 Mailbox unavailable"}}},
		"local":      {Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseData, Local: true, Reply: proto.Reply},
		"temporary":  {Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseData, Reply: smtp.Reply{Code: 451, Lines: []string{"Protocol error"}}},
	} {
		if got := soften(rr, exprs); got.Outcome != rr.Outcome || got.Reply.Code != rr.Reply.Code {
			t.Errorf("%s changed: %+v", name, got)
		}
	}

	if got := soften(proto, nil); got.Outcome != smtp.OutcomePermanent {
		t.Error("softened without expressions")
	}

	routes, err := buildRoutes(config.Config{Routes: map[string]config.Route{"relay": {NextHop: "relay.example.test:25", TLSPolicy: "none", TemporaryReplies: []string{"^final 554 "}}}}, config.Instance{}, nil)
	if err != nil || len(routes["relay"].Temporary) != 1 {
		t.Errorf("route expressions: %v %v", routes["relay"].Temporary, err)
	}

	// Over the wire: the peer's 554 after the content is retried.
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"554 5.5.0 Protocol error: bare LF"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.deliverer(map[string]Route{"relay": {NextHop: addr, Temporary: temporaryReplies([]string{`^final 554 5\.5\.0 Protocol error`})}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if j.Rcpts[0].State != queue.StateDeferred {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// TestReplyFacts: a local refusal has its own reason, and what the stored reply no
// longer says stays in the evidence.
func TestReplyFacts(t *testing.T) {
	rr := smtp.RecipientResult{Outcome: smtp.OutcomePermanent, Local: true, Reply: smtp.Reply{Code: 554}}

	rr.Reply.Enhanced = smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 3}
	if r := mapResult(0, rr, false); r.Reason != "client.eight_bit" {
		t.Fatalf("%+v", r)
	}

	// An enhanced code of another class never makes a success a failure.
	odd := smtp.RecipientResult{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseFinal, Reply: smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, EnhancedMismatch: true}}
	if r := mapResult(0, odd, false); r.Outcome != "relayed" || r.Enhanced != "" || replyFacts(odd, odd) != " enhanced=mismatch" {
		t.Fatalf("%+v %q", r, replyFacts(odd, odd))
	}

	hard := smtp.RecipientResult{Outcome: smtp.OutcomePermanent, Reply: smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"5.7.1 greylisted"}}}
	if got := replyFacts(hard, soften(hard, []*regexp.Regexp{regexp.MustCompile("greylisted")})); got != " observed=550/5.7.1" {
		t.Fatalf("softened: %q", got)
	}
}
