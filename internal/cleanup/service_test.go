//go:build unix

package cleanup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "cl")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

// serve runs fn as a goroutine until the test ends.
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

// realQueue starts the queue role's service on a file store.
func realQueue(t *testing.T, dir string) (string, *filestore.Store) {
	t.Helper()

	return realQueueWith(t, dir, 0)
}

// realQueueWith runs a queue whose request timeout is request (zero: the
// default).
func realQueueWith(t *testing.T, dir string, request time.Duration) (string, *filestore.Store) {
	t.Helper()

	st, err := filestore.Open(filestore.Config{
		Dir: filepath.Join(dir, "spool"), MaxBytes: 1 << 20,
		Retry: queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = st.Close() })

	path := filepath.Join(dir, "run", "qi.sock")

	in, err := ipc.Listen(ipc.ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}

	de, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(dir, "run", "qd.sock")})
	if err != nil {
		t.Fatal(err)
	}

	svc := service.New(service.Config{Store: st.Contract(), Instance: "mx1", RequestTimeout: request, Retry: queue.RetryPolicy{InitialInterval: time.Minute, MaxInterval: time.Hour, MaxAttempts: 3, MaxAge: time.Hour}})

	serve(t, func(ctx context.Context) { _ = svc.Run(ctx, in, de) })

	return path, st
}

type fixture struct {
	t      *testing.T
	svc    *Service
	sock   string
	cfg    Config
	errors chan string
}

func newCleanup(t *testing.T, dir, queueSock string, adjust func(*Config)) *fixture {
	t.Helper()

	f := &fixture{t: t, sock: filepath.Join(dir, "run", "cleanup.sock"), errors: make(chan string, 100)}
	f.cfg = Config{
		Instance: "mx1", Hostname: "mx.example.test", QueueSocket: queueSock, QueueUID: ipc.ServerUID(-1),
		Parallel: 4, Waiting: 4, Wait: time.Second, MaxConcurrent: 4, MaxRecipients: 10,
		HandoffTimeout: 2 * time.Second, RetryInterval: 20 * time.Millisecond,
		OnError: func(component string, _ error) { f.errors <- component },
	}

	if adjust != nil {
		adjust(&f.cfg)
	}

	svc, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	f.svc = svc

	l, err := ipc.Listen(ipc.ListenConfig{Path: f.sock})
	if err != nil {
		t.Fatal(err)
	}

	serve(t, func(ctx context.Context) { _ = svc.Run(ctx, l) })

	return f
}

// receiver is a test peer in receive's place.
type receiver struct {
	t *testing.T
	c *ipc.Conn
	// dkim2 is the end frame's report of DKIM2 fields as received.
	dkim2 bool
}

func (f *fixture) dial() *receiver {
	f.t.Helper()

	c, err := ipc.Dial(context.Background(), f.sock, time.Second, ipc.ServerUID(-1))
	if err != nil {
		f.t.Fatal(err)
	}

	if _, err := ipc.ClientHandshake(c, time.Now(), time.Second, ipc.Hello{Role: cleanupwire.RoleReceive, Instance: "mx1"}); err != nil {
		f.t.Fatal(err)
	}

	f.t.Cleanup(func() { _ = c.Close() })

	return &receiver{t: f.t, c: c}
}

func begin(rcpts ...string) cleanupwire.Begin {
	b := cleanupwire.Begin{
		ClientAddress: "192.0.2.7", Helo: "client.example.test", Protocol: "ESMTP",
		From: "sender@example.test", Deadline: time.Now().Add(5 * time.Second),
	}
	for _, r := range rcpts {
		b.Recipients = append(b.Recipients, cleanupwire.Recipient{Original: r, Effective: r, Route: "local"})
	}

	return b
}

func (r *receiver) send(op string, body any) {
	r.t.Helper()

	if err := r.c.WriteMessage(op, body); err != nil {
		r.t.Fatal(err)
	}

	if err := r.c.Flush(); err != nil {
		r.t.Fatal(err)
	}
}

func (r *receiver) read() ipc.Message {
	r.t.Helper()

	_ = r.c.SetDeadline(time.Now().Add(10 * time.Second))

	m, err := r.c.ReadMessage()
	if err != nil {
		r.t.Fatalf("read: %v", err)
	}

	return m
}

func (r *receiver) errCode(m ipc.Message) string {
	var e cleanupwire.Error

	if m.Op != cleanupwire.OpError || ipc.DecodeBody(m, &e) != nil {
		r.t.Fatalf("want error, got %q", m.Op)
	}

	return e.Code
}

// content sends body and the end frame; a wrong length breaks the end.
func (r *receiver) content(body string, skew int64) {
	r.t.Helper()

	if err := r.c.WriteContent([]byte(body)); err != nil {
		r.t.Fatal(err)
	}

	sum := sha256.Sum256([]byte(body))
	r.send(cleanupwire.OpEnd, cleanupwire.End{Length: int64(len(body)) + skew, SHA256: hex.EncodeToString(sum[:]), DKIM2: r.dkim2})
}

const message = "Subject: synthetic\r\n\r\nbody\r\n"

// readAll reads stored content the way a deliver worker does: under a
// lease.
func readAll(t *testing.T, st *filestore.Store, qid string) string {
	t.Helper()

	for _, c := range st.Candidates(100) {
		if string(c.QID) != qid {
			continue
		}

		l, err := st.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		rc, _, _, err := st.OpenContent(queue.Token(l.Token))
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()

		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}

	t.Fatalf("no candidate for %s", qid)

	return ""
}

func TestReleaseThroughQueue(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	for i, rcpts := range [][]string{{"one@example.test"}, {"a@example.test", "b@example.test"}} {
		r.send(cleanupwire.OpBegin, begin(rcpts...))

		m := r.read()
		if m.Op != cleanupwire.OpReady {
			t.Fatalf("%d: begin: %q", i, m.Op)
		}

		r.content(message, 0)

		m = r.read()

		var rel cleanupwire.Released
		if m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
			t.Fatalf("%d: outcome %q", i, m.Op)
		}

		got := readAll(t, st, rel.QueueID)
		if !strings.HasSuffix(got, message) || !strings.HasPrefix(got, "Received: from client.example.test ([192.0.2.7])\r\n\tby mx.example.test with ESMTP id "+rel.QueueID) {
			t.Fatalf("%d: stored content %q", i, got)
		}

		// "for" names a single recipient only (RFC 5321 §7.2).
		if hasFor := strings.Contains(got, "\tfor <one@example.test>;"); hasFor != (len(rcpts) == 1) {
			t.Fatalf("%d: for clause: %q", i, got)
		}

		if j, ok := st.Job(queue.QueueID(rel.QueueID)); !ok || len(j.Rcpts) != len(rcpts) {
			t.Fatalf("%d: job %+v", i, j)
		}
	}
}

// TestPartHeaderUTF8 (RFC 6532 §3.7, M4.3 WP-1): a UTF-8 header field
// of a body part marks the job like one in the message's own header, so
// deliver never downgrades it to a peer without SMTPUTF8; UTF-8 in a
// body does not.
func TestPartHeaderUTF8(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	part := func(field string) string {
		return "From: a@example.test\r\nContent-Type: multipart/mixed; boundary=xx\r\n\r\n--xx\r\n" + field + "\r\n\r\nb\u00fcdy\r\n--xx--\r\n"
	}

	for body, want := range map[string]bool{
		part("Content-Type: text/plain"):                                 false,
		part("Content-Disposition: attachment; filename=\"\u00fc.txt\""): true,
		part("Content-Type: application/pdf; name*=UTF-8''report.pdf"):   false,
	} {
		r.send(cleanupwire.OpBegin, begin("one@example.test"))

		if m := r.read(); m.Op != cleanupwire.OpReady {
			t.Fatalf("begin: %q", m.Op)
		}

		r.content(body, 0)

		var rel cleanupwire.Released
		if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
			t.Fatalf("outcome %q", m.Op)
		}

		if j, ok := st.Job(queue.QueueID(rel.QueueID)); !ok || j.Env.UTF8Header != want {
			t.Errorf("want %v: %+v", want, j.Env)
		}
	}
}

// TestTLSRequiredJob (RFC 8689 §4.1, M4.3 WP-1): a message tagged
// "TLS-Required: No" is published with the tag; with REQUIRETLS the
// header field is ignored.
func TestTLSRequiredJob(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()
	ok := cleanupwire.TLS{Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"}

	for _, c := range []struct {
		requireTLS bool
		body       string
		want       bool
		prepend    []string
	}{
		{false, "TLS-Required: No\r\nSubject: x\r\n\r\nbody\r\n", true, nil},
		{false, "Subject: x\r\n\r\nbody\r\n", false, nil},
		{true, "TLS-Required: No\r\nSubject: x\r\n\r\nbody\r\n", false, nil},
		// Header fields only, without a separator.
		{false, "Subject: x\r\nTLS-Required: No\r\n", true, nil},
		{false, "TLS-Required: No\r\nTLS-Required: No\r\n", false, nil},
		// PREPEND fields count as stored (M5).
		{false, "TLS-Required: No\r\nSubject: x\r\n\r\nbody\r\n", false, []string{"TLS-Required: Yes"}},
		{false, "Subject: x\r\n\r\nbody\r\n", true, []string{"TLS-Required: No"}},
	} {
		b := begin("one@example.test")

		b.Prepend = c.prepend
		if c.requireTLS {
			b.RequireTLS, b.TLS = true, &ok
		}

		r.send(cleanupwire.OpBegin, b)

		if m := r.read(); m.Op != cleanupwire.OpReady {
			t.Fatalf("begin: %q", m.Op)
		}

		r.content(c.body, 0)

		var rel cleanupwire.Released
		if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
			t.Fatalf("outcome %q", m.Op)
		}

		if j, found := st.Job(queue.QueueID(rel.QueueID)); !found || j.Env.TLSOptional != c.want {
			t.Errorf("%+v: %+v", c, j.Env)
		}
	}
}

// A broken end frame, a cancel and a refused Begin never publish.
func TestNoPublicationWithoutEnd(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.MaxRecipients = 2 })
	r := f.dial()

	r.send(cleanupwire.OpBegin, begin("a@example.test"))
	_ = r.read()
	r.content(message, 1)

	if m := r.read(); m.Op != cleanupwire.OpAborted {
		t.Fatalf("length mismatch: %q", m.Op)
	}

	r.send(cleanupwire.OpBegin, begin("a@example.test"))
	_ = r.read()

	if err := r.c.WriteContent([]byte("Subject: x\r\n")); err != nil {
		t.Fatal(err)
	}

	r.send(cleanupwire.OpCancel, nil)

	if m := r.read(); m.Op != cleanupwire.OpAborted {
		t.Fatalf("cancel: %q", m.Op)
	}

	r.send(cleanupwire.OpBegin, begin("a@example.test", "b@example.test", "c@example.test"))

	if code := r.errCode(r.read()); code != cleanupwire.CodeContent {
		t.Fatalf("too many recipients: %q", code)
	}

	bad := begin("a@example.test")
	bad.Helo = "evil\r\nX-Injected: 1"
	r.send(cleanupwire.OpBegin, bad)

	if code := r.errCode(r.read()); code != cleanupwire.CodeProtocol {
		t.Fatalf("injected helo: %q", code)
	}

	if len(st.Candidates(10)) != 0 {
		t.Fatal("a refused message was published")
	}
}

func TestQueueUnavailable(t *testing.T) {
	dir := shortDir(t)
	f := newCleanup(t, dir, filepath.Join(dir, "run", "missing.sock"), func(c *Config) { c.DialTimeout = 100 * time.Millisecond })
	r := f.dial()

	r.send(cleanupwire.OpBegin, begin("a@example.test"))

	if code := r.errCode(r.read()); code != cleanupwire.CodeUnavailable {
		t.Fatalf("code %q", code)
	}
}

func TestHeaderBound(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	r.send(cleanupwire.OpBegin, begin("a@example.test"))
	_ = r.read()

	line := "X-Long: " + strings.Repeat("a", 990) + "\r\n"
	big := strings.Repeat(line, maxHeaderSection/len(line)+2) + "\r\nbody\r\n"

	r.content(big, 0)

	if code := r.errCode(r.read()); code != cleanupwire.CodeContent {
		t.Fatalf("code %q", code)
	}

	if len(st.Candidates(10)) != 0 {
		t.Fatal("published")
	}
}

// TestReceivedBound refuses a message with one Received field more than
// cleanup.max_received_headers and publishes nothing (RFC 5321 §6.3).
func TestReceivedBound(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.MaxReceived = 3
	r.send(cleanupwire.OpBegin, b)
	_ = r.read()

	r.content(strings.Repeat("Received: from a by b\r\n", 4)+"\r\nbody\r\n", 0)

	var e cleanupwire.Error
	if m := r.read(); m.Op != cleanupwire.OpError || ipc.DecodeBody(m, &e) != nil || e.Code != cleanupwire.CodeContent || e.Reason != "cleanup.too_many_hops" {
		t.Fatalf("refusal %+v", e)
	}

	if len(st.Candidates(10)) != 0 {
		t.Fatal("published")
	}
}

// TestReceivedBoundMismatch aborts a transfer whose end frame does not
// match instead of refusing it permanently for its hops.
func TestReceivedBoundMismatch(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.MaxReceived = 3
	r.send(cleanupwire.OpBegin, b)
	_ = r.read()

	r.content(strings.Repeat("Received: from a by b\r\n", 4)+"\r\nbody\r\n", 1)

	if m := r.read(); m.Op != cleanupwire.OpAborted {
		t.Fatalf("op %q", m.Op)
	}

	if len(st.Candidates(10)) != 0 {
		t.Fatal("published")
	}
}

// TestReceivedBoundRange refuses a Received bound beyond the configurable
// range as a protocol error.
func TestReceivedBoundRange(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)

	for _, n := range []int{-1, maxReceivedBound + 1} {
		r := f.dial()
		b := begin("a@example.test")
		b.MaxReceived = n
		r.send(cleanupwire.OpBegin, b)

		if code := r.errCode(r.read()); code != cleanupwire.CodeProtocol {
			t.Fatalf("%d: code %q", n, code)
		}
	}
}

// fakeQueue answers the ingest protocol and can lose the publish reply.
type fakeQueue struct {
	mu        sync.Mutex
	published bool
	aborts    int
	dropReply bool          // close after a durable publish instead of answering
	stall     chan struct{} // when set, content is never answered
	denyAbort bool          // answer aborts with a connection loss
	rateLimit bool          // refuse Publish for an admission quota
	client    string        // the Publish envelope's client address
}

func (q *fakeQueue) run(t *testing.T, path string) {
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

			go q.conn(c)
		}
	})
}

func (q *fakeQueue) conn(c *ipc.Conn) {
	defer c.Close()

	if _, err := ipc.ServerHandshake(c, time.Now(), time.Second, "mx1", "", queuewire.RoleCleanup); err != nil {
		return
	}

	for {
		m, err := c.ReadMessage()
		if err != nil {
			return
		}

		if !q.answer(c, m) {
			return
		}

		_ = c.Flush()
	}
}

func (q *fakeQueue) answer(c *ipc.Conn, m ipc.Message) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	switch m.Op {
	case queuewire.OpPrepare:
		_ = c.WriteMessage(queuewire.OpPrepared, queuewire.Prepared{QueueID: "Q1"})
	case queuewire.OpContent:
		if q.stall != nil {
			q.mu.Unlock()
			<-q.stall
			q.mu.Lock()

			return false
		}

		cr := c.Content(queuewire.OpEnd)
		h := sha256.New()
		n, _ := io.Copy(h, cr)
		_ = c.WriteMessage(queuewire.OpStored, queuewire.Stored{Length: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	case queuewire.OpPublish:
		var p queuewire.Publish

		_ = ipc.DecodeBody(m, &p)
		q.client = p.Envelope.Client

		if q.rateLimit {
			_ = c.WriteMessage(queuewire.OpError, queuewire.Error{Code: queuewire.CodeRateLimit})

			return true
		}

		q.published = true

		if q.dropReply {
			return false
		}

		_ = c.WriteMessage(queuewire.OpReleased, queuewire.Released{QueueID: "Q1"})
	case queuewire.OpAbort:
		q.aborts++

		if q.denyAbort {
			return false
		}

		if q.published {
			_ = c.WriteMessage(queuewire.OpError, queuewire.Error{Code: queuewire.CodeReleased})
		} else {
			_ = c.WriteMessage(queuewire.OpAborted, nil)
		}
	case queuewire.OpClarify:
		_ = c.WriteMessage(queuewire.OpState, queuewire.State{State: queuewire.StateReleased, QueueID: "Q1"})
	}

	return true
}

// A publish whose reply is lost is clarified and answered as released,
// never as aborted.
func TestLostPublishReply(t *testing.T) {
	dir := shortDir(t)
	q := &fakeQueue{dropReply: true}
	qs := filepath.Join(dir, "run", "fq.sock")
	q.run(t, qs)

	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	r.send(cleanupwire.OpBegin, begin("a@example.test"))
	_ = r.read()
	r.content(message, 0)

	m := r.read()

	var rel cleanupwire.Released
	if m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil || rel.QueueID != "Q1" {
		t.Fatalf("outcome %q", m.Op)
	}
}

// Without a durable answer by the deadline cleanup closes without one:
// receive must not answer 250 or 451.
func TestUnresolvedClosesSilently(t *testing.T) {
	dir := shortDir(t)
	q := &fakeQueue{dropReply: true, denyAbort: true}
	qs := filepath.Join(dir, "run", "fq.sock")
	q.run(t, qs)

	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.Deadline = time.Now().Add(time.Second)
	r.send(cleanupwire.OpBegin, b)
	_ = r.read()
	r.content(message, 0)

	_ = r.c.SetDeadline(time.Now().Add(5 * time.Second))

	if m, err := r.c.ReadMessage(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("answer without a durable outcome: %q %v", m.Op, err)
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.aborts < 2 {
		t.Fatalf("abort attempts: %d", q.aborts)
	}
}

func TestReceived(t *testing.T) {
	date := time.Date(2026, 12, 18, 10, 0, 0, 0, time.FixedZone("", 3600))
	got := Received(Trace{Helo: "h.example", ClientAddress: "::ffff:192.0.2.1", Hostname: "mx.example", Protocol: "ESMTPS", QueueID: "Q", Date: date})
	want := "Received: from h.example ([192.0.2.1])\r\n\tby mx.example with ESMTPS id Q;\r\n\tFri, 18 Dec 2026 10:00:00 +0100\r\n"

	if got != want {
		t.Fatalf("got %q", got)
	}

	if l := literal("2001:db8::1%eth0"); l != "[IPv6:2001:db8::1]" {
		t.Fatalf("v6 %q", l)
	}

	if l := literal("not an address"); l != "unknown" {
		t.Fatalf("garbage %q", l)
	}
}

func TestReceivedTLS(t *testing.T) {
	date := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	got := Received(Trace{Helo: "h.example", ClientAddress: "192.0.2.1", Hostname: "mx.example", Protocol: "ESMTPS", TLS: "TLS 1.3 TLS_AES_128_GCM_SHA256", QueueID: "Q", Date: date})

	if !strings.Contains(got, "\tby mx.example with ESMTPS (TLS 1.3 TLS_AES_128_GCM_SHA256) id Q;") {
		t.Fatalf("got %q", got)
	}
}

// TestBeginProtocolFacts derives the with keyword from closed facts and
// refuses a keyword or TLS description receive could inject.
func TestBeginProtocolFacts(t *testing.T) {
	ok := cleanupwire.TLS{Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"}
	base := cleanupwire.Begin{Helo: "h.example", Protocol: "ESMTP", From: "a@example.test",
		Recipients: []cleanupwire.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "mailbox"}}}

	for name, tc := range map[string]struct {
		mutate func(*cleanupwire.Begin)
		valid  bool
		with   string
	}{
		"plain ESMTP":       {func(*cleanupwire.Begin) {}, true, "ESMTP"},
		"ESMTP over TLS":    {func(b *cleanupwire.Begin) { b.TLS = &ok }, true, "ESMTPS"},
		"HELO over TLS":     {func(b *cleanupwire.Begin) { b.Protocol, b.TLS = "SMTP", &ok }, true, "SMTP"},
		"login over TLS":    {func(b *cleanupwire.Begin) { b.TLS, b.Account = &ok, "u-anna" }, true, "ESMTPSA"},
		"login":             {func(b *cleanupwire.Begin) { b.Account = "u-anna" }, true, "ESMTPA"},
		"login after HELO":  {func(b *cleanupwire.Begin) { b.Protocol, b.Account = "SMTP", "u-anna" }, false, ""},
		"account with CRLF": {func(b *cleanupwire.Begin) { b.Account = "u\r\nBcc: x" }, false, ""},
		"keyword from peer": {func(b *cleanupwire.Begin) { b.Protocol = "ESMTPSA" }, false, ""},
		"LMTP over TLS":     {func(b *cleanupwire.Begin) { b.Protocol, b.TLS = "LMTP", &ok }, false, ""},
		"unknown version":   {func(b *cleanupwire.Begin) { b.TLS = &cleanupwire.TLS{Version: "SSL 3.0", Cipher: ok.Cipher} }, false, ""},
		"injected cipher":   {func(b *cleanupwire.Begin) { b.TLS = &cleanupwire.TLS{Version: ok.Version, Cipher: "X)\r\nBcc: x"} }, false, ""},
		// RFC 6531 §3.4, §4.3 (M3.6 WP-3b).
		"SMTPUTF8 over TLS": {func(b *cleanupwire.Begin) { b.SMTPUTF8, b.TLS, b.From = true, &ok, "j\u00f6rg@example.test" }, true, "UTF8SMTPS"},
		"SMTPUTF8 login":    {func(b *cleanupwire.Begin) { b.SMTPUTF8, b.TLS, b.Account = true, &ok, "u-anna" }, true, "UTF8SMTPSA"},
		"SMTPUTF8 LMTP":     {func(b *cleanupwire.Begin) { b.SMTPUTF8, b.Protocol = true, "LMTP" }, true, "UTF8LMTP"},
		"SMTPUTF8 plain":    {func(b *cleanupwire.Begin) { b.SMTPUTF8 = true }, true, "UTF8SMTP"},
		"UTF-8 without":     {func(b *cleanupwire.Begin) { b.From = "j\u00f6rg@example.test" }, false, ""},
		"UTF-8 rcpt without": {func(b *cleanupwire.Begin) {
			b.Recipients = []cleanupwire.Recipient{{Original: "\u00f6@example.test", Effective: "o@example.test", Route: "mailbox"}}
		}, false, ""},
		"UTF-8 control": {func(b *cleanupwire.Begin) { b.SMTPUTF8, b.From = true, "a\u0085b@example.test" }, false, ""},
		"invalid UTF-8": {func(b *cleanupwire.Begin) { b.SMTPUTF8, b.From = true, "a\xffb@example.test" }, false, ""},
	} {
		b := base
		tc.mutate(&b)

		if got := validBegin(b); got != tc.valid {
			t.Errorf("%s: valid %v", name, got)
		}

		if tc.valid && withKeyword(b) != tc.with {
			t.Errorf("%s: with %q", name, withKeyword(b))
		}
	}
}

func TestHeaderScanner(t *testing.T) {
	for _, tc := range []struct {
		in   string
		done bool
	}{
		{"A: b\r\n\r\nbody", true},
		{"A: b\r\n c\r\nB: d\r\n", false},
		{"no header line\r\n", true},
		{" leading continuation\r\n", true},
		{":empty name\r\n", true},
	} {
		h := newHeaderScanner(0, cleanupwire.DefaultParse)
		h.scan([]byte(tc.in))

		if h.done != tc.done {
			t.Errorf("%q: done %v", tc.in, h.done)
		}
	}
}

// A message for 1000 recipients is published through the queue.
func TestManyRecipients(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.MaxRecipients = 1000 })
	r := f.dial()

	rcpts := make([]string, 1000)
	for i := range rcpts {
		rcpts[i] = fmt.Sprintf("%s%04d@example.test", strings.Repeat("r", 200), i)
	}

	b := begin(rcpts...)
	for len(b.Recipients) > cleanupwire.MaxRecipientsPerFrame {
		r.send(cleanupwire.OpRecipients, cleanupwire.Recipients{Recipients: b.Recipients[:cleanupwire.MaxRecipientsPerFrame]})
		b.Recipients = b.Recipients[cleanupwire.MaxRecipientsPerFrame:]
	}

	r.send(cleanupwire.OpBegin, b)

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin %q", m.Op)
	}

	r.content(message, 0)

	m := r.read()

	var rel cleanupwire.Released
	if m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		t.Fatalf("outcome %q", m.Op)
	}

	if j, ok := st.Job(queue.QueueID(rel.QueueID)); !ok || len(j.Rcpts) != 1000 {
		t.Fatal("recipients lost")
	}
}

func TestRunRole(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	var ic config.Instance

	if err := RunRole(context.Background(), RoleOptions{Config: ic, Log: quiet}); err == nil {
		t.Fatal("started without a runtime directory")
	}

	ic.RuntimeDirectory = filepath.Join(shortDir(t), "run")
	ic.IPC.Cleanup = []int64{1 << 40}

	if err := RunRole(context.Background(), RoleOptions{Config: ic, Log: quiet}); err == nil {
		t.Fatal("out-of-range peer UID accepted")
	}

	ic.IPC.Cleanup = nil
	ic.Hostname, ic.CleanupParallel, ic.Staging.MaxConcurrent, ic.MaxFinalRecipient = "mx.example.test", 2, 2, 10
	ic.CleanupWait, ic.HandoffTimeout = config.Duration(time.Second), config.Duration(time.Second)
	ic.Staging.Directory = filepath.Join(filepath.Dir(ic.RuntimeDirectory), "staging")
	ic.Staging.MinFreeBytes = 1 << 50 // more than any test disk has

	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)

	go func() {
		done <- RunRole(ctx, RoleOptions{Instance: "mx1", Config: ic, Log: quiet, Ready: func() { close(ready) }})
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("not ready: %v", err)
	}

	f := &fixture{t: t, sock: filepath.Join(ic.RuntimeDirectory, Socket)}
	r := f.dial()

	// The staging reserve is short: the message is refused before any
	// content, ahead of the queue that is not running either.
	r.send(cleanupwire.OpBegin, begin("a@example.test"))

	if code := r.errCode(r.read()); code != cleanupwire.CodeFull {
		t.Fatalf("code %q", code)
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A stop during a message keeps the abort and clarify path: a published
// message whose reply was lost is still answered Released.
func TestShutdownKeepsClarify(t *testing.T) {
	dir := shortDir(t)
	q := &fakeQueue{dropReply: true}
	qs := filepath.Join(dir, "run", "fq.sock")
	q.run(t, qs)

	f := &fixture{t: t, sock: filepath.Join(dir, "run", "cleanup.sock")}

	svc, err := New(Config{
		Instance: "mx1", Hostname: "mx.example.test", QueueSocket: qs, QueueUID: ipc.ServerUID(-1), Parallel: 1, MaxConcurrent: 1, MaxRecipients: 10,
		HandoffTimeout: 2 * time.Second, RetryInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	l, err := ipc.Listen(ipc.ListenConfig{Path: f.sock})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = svc.Run(ctx, l)
	}()

	r := f.dial()
	r.send(cleanupwire.OpBegin, begin("a@example.test"))

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin %q", m.Op)
	}

	cancel()
	r.content(message, 0)

	if m := r.read(); m.Op != cleanupwire.OpReleased {
		t.Fatalf("outcome after stop %q", m.Op)
	}

	<-done
}

// A queue that stops answering does not hold the session past receive's
// deadline.
func TestStalledQueueBounded(t *testing.T) {
	dir := shortDir(t)
	q := &fakeQueue{stall: make(chan struct{})}

	t.Cleanup(func() { close(q.stall) })

	qs := filepath.Join(dir, "run", "fq.sock")
	q.run(t, qs)

	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.Deadline = time.Now().Add(time.Second)
	r.send(cleanupwire.OpBegin, b)
	_ = r.read()
	r.content(message, 0)

	t0 := time.Now()
	_ = r.c.SetDeadline(time.Now().Add(10 * time.Second))

	m, err := r.c.ReadMessage()
	if errors.Is(err, os.ErrDeadlineExceeded) || time.Since(t0) > 4*time.Second {
		t.Fatalf("session held: %v after %v", err, time.Since(t0))
	}

	if err == nil && m.Op == cleanupwire.OpReleased {
		t.Fatal("released without a durable outcome")
	}
}

// Receive vanishing at any frame boundary before its end frame never
// publishes (design r2 §1).
func TestReceiveGoneBeforeEnd(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)

	chunks := []string{"Subject: cut\r\n", "\r\n", "body\r\n"}

	for cut := 0; cut <= len(chunks)+1; cut++ {
		r := f.dial()
		r.send(cleanupwire.OpBegin, begin("a@example.test"))

		if cut > 0 {
			_ = r.read()

			for _, c := range chunks[:min(cut-1, len(chunks))] {
				if err := r.c.WriteContent([]byte(c)); err != nil {
					t.Fatal(err)
				}

				_ = r.c.Flush()
			}
		}

		_ = r.c.Close()
	}

	time.Sleep(500 * time.Millisecond)

	if n := len(st.Candidates(10)); n != 0 {
		t.Fatalf("published without an end frame: %d", n)
	}
}

// A slow sender after the first 64 KiB: every chunk reaches the queue at
// once, so the queue's per-frame deadline holds and the message is
// released.
func TestSlowSenderReleased(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueueWith(t, dir, 1500*time.Millisecond)
	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.Deadline = time.Now().Add(30 * time.Second)
	r.send(cleanupwire.OpBegin, b)

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin %q", m.Op)
	}

	body := "Subject: slow\r\n\r\n" + strings.Repeat(strings.Repeat("s", 98)+"\r\n", 1000)
	h := sha256.New()

	write := func(p string) {
		_, _ = h.Write([]byte(p))

		if err := r.c.WriteContent([]byte(p)); err != nil || r.c.Flush() != nil {
			t.Fatal(err)
		}
	}

	write(body)

	for range 3 {
		time.Sleep(time.Second)
		write("late line\r\n")
	}

	n := int64(len(body) + 3*len("late line\r\n"))
	r.send(cleanupwire.OpEnd, cleanupwire.End{Length: n, SHA256: hex.EncodeToString(h.Sum(nil))})

	if m := r.read(); m.Op != cleanupwire.OpReleased {
		t.Fatalf("slow sender: %q", m.Op)
	}
}

// An admission quota refusal is aborted durably, then answered as
// cleanup.rate_limited for a 451 (M3.4 WP-8b); the envelope carries the
// client address in canonical form.
func TestRateLimited(t *testing.T) {
	dir := shortDir(t)
	q := &fakeQueue{rateLimit: true}
	qs := filepath.Join(dir, "run", "fq.sock")
	q.run(t, qs)

	f := newCleanup(t, dir, qs, nil)
	r := f.dial()

	b := begin("a@example.test")
	b.ClientAddress = "::ffff:192.0.2.7"
	r.send(cleanupwire.OpBegin, b)
	_ = r.read()
	r.content(message, 0)

	m := r.read()

	var e cleanupwire.Error
	if m.Op != cleanupwire.OpError || ipc.DecodeBody(m, &e) != nil || e.Code != cleanupwire.CodeContent || e.Reason != "cleanup.rate_limited" {
		t.Fatalf("outcome %q %+v", m.Op, e)
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.aborts == 0 || q.published || q.client != "192.0.2.7" {
		t.Fatalf("aborts %d, published %v, client %q", q.aborts, q.published, q.client)
	}
}

// dialAs connects with role.
func (f *fixture) dialAs(role string) *receiver {
	f.t.Helper()

	c, err := ipc.Dial(context.Background(), f.sock, time.Second, ipc.ServerUID(-1))
	if err != nil {
		f.t.Fatal(err)
	}

	if _, err := ipc.ClientHandshake(c, time.Now(), time.Second, ipc.Hello{Role: role, Instance: "mx1"}); err != nil {
		f.t.Fatal(err)
	}

	f.t.Cleanup(func() { _ = c.Close() })

	return &receiver{t: f.t, c: c}
}

// failedJob releases a message through cleanup and fails its recipient,
// so it owes a report.
func failedJob(t *testing.T, f *fixture, st *filestore.Store) string {
	t.Helper()

	r := f.dial()
	r.send(cleanupwire.OpBegin, begin("gone@example.test"))

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin: %q", m.Op)
	}

	r.content(message, 0)

	var rel cleanupwire.Released
	if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		t.Fatalf("outcome %q", m.Op)
	}

	cands := st.Candidates(10)
	if len(cands) != 1 {
		t.Fatalf("candidates %v", cands)
	}

	l, err := st.Lease(cands[0])
	if err != nil {
		t.Fatal(err)
	}

	if err := st.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}}); err != nil {
		t.Fatal(err)
	}

	return rel.QueueID
}

// systemBegin is a report submission for the original job qid.
func systemBegin(qid string) cleanupwire.Begin {
	return cleanupwire.Begin{
		Recipients: []cleanupwire.Recipient{{Original: "sender@example.test", Effective: "sender@example.test", Route: "local"}},
		Report:     &queuewire.ReportOf{QueueID: qid, Recipients: []int{0}},
		Deadline:   time.Now().Add(5 * time.Second),
	}
}

// TestSystemReportUTF8 (M3.6 WP-3c): a report to a UTF-8 sender needs
// SMTPUTF8 on the system path.
func TestSystemReportUTF8(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	orig := failedJob(t, f, st)
	q := f.dialAs(cleanupwire.RoleQueue)

	bad := systemBegin(orig)
	bad.Recipients[0].Original, bad.Recipients[0].Effective = "j\u00f6rg@example.test", "j\u00f6rg@example.test"
	q.send(cleanupwire.OpBegin, bad)

	if code := q.errCode(q.read()); code != cleanupwire.CodeProtocol {
		t.Fatalf("system with a UTF-8 recipient: %s", code)
	}

	q = f.dialAs(cleanupwire.RoleQueue)
	bad.SMTPUTF8 = true
	q.send(cleanupwire.OpBegin, bad)

	if m := q.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("system with SMTPUTF8: %s", m.Op)
	}
}

// TestSystemReport (M3.5 WP-2): the queue manager's role submits a
// report with origin system; its publication discharges the original's
// obligation. Receive cannot submit a report link, and the queue role
// needs the queue manager's user.
func TestSystemReport(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)
	orig := failedJob(t, f, st)

	// Receive's role cannot carry a report link.
	r := f.dial()
	rb := begin("sender@example.test")
	rb.Report = &queuewire.ReportOf{QueueID: orig, Recipients: []int{0}}
	r.send(cleanupwire.OpBegin, rb)

	if code := r.errCode(r.read()); code != cleanupwire.CodeProtocol {
		t.Fatalf("receive with a report link: %s", code)
	}

	q := f.dialAs(cleanupwire.RoleQueue)

	// A system submission with session facts is refused.
	bad := systemBegin(orig)
	bad.From = "sender@example.test"
	q.send(cleanupwire.OpBegin, bad)

	if code := q.errCode(q.read()); code != cleanupwire.CodeProtocol {
		t.Fatalf("system with a reverse-path: %s", code)
	}

	// Nor with a RET of its own (RFC 3461 §6.1).
	bad = systemBegin(orig)
	bad.Ret = "FULL"
	q.send(cleanupwire.OpBegin, bad)

	if code := q.errCode(q.read()); code != cleanupwire.CodeProtocol {
		t.Fatalf("system with RET: %s", code)
	}

	// A report on a REQUIRETLS message carries REQUIRETLS (RFC 8689 §5,
	// M3.5 WP-5a).
	sb := systemBegin(orig)
	sb.RequireTLS = true
	q.send(cleanupwire.OpBegin, sb)

	if m := q.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("system begin: %q", m.Op)
	}

	q.content(message, 0)

	var rel cleanupwire.Released
	if m := q.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		t.Fatalf("system outcome %q", m.Op)
	}

	if j, _ := st.Job(queue.QueueID(orig)); j.Rcpts[0].ReportPending {
		t.Fatal("obligation not discharged")
	}

	j, _ := st.Job(queue.QueueID(rel.QueueID))
	if j.Env.From != "" || j.Env.Report == nil || string(j.Env.Report.QueueID) != orig || !j.Env.RequireTLS {
		t.Fatalf("report job %+v", j.Env)
	}

	if got := readAll(t, st, rel.QueueID); !strings.HasPrefix(got, "Received: by mx.example.test id "+rel.QueueID+";\r\n\t") {
		t.Fatalf("report trace %q", got)
	}

	// The same report again publishes nothing.
	q.send(cleanupwire.OpBegin, systemBegin(orig))

	if m := q.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("repeat begin: %q", m.Op)
	}

	q.content(message, 0)

	if m := q.read(); m.Op == cleanupwire.OpReleased {
		t.Fatal("second report published")
	}
}

// TestSystemRoleNeedsQueueUser: the queue role from another user ends
// the connection before any message.
func TestSystemRoleNeedsQueueUser(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.QueueUID = ipc.ServerUID(-1) + 1 })

	q := f.dialAs(cleanupwire.RoleQueue)
	_ = q.c.WriteMessage(cleanupwire.OpBegin, systemBegin("x"))
	_ = q.c.Flush()
	_ = q.c.SetDeadline(time.Now().Add(5 * time.Second))

	if m, err := q.c.ReadMessage(); err == nil {
		t.Fatalf("queue role from another user answered %q", m.Op)
	}
}

// TestQueueUserNotReceive: a queue user admitted for
// its reports only cannot claim the receive role.
func TestQueueUserNotReceive(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.QueueUID, c.QueueOnly = ipc.ServerUID(-1), true })

	r := f.dialAs(cleanupwire.RoleReceive)
	_ = r.c.WriteMessage(cleanupwire.OpBegin, begin("b@example.test"))
	_ = r.c.Flush()
	_ = r.c.SetDeadline(time.Now().Add(5 * time.Second))

	if m, err := r.c.ReadMessage(); err == nil {
		t.Fatalf("receive role from the queue user answered %q", m.Op)
	}
}
