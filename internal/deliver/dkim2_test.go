package deliver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/smtp"
)

// fakeSigner records sign requests and answers with res and err.
type fakeSigner struct {
	res dkim2.Result
	err error
	// batchErr is the batch route's own error.
	batchErr error

	mu      sync.Mutex
	calls   []signCall
	batches []batchCall
}

type batchCall struct {
	original string
	in       dkim2.Envelope
	copies   []dkim2.Copy
}

type signCall struct {
	msg            string
	env            dkim2.Envelope
	tenant, domain string
	in             *dkim2.Envelope
}

func (s *fakeSigner) Sign(_ context.Context, msg []byte, out dkim2.Envelope, tenant, domain string) (dkim2.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = append(s.calls, signCall{msg: string(msg), env: out, tenant: tenant, domain: domain})

	return s.res, s.err
}

// Revise records a revise call: in goes to inFrom and inRcpts.
func (s *fakeSigner) Revise(_ context.Context, msg []byte, in, out dkim2.Envelope, tenant, domain string) (dkim2.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = append(s.calls, signCall{msg: string(msg), env: out, tenant: tenant, domain: domain, in: &in})

	return s.res, s.err
}

// BatchCapabilities answers generous bounds, or the signer's error.
func (s *fakeSigner) BatchCapabilities(context.Context) (dkim2.BatchLimits, error) {
	return dkim2.BatchLimits{MaxAggregate: 1 << 30, MaxRequest: 1 << 31}, s.err
}

// ReviseBatch records a batch and answers the signer's result: on an
// accepted plan signedFields for every external copy.
func (s *fakeSigner) ReviseBatch(_ context.Context, original []byte, in dkim2.Envelope, copies []dkim2.Copy, _ dkim2.BatchLimits) (dkim2.BatchResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.batches = append(s.batches, batchCall{original: string(original), in: in, copies: copies})
	if err := cmp.Or(s.batchErr, s.err); err != nil {
		return dkim2.BatchResult{}, err
	}

	res := dkim2.BatchResult{Result: s.res.Result, Disposition: s.res.Disposition, Fields: map[string][]byte{}}
	if res.Accepted() {
		for _, c := range copies {
			if !c.Local {
				res.Fields[c.ID] = []byte(signedFields)
			}
		}
	}

	return res, nil
}

func (s *fakeSigner) seenBatches() []batchCall {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.batches)
}

func (s *fakeSigner) seen() []signCall {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.calls)
}

var signedPlan = dkim2.Result{Signed: true, Result: "pass", Disposition: "accept", Actions: []dkim2.Action{
	{Name: "Message-Instance", Value: "v=1; i=1"},
	{Name: "DKIM2-Signature", Value: "i=1; d=origin.example.test;\trt=x;\tb=sig"},
}}

const signedFields = "Message-Instance: v=1; i=1\r\nDKIM2-Signature: i=1; d=origin.example.test;\r\n\trt=x;\r\n\tb=sig\r\n"

// signFixture runs a queue that marks submitted mail for signing and a
// deliverer with signer (nil: no daemon configured) towards a peer.
func signFixture(t *testing.T, signer Signer) (*fixture, *peer) {
	t.Helper()

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.SignSubmitted, c.SignNullSender = true, []string{"mailbox"} })
	p := &peer{size: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	f.delivererCfg(map[string]Route{"relay": {NextHop: addr}}, func(c *Config) {
		if signer != nil {
			c.DKIM2 = &DKIM2{Signer: signer, Submitted: true, NullSender: true, Tenant: "main"}
		}
	})

	return f, p
}

func allFinal(j filestore.Job) bool {
	for _, r := range j.Rcpts {
		if !r.State.Final() {
			return false
		}
	}

	return true
}

// TestDKIM2Signs: each recipient of submitted mail leaves as its own
// signed copy, the signed fields above the exact stored bytes, the
// signing domain the reverse-path's in lower case (M3.5 WP-7c2).
func TestDKIM2Signs(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	f, p := signFixture(t, s)

	qid := f.publishEnv(queue.Envelope{From: "a@Origin.Example.test", Account: "acct-1"}, message, "relay", "x@remote.test", "y@remote.test")
	j := f.waitFinal(qid, allFinal)

	for _, r := range j.Rcpts {
		if r.State != queue.StateRelayed {
			t.Fatalf("state %+v", j.Rcpts)
		}
	}

	calls := s.seen()
	if len(calls) != 2 {
		t.Fatalf("%d sign calls", len(calls))
	}

	var rcpts []string

	for _, c := range calls {
		if c.msg != message || c.tenant != "main" || c.domain != "origin.example.test" || c.env.MailFrom != "a@Origin.Example.test" || len(c.env.RcptTo) != 1 {
			t.Fatalf("sign call %+v", c)
		}

		rcpts = append(rcpts, c.env.RcptTo[0])
	}

	if slices.Sort(rcpts); !slices.Equal(rcpts, []string{"x@remote.test", "y@remote.test"}) {
		t.Fatalf("rt= recipients %v", rcpts)
	}

	checkSignedCopies(t, p)
}

// checkSignedCopies: two signed copies in two connections, SIZE
// declaring the signed copy.
func checkSignedCopies(t *testing.T, p *peer) {
	t.Helper()

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 2 || p.messages[0] != signedFields+message || p.messages[1] != signedFields+message || p.conns != 2 {
		t.Fatalf("peer got %q in %d connections", p.messages, p.conns)
	}

	if len(p.mails) != 2 {
		t.Fatalf("MAIL commands %q", p.mails)
	}

	for _, m := range p.mails {
		if !strings.HasSuffix(m, fmt.Sprintf(" SIZE=%d", len(signedFields+message))) {
			t.Fatalf("MAIL %q", m)
		}
	}
}

// TestDKIM2OneRecipient: a signed lease with a second recipient, which
// an older queue could send, signs the first only and defers the rest.
func TestDKIM2OneRecipient(t *testing.T) {
	a := &run{s: New(Config{DKIM2: &DKIM2{Signer: &fakeSigner{}, Submitted: true}}), l: queuewire.Lease{Sign: true}}
	env := smtp.Envelope{From: smtp.Path{Null: true}, To: []smtp.Path{{Local: "x", Domain: "remote.test"}, {Local: "y", Domain: "remote.test"}}}
	results := make([]queuewire.Result, 2)

	if idx, domain := a.reserveSign(context.Background(), &env, []int{0, 1}, results); domain != "" || !slices.Equal(idx, []int{0}) || len(env.To) != 1 ||
		results[1].Outcome != queuewire.OutcomeDeferred || results[1].Reason != reasonDKIM2Recipients || results[0].Outcome != "" {
		t.Fatalf("send %v, results %+v", idx, results)
	}
}

// TestDKIM2Unsigned: mail nobody submitted, a submitted null sender and
// the daemon's "not my domain" leave unsigned; the first two never reach
// the daemon, and mail nobody submitted keeps one transaction.
func TestDKIM2Unsigned(t *testing.T) {
	s := &fakeSigner{res: dkim2.Result{Unsigned: "not_applicable"}}
	f, p := signFixture(t, s)

	q1 := f.publishEnv(queue.Envelope{From: "a@origin.example.test"}, message, "relay", "x@remote.test", "y@remote.test")
	f.waitFinal(q1, allFinal)

	if n := len(s.seen()); n != 0 {
		t.Fatalf("mail nobody submitted reached the daemon %d times", n)
	}

	q2 := f.publishEnv(queue.Envelope{From: "", Account: "acct-1"}, message, "relay", "x@remote.test")
	f.waitFinal(q2, allFinal)

	if n := len(s.seen()); n != 0 {
		t.Fatalf("a null sender reached the daemon %d times", n)
	}

	q3 := f.publishEnv(queue.Envelope{From: "a@origin.example.test", Account: "acct-1"}, message, "relay", "z@remote.test")

	if j := f.waitFinal(q3, allFinal); j.Rcpts[0].State != queue.StateRelayed || len(s.seen()) != 1 {
		t.Fatalf("not my domain: %+v, %d calls", j.Rcpts, len(s.seen()))
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 3 || p.conns != 3 {
		t.Fatalf("peer got %d messages in %d connections", len(p.messages), p.conns)
	}

	for _, m := range p.messages {
		if m != message {
			t.Fatalf("unsigned copy changed: %q", m)
		}
	}
}

// TestDKIM2NullSender (M12.5): automatic mail of a trusted account is signed
// for its author's domain. Without such an author, and when the daemon does
// not admit it, the message leaves unsigned; an outage still defers it.
func TestDKIM2NullSender(t *testing.T) {
	const auto = "From: Out of office <A@Origin.example.test>\r\n" + message

	s := &fakeSigner{res: signedPlan}
	f, p := signFixture(t, s)
	send := func(account, msg string) {
		t.Helper()

		if j := f.waitFinal(f.publishEnv(queue.Envelope{Account: account}, msg, "relay", "x@remote.test"), allFinal); j.Rcpts[0].State != queue.StateRelayed {
			t.Fatalf("%+v", j.Rcpts[0])
		}
	}

	send("mailbox", auto)
	send("acct-1", auto)
	send("mailbox", message)

	s.mu.Lock()
	s.res, s.err = dkim2.Result{}, dkim2.ErrNotAdmitted
	s.mu.Unlock()
	send("mailbox", auto)

	calls := s.seen()
	if len(calls) != 2 || calls[0].domain != "origin.example.test" || calls[0].env.MailFrom != "" || calls[0].msg != auto {
		t.Fatalf("%+v", calls)
	}

	p.mu.Lock()
	got := slices.Clone(p.messages)
	p.mu.Unlock()

	if !slices.Equal(got, []string{signedFields + auto, auto, message, auto}) {
		t.Errorf("%q", got)
	}

	for reason, answer := range map[string]struct {
		res dkim2.Result
		err error
	}{
		reasonDKIM2Unavailable: {err: dkim2.ErrTemporary},
		reasonDKIM2Rejected:    {err: dkim2.ErrRefused}, // a wrong capability
		reasonDKIM2Refused:     {res: dkim2.Result{Signed: true, Result: "temperror", Disposition: "tempfail"}},
	} {
		s.mu.Lock()
		s.res, s.err = answer.res, answer.err
		s.mu.Unlock()

		j := f.waitFinal(f.publishEnv(queue.Envelope{Account: "mailbox"}, auto, "relay", "x@remote.test"), func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
		if j.Rcpts[0].State.Final() || j.Rcpts[0].Reason != reason {
			t.Errorf("%s: %+v", reason, j.Rcpts[0])
		}
	}
}

// TestAuthorDomain: only one plain author names a signing domain, and never
// in a message with signatures or reports the daemon signs elsewhere.
func TestAuthorDomain(t *testing.T) {
	for head, want := range map[string]string{
		"From: a@B.test\r\n":                            "b.test",
		"From: \"x, y\" <a@b.test>\r\nTo: z@c.test\r\n": "b.test",
		"From: a@b.test\r\nContent-Type: multipart/report; report-type=disposition-notification; boundary=x\r\n": "b.test",
		"From: a@b.test\r\nContent-Type: Multipart/Report; Report-Type=\"Delivery-Status\"; boundary=x\r\n":      "",
		"From: a@b.test\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n":                              "",
		"From: a@b.test\r\nContent-Type: ;;\r\n":                                                                 "",
		"From: a@b.test, c@d.test\r\n":                                                                           "",
		"From: group: a@b.test;\r\n":                                                                             "",
		"From: a@b.test\r\nFrom: c@d.test\r\n":                                                                   "",
		"From: a@[192.0.2.1]\r\n":                                                                                "",
		"From: \xc3\xa4@b.test\r\n":                                                                              "",
		"From: a@b.test\r\nDKIM2-Signature: i=1\r\n":                                                             "",
		"From: a@b.test\r\nmessage-instance: v=1; i=1\r\n":                                                       "",
		"Subject: none\r\n":                                                                                      "",
	} {
		if got, plain := authorDomain([]byte(head + "\r\nbody\r\n")); got != want || plain != (want == "") {
			t.Errorf("%q: %q %v", head, got, plain)
		}
	}
}

// TestDKIM2Failures: a refusal, an error and a missing daemon defer
// before any connection; a message over the daemon's limit fails
// permanently.
func TestDKIM2Failures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signer   Signer
		state    queue.State
		reason   string
		enhanced string
	}{
		{"reject", &fakeSigner{res: dkim2.Result{Signed: true, Result: "permerror", Disposition: "reject"}}, queue.StateDeferred, reasonDKIM2Refused, ""},
		{"tempfail", &fakeSigner{res: dkim2.Result{Signed: true, Result: "temperror", Disposition: "tempfail"}}, queue.StateDeferred, reasonDKIM2Refused, ""},
		{"unavailable", &fakeSigner{err: dkim2.ErrTemporary}, queue.StateDeferred, reasonDKIM2Unavailable, ""},
		{"contract", &fakeSigner{err: dkim2.ErrContract}, queue.StateDeferred, reasonDKIM2Unavailable, ""},
		{"rejected", &fakeSigner{err: dkim2.ErrRefused}, queue.StateDeferred, reasonDKIM2Rejected, ""},
		{"broken plan", &fakeSigner{res: dkim2.Result{Signed: true, Result: "pass", Disposition: "accept", Actions: []dkim2.Action{{Name: "DKIM2-Signature", Value: strings.Repeat("a", 999)}}}}, queue.StateDeferred, reasonDKIM2Unavailable, ""},
		{"no daemon", nil, queue.StateDeferred, reasonDKIM2Unavailable, ""},
		{"too large", &fakeSigner{err: errors.Join(dkim2.ErrTooLarge)}, queue.StateFailed, reasonDKIM2TooLarge, "5.3.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := signFixture(t, tc.signer)

			qid := f.publishEnv(queue.Envelope{From: "a@origin.example.test", Account: "acct-1"}, message, "relay", "x@remote.test")
			r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" }).Rcpts[0]

			if r.State != tc.state || r.Reason != tc.reason || r.Enhanced != tc.enhanced {
				t.Fatalf("recipient %+v", r)
			}

			p.mu.Lock()
			defer p.mu.Unlock()

			if p.conns != 0 {
				t.Fatalf("%d connections", p.conns)
			}
		})
	}
}

// TestBare: paths reach the daemon as the wire carries them, also the
// bare postmaster.
func TestBare(t *testing.T) {
	for p, want := range map[smtp.Path]string{
		{Local: "a", Domain: "x.test"}:          "a@x.test",
		{Local: "Postmaster", Postmaster: true}: "Postmaster",
		{Local: `"a b"`, Domain: "x.test"}:      `"a b"@x.test`,
	} {
		if got := bare(p); got != want {
			t.Errorf("%+v: %q", p, got)
		}
	}
}

// TestSigningDomain: only an ASCII DNS reverse-path with ASCII
// recipients has a signing domain.
func TestSigningDomain(t *testing.T) {
	to := []smtp.Path{{Local: "x", Domain: "remote.test"}}

	for _, tc := range []struct {
		env  smtp.Envelope
		want string
	}{
		{smtp.Envelope{From: smtp.Path{Local: "a", Domain: "Origin.Example.TEST"}, To: to}, "origin.example.test"},
		{smtp.Envelope{From: smtp.Path{Null: true}, To: to}, ""},
		{smtp.Envelope{From: smtp.Path{Local: "a", Domain: "[192.0.2.1]"}, To: to}, ""},
		{smtp.Envelope{From: smtp.Path{Local: "ä", Domain: "origin.example.test"}, To: to}, ""},
		{smtp.Envelope{From: smtp.Path{Local: "a", Domain: "origin.example.test"}, To: []smtp.Path{{Local: "x", Domain: "bücher.test"}}}, ""},
	} {
		if got, ok := signingDomain(&tc.env); got != tc.want || ok != (tc.want != "") {
			t.Errorf("%+v: %q %v", tc.env, got, ok)
		}
	}
}

// TestDKIM2Limits: a copy over dkim2.message_bytes fails without being
// read or signed; a working set of one copy signs the copies one after
// another.
func TestDKIM2Limits(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	f := newQueueFixture(t, func(q queue.Store) queue.Store { return q }, func(c *service.Config) { c.SignSubmitted = true })
	b := dkim2.NewBudget(signCharge * int64(len(message)))

	// During the transfer only the copy's share is held.
	var (
		tmu          sync.Mutex
		transferFree []int64
	)

	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string {
		free := b.Free()

		tmu.Lock()
		defer tmu.Unlock()

		transferFree = append(transferFree, free)

		return []string{"250 2.0.0 queued"}
	}}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	f.delivererCfg(map[string]Route{"relay": {NextHop: addr}}, func(c *Config) {
		c.DKIM2 = &DKIM2{Signer: s, Submitted: true, Tenant: "main", MessageBytes: int64(len(message)), Budget: b}
	})

	big := f.publishEnv(queue.Envelope{From: "a@origin.example.test", Account: "acct-1"}, message+"x\r\n", "relay", "x@remote.test")
	if r := f.waitFinal(big, allFinal).Rcpts[0]; r.State != queue.StateFailed || r.Reason != reasonDKIM2TooLarge || r.Enhanced != "5.3.4" || len(s.seen()) != 0 {
		t.Fatalf("over the limit: %+v, %d calls", r, len(s.seen()))
	}

	qid := f.publishEnv(queue.Envelope{From: "a@origin.example.test", Account: "acct-1"}, message, "relay", "x@remote.test", "y@remote.test")
	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed || len(s.seen()) != 2 {
		t.Fatalf("within the working set: %+v, %d calls", j.Rcpts, len(s.seen()))
	}

	tmu.Lock()
	defer tmu.Unlock()

	if want := (signCharge-1)*int64(len(message)) - int64(len(signedFields)); len(transferFree) != 2 || transferFree[0] != want || transferFree[1] != want {
		t.Fatalf("free during the transfers: %v", transferFree)
	}
}

// TestReleaseSign: the buffers go before the budget returns.
func TestReleaseSign(t *testing.T) {
	b := dkim2.NewBudget(4)

	if err := b.Acquire(context.Background(), 4); err != nil {
		t.Fatal(err)
	}

	a := &run{fields: []byte("f"), content: []byte("c")}
	a.signHeld = func() {
		// The order is the guarantee.
		if a.fields != nil || a.content != nil {
			t.Error("budget returned while the buffers were held")
		}

		b.Release(4)
	}

	if a.releaseSign(); a.fields != nil || a.content != nil || a.signHeld != nil || b.Acquire(context.Background(), 4) != nil {
		t.Fatalf("after release: %+v", a)
	}
}

// TestReserveBusy: a full working set defers within the bound and frees
// the worker; the cancelled attempt keeps its own reason.
func TestReserveBusy(t *testing.T) {
	old := signWait
	signWait = 50 * time.Millisecond

	t.Cleanup(func() { signWait = old })

	b := dkim2.NewBudget(4)
	if err := b.Acquire(context.Background(), 4); err != nil {
		t.Fatal(err)
	}

	a := &run{s: New(Config{DKIM2: &DKIM2{Signer: &fakeSigner{}, Submitted: true, Budget: b}}), l: queuewire.Lease{Sign: true, Length: 1}}
	env := smtp.Envelope{From: smtp.Path{Local: "a", Domain: "origin.example.test"}, To: []smtp.Path{{Local: "x", Domain: "remote.test"}}}
	results := make([]queuewire.Result, 1)

	if idx, _ := a.reserveSign(context.Background(), &env, []int{0}, results); len(idx) != 0 || results[0].Reason != reasonDKIM2Busy || a.signHeld != nil {
		t.Fatalf("busy: %v %+v", idx, results)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results = make([]queuewire.Result, 1)
	if a.reserveSign(ctx, &env, []int{0}, results); results[0].Reason != queuewire.ReasonCancelled {
		t.Fatalf("cancelled: %+v", results)
	}
}

// TestSignShrink: once the daemon answered, the attempt keeps one share
// of its charge, and the release returns the rest.
func TestSignShrink(t *testing.T) {
	b := dkim2.NewBudget(signCharge * 10)
	a := &run{s: New(Config{DKIM2: &DKIM2{Signer: &fakeSigner{}, Submitted: true, Budget: b}}), l: queuewire.Lease{Sign: true, Length: 10}}
	env := smtp.Envelope{From: smtp.Path{Local: "a", Domain: "origin.example.test"}, To: []smtp.Path{{Local: "x", Domain: "remote.test"}}}

	if idx, domain := a.reserveSign(context.Background(), &env, []int{0}, make([]queuewire.Result, 1)); len(idx) != 1 || domain == "" {
		t.Fatal("not reserved")
	}

	a.signShrink(12)

	if b.Free() != signCharge*10-12 {
		t.Fatalf("after the answer: %d free", b.Free())
	}

	// A plan larger than the reservation keeps it all.
	a.signShrink(1000)

	if b.Free() != signCharge*10-12 {
		t.Fatalf("grown: %d free", b.Free())
	}

	if a.releaseSign(); b.Free() != signCharge*10 {
		t.Fatalf("after the release: %d free", b.Free())
	}
}

// TestReadCopyCancelled: a stalled content stream ends with the
// attempt's context.
func TestReadCopyCancelled(t *testing.T) {
	client, server := net.Pipe()

	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	go func() { _, _ = io.Copy(io.Discard, server) }() // never answers

	a := &run{l: queuewire.Lease{Length: 10}}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)

	go func() {
		_, err := a.readCopy(ctx, &queueConn{c: ipc.NewConn(client)})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read not interrupted")
	}
}

// signedMessage carries a DKIM2 signature, so a forwarded copy of it is
// revised.
const signedMessage = "DKIM2-Signature: i=1; d=origin.test; b=x\r\n" + message

// forwardFixture runs a queue that revises forwarded copies and a
// deliverer with d (nil: no daemon), and publishes signedMessage from
// a@origin.test to team@forwarder.test, forwarded to bob@far.test.
func forwardFixture(t *testing.T, d *DKIM2, content string) (*fixture, *peer, queue.QueueID) {
	t.Helper()

	return forwardFixtureWith(t, d, content, false, nil)
}

// forwardFixtureWith is forwardFixture with a peer that may offer DSN
// and an envelope edit.
func forwardFixtureWith(t *testing.T, d *DKIM2, content string, offerDSN bool, edit func(*queue.Envelope)) (*fixture, *peer, queue.QueueID) {
	t.Helper()

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.ForwardReturn, c.ForwardBatch = "fwd", true })
	p := &peer{dsn: offerDSN, size: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	f.delivererCfg(map[string]Route{"relay": {NextHop: addr}}, func(c *Config) { c.DKIM2 = d })

	e := queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
		{Original: "team@forwarder.test", Effective: "bob@far.test", Route: "relay", Via: []queue.Via{{Origin: 0, Address: "team@forwarder.test"}}},
	}}
	if edit != nil {
		edit(&e)
	}

	return f, p, f.publishEnv(e, content, "relay")
}

// TestDKIM2Revises: a forwarded copy of a signed message goes through
// the revise route with the received and the outgoing envelope and
// leaves with the daemon's fields and the forwarder-owned reverse-path
// (M3.5 WP-7c4b).
func TestDKIM2Revises(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	f, p, qid := forwardFixture(t, &DKIM2{Signer: s, Forwarded: true, Tenant: "main"}, signedMessage)

	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts)
	}

	calls := s.seen()
	if len(calls) != 1 || calls[0].in == nil || calls[0].domain != "forwarder.test" || calls[0].tenant != "main" || calls[0].msg != signedMessage ||
		calls[0].in.MailFrom != "a@origin.test" || !slices.Equal(calls[0].in.RcptTo, []string{"team@forwarder.test"}) ||
		calls[0].env.MailFrom != "fwd@forwarder.test" || !slices.Equal(calls[0].env.RcptTo, []string{"bob@far.test"}) {
		t.Fatalf("calls %+v", calls)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != signedFields+signedMessage || len(p.mails) != 1 || !strings.HasPrefix(p.mails[0], "MAIL FROM:<FWD@FORWARDER.TEST>") {
		t.Fatalf("sent %q with %q", p.messages, p.mails)
	}
}

// TestDKIM2ReviseOutcomes: a message without DKIM2 evidence is forwarded
// classically without a call; a refusal fails the copy with 5.7.1; a
// deliverer without the revise capability defers.
func TestDKIM2ReviseOutcomes(t *testing.T) {
	t.Run("unsigned original", func(t *testing.T) {
		s := &fakeSigner{res: signedPlan}
		f, p, qid := forwardFixture(t, &DKIM2{Signer: s, Forwarded: true}, message)

		if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed || len(s.seen()) != 0 {
			t.Fatalf("state %+v, %d calls", j.Rcpts, len(s.seen()))
		}

		p.mu.Lock()
		defer p.mu.Unlock()

		if len(p.messages) != 1 || p.messages[0] != message || !strings.HasPrefix(p.mails[0], "MAIL FROM:<A@ORIGIN.TEST>") {
			t.Fatalf("sent %q with %q", p.messages, p.mails)
		}
	})

	t.Run("refused", func(t *testing.T) {
		s := &fakeSigner{res: dkim2.Result{Signed: true, Result: "fail", Disposition: "reject"}}
		f, p, qid := forwardFixture(t, &DKIM2{Signer: s, Forwarded: true}, signedMessage)

		j := f.waitFinal(qid, allFinal)
		if r := j.Rcpts[0]; r.State != queue.StateFailed || r.Code != 550 || r.Enhanced != "5.7.1" || r.Reason != reasonDKIM2Revise {
			t.Fatalf("recipient %+v", r)
		}

		p.mu.Lock()
		defer p.mu.Unlock()

		if p.conns != 0 {
			t.Fatalf("%d connections", p.conns)
		}
	})

	t.Run("tempfail", func(t *testing.T) {
		s := &fakeSigner{res: dkim2.Result{Signed: true, Result: "temperror", Disposition: "tempfail"}}
		f, _, qid := forwardFixture(t, &DKIM2{Signer: s, Forwarded: true}, signedMessage)

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 })
		if r := j.Rcpts[0]; r.State != queue.StateDeferred || r.Reason != reasonDKIM2Refused {
			t.Fatalf("recipient %+v", r)
		}
	})

	t.Run("no capability", func(t *testing.T) {
		s := &fakeSigner{res: signedPlan}
		f, _, qid := forwardFixture(t, &DKIM2{Signer: s, Submitted: true}, signedMessage)

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 })
		if j.Rcpts[0].Reason != reasonDKIM2Unavailable || len(s.seen()) != 0 {
			t.Fatalf("recipient %+v, %d calls", j.Rcpts[0], len(s.seen()))
		}
	})
}

// TestHasDKIM2: only a field of the header section counts.
func TestHasDKIM2(t *testing.T) {
	for msg, want := range map[string]bool{
		signedMessage: true,
		"Subject: x\r\ndkim2-signature: i=1\r\n\r\nbody\r\n": true,
		"Subject: x\r\n\r\nDKIM2-Signature: i=1\r\n":         false,
		"X-DKIM2-Signature: i=1\r\n\r\n":                     false,
		"Subject: x\nDKIM2-Signature: i=1\n\nbody\n":         true,
		"Subject: DKIM2-Signature: i=1\r\n\r\n":              false,
		"DKIM2-Signature : i=1\r\n\r\n":                      true,
		"DKIM2-Signature\t: i=1\r\n\r\n":                     true,
		"Subject: x\r\n DKIM2-Signature: i=1\r\n\r\n":        false,
	} {
		if got := hasDKIM2([]byte(msg)); got != want {
			t.Errorf("%q: %v", msg, got)
		}
	}
}

// TestOpenDKIM2: deliver opens the daemon for submitted mail, forwarded
// copies or both, each with its own capability file, and names the
// routes it holds (M3.5 WP-7c4b).
func TestOpenDKIM2(t *testing.T) {
	dir := t.TempDir()

	for _, name := range []string{"sign", "revise", "batch"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat(name[:1], 32)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name                string
		sign, forward, want bool
	}{
		{"off", false, false, false},
		{"submitted", true, false, true},
		{"forwarded", false, true, true},
		{"both", true, true, true},
	} {
		d := config.DKIM2Daemon{
			Enabled: true, Endpoint: "http://127.0.0.1:9", Timeout: config.Duration(time.Second), WorkingSetBytes: 1 << 20, Tenant: "main",
			Sign: tc.sign, Forward: tc.forward,
			SignCapability: config.SecretFile(filepath.Join(dir, "none")), ReviseCapability: config.SecretFile(filepath.Join(dir, "none")),
		}

		// A route that is off has no file: it is never read.
		if tc.sign {
			d.SignCapability = config.SecretFile(filepath.Join(dir, "sign"))
		}

		if tc.forward {
			d.ReviseCapability = config.SecretFile(filepath.Join(dir, "revise"))
		}

		got, err := openDKIM2(d, nil)

		switch {
		case err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case (got != nil) != tc.want:
			t.Errorf("%s: %+v", tc.name, got)
		case got != nil && (got.Submitted != tc.sign || got.Forwarded != tc.forward || got.Tenant != "main" || got.Budget.Free() != 1<<20):
			t.Errorf("%s: %+v", tc.name, got)
		}
	}

	checkOpenBatch(t, dir)

	d := config.DKIM2Daemon{Enabled: true, Endpoint: "http://127.0.0.1:9", Forward: true, ReviseCapability: config.SecretFile(filepath.Join(dir, "none"))}
	if _, err := openDKIM2(d, nil); err == nil || !strings.Contains(err.Error(), "dkim2.revise_capability") {
		t.Fatalf("missing revise capability: %v", err)
	}
}

// TestDKIM2ReviseDSN: a revised copy passes none of the originator's DSN
// parameters on under the forwarder's reverse-path, and the queue owes
// the requested success report itself (RFC 3461 §5.2.7). An unrevised copy passes them on as before.
func TestDKIM2ReviseDSN(t *testing.T) {
	dsnEnv := func(e *queue.Envelope) {
		e.Ret, e.EnvID = "HDRS", "QQ+2B1"
		e.Recipients[0].Via[0].Notify, e.Recipients[0].Via[0].ORCPT = "SUCCESS,FAILURE", "rfc822;team@forwarder.test"
	}

	for _, tc := range []struct {
		name    string
		content string
		params  bool
	}{{"revised", signedMessage, false}, {"classic", message, true}} {
		f, p, qid := forwardFixtureWith(t, &DKIM2{Signer: &fakeSigner{res: signedPlan}, Forwarded: true}, tc.content, true, dsnEnv)

		j := f.waitFinal(qid, allFinal)
		if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].ReportPending == tc.params {
			t.Errorf("%s: recipient %+v", tc.name, j.Rcpts[0])
		}

		p.mu.Lock()
		got := strings.Contains(p.mails[0], "ENVID=") || strings.Contains(p.mails[0], "RET=") ||
			strings.Contains(p.rcpts[0], "NOTIFY=") || strings.Contains(p.rcpts[0], "ORCPT=")
		p.mu.Unlock()

		if got != tc.params {
			t.Errorf("%s: MAIL %q RCPT %q", tc.name, p.mails, p.rcpts)
		}
	}
}

// fanOut forwards team@forwarder.test to bob@far.test and carol@far.test.
func fanOut(e *queue.Envelope) {
	e.Recipients = append(e.Recipients, queue.Recipient{
		Original: "team@forwarder.test", Effective: "carol@far.test", Route: "relay", Via: []queue.Via{{Origin: 0, Address: "team@forwarder.test"}},
	})
}

// TestDKIM2ReviseBatch: each copy of a fan-out is revised through the
// batch route with the complete copy set and leaves with its own fields
// and the forwarder-owned reverse-path (M3.5 WP-7c4c).
func TestDKIM2ReviseBatch(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	budget := dkim2.NewBudget(1 << 20)
	f, p, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true, Batch: true, Tenant: "main", Budget: budget}, signedMessage, false, fanOut)

	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts)
	}

	// The raised reservation is returned whole.
	if budget.Free() != budget.Size() {
		t.Fatalf("free %d of %d", budget.Free(), budget.Size())
	}

	if len(s.seen()) != 0 {
		t.Fatalf("%d single calls", len(s.seen()))
	}

	checkBatches(t, s.seenBatches())

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 2 || p.messages[0] != signedFields+signedMessage || p.messages[1] != signedFields+signedMessage {
		t.Fatalf("sent %q", p.messages)
	}

	for _, m := range p.mails {
		if !strings.HasPrefix(m, "MAIL FROM:<FWD@FORWARDER.TEST>") {
			t.Fatalf("MAIL %q", p.mails)
		}
	}
}

// checkBatches: one batch per copy, each with the original, the
// received envelope and both copies.
func checkBatches(t *testing.T, batches []batchCall) {
	t.Helper()

	if len(batches) != 2 {
		t.Fatalf("%d batches", len(batches))
	}

	for _, b := range batches {
		if b.original != signedMessage || b.in.MailFrom != "a@origin.test" || !slices.Equal(b.in.RcptTo, []string{"team@forwarder.test"}) || len(b.copies) != 2 {
			t.Fatalf("batch %+v", b)
		}

		for i, c := range b.copies {
			if c.ID != fmt.Sprintf("r%d", i) || c.Local || c.Tenant != "main" || c.Domain != "forwarder.test" || c.Out.MailFrom != "fwd@forwarder.test" ||
				string(c.Message) != signedMessage || len(c.Out.RcptTo) != 1 {
				t.Fatalf("copy %+v", c)
			}
		}
	}
}

// TestDKIM2ReviseBatchLimits: a set over the working set or the
// daemon's bounds leaves unrevised; an unsigned fan-out needs one copy's
// charge only.
func TestDKIM2ReviseBatchLimits(t *testing.T) {
	t.Run("working set", func(t *testing.T) {
		// Room for a single copy's charge, not for the batch's: the copies
		// leave unrevised.
		s := &fakeSigner{res: signedPlan}
		budget := dkim2.NewBudget(int64(signCharge*len(signedMessage)) + 1)
		f, p, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true, Batch: true, Budget: budget}, signedMessage, false, fanOut)

		j := f.waitFinal(qid, allFinal)
		if j.Rcpts[0].State != queue.StateRelayed || len(s.seenBatches()) != 0 || budget.Free() != budget.Size() {
			t.Fatalf("recipients %+v", j.Rcpts)
		}

		p.mu.Lock()
		defer p.mu.Unlock()

		if p.messages[0] != signedMessage || !strings.HasPrefix(p.mails[0], "MAIL FROM:<A@ORIGIN.TEST>") {
			t.Fatalf("sent %q with %q", p.messages, p.mails)
		}
	})

	t.Run("daemon bound", func(t *testing.T) {
		s := &fakeSigner{res: signedPlan, batchErr: fmt.Errorf("%w: batch", dkim2.ErrTooLarge)}
		f, p, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true, Batch: true}, signedMessage, false, fanOut)

		if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed {
			t.Fatalf("recipients %+v", j.Rcpts)
		}

		p.mu.Lock()
		defer p.mu.Unlock()

		if p.messages[0] != signedMessage {
			t.Fatalf("sent %q", p.messages)
		}
	})

	t.Run("unsigned in the working set", func(t *testing.T) {
		// An unsigned fan-out needs one copy's charge only.
		s := &fakeSigner{res: signedPlan}
		budget := dkim2.NewBudget(int64(signCharge*len(message)) + 1)
		f, _, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true, Batch: true, Budget: budget}, message, false, fanOut)

		j := f.waitFinal(qid, allFinal)
		if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed || len(s.seenBatches()) != 0 || budget.Free() != budget.Size() {
			t.Fatalf("recipients %+v, free %d", j.Rcpts, budget.Free())
		}
	})
}

// TestDKIM2ReviseBatchOutcomes: a deliverer without the batch capability
// defers; a refusal fails both copies; a set over the working set fails
// as too large without a call.
func TestDKIM2ReviseBatchOutcomes(t *testing.T) {
	t.Run("no capability", func(t *testing.T) {
		s := &fakeSigner{res: signedPlan}
		f, _, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true}, signedMessage, false, fanOut)

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 && j.Rcpts[1].Failures > 0 })
		if j.Rcpts[0].Reason != reasonDKIM2Unavailable || len(s.seenBatches()) != 0 {
			t.Fatalf("recipients %+v", j.Rcpts)
		}
	})

	t.Run("refused", func(t *testing.T) {
		s := &fakeSigner{res: dkim2.Result{Signed: true, Result: "fail", Disposition: "reject"}}
		f, _, qid := forwardFixtureWith(t, &DKIM2{Signer: s, Forwarded: true, Batch: true}, signedMessage, false, fanOut)

		j := f.waitFinal(qid, allFinal)
		for _, r := range j.Rcpts {
			if r.State != queue.StateFailed || r.Enhanced != "5.7.1" || r.Reason != reasonDKIM2Revise {
				t.Fatalf("recipients %+v", j.Rcpts)
			}
		}
	})
}

// checkOpenBatch: the batch capability is optional and opens the batch
// route; a missing file refuses.
func checkOpenBatch(t *testing.T, dir string) {
	t.Helper()

	d := config.DKIM2Daemon{
		Enabled: true, Endpoint: "http://127.0.0.1:9", Forward: true, WorkingSetBytes: 1 << 20,
		ReviseCapability: config.SecretFile(filepath.Join(dir, "revise")), BatchReviseCapability: config.SecretFile(filepath.Join(dir, "batch")),
	}
	if got, err := openDKIM2(d, nil); err != nil || !got.Batch {
		t.Fatalf("batch: %+v, %v", got, err)
	}

	d.BatchReviseCapability = config.SecretFile(filepath.Join(dir, "none"))
	if _, err := openDKIM2(d, nil); err == nil || !strings.Contains(err.Error(), "dkim2.batch_revise_capability") {
		t.Fatalf("missing batch capability: %v", err)
	}

	d.BatchReviseCapability = config.Secret{}
	if got, err := openDKIM2(d, nil); err != nil || got.Batch {
		t.Fatalf("without batch: %+v, %v", got, err)
	}
}

// TestReviseBatchLocalCopy: a planned local copy leaves with the
// received reverse-path and without a context in the batch.
func TestReviseBatchLocalCopy(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	a := &run{s: New(Config{DKIM2: &DKIM2{Signer: s, Forwarded: true, Batch: true, Tenant: "main"}}), l: queuewire.Lease{Revise: &queuewire.Revision{
		MailFrom: "fwd@forwarder.test", Domain: "forwarder.test", InFrom: "a@origin.test", InRcpts: []string{"team@forwarder.test"}, Self: "r1",
		Plan: []queuewire.PlanCopy{
			{ID: "r0", Local: true, Rcpt: "box@forwarder.test"},
			{ID: "r1", MailFrom: "fwd@forwarder.test", Rcpt: "bob@far.test", Domain: "forwarder.test"},
		},
	}}}

	fields, _, fail := a.reviseBatch(context.Background(), []byte(signedMessage))
	if fail != "" || string(fields) != signedFields {
		t.Fatalf("fields %q, %q", fields, fail)
	}

	b := s.seenBatches()
	if len(b) != 1 || b[0].copies[0].Out.MailFrom != "a@origin.test" || !b[0].copies[0].Local || b[0].copies[1].Out.MailFrom != "fwd@forwarder.test" {
		t.Fatalf("batches %+v", b)
	}
}
