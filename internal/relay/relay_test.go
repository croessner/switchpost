package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

const (
	secretA = "0123456789abcdef0123456789abcdef"
	secretB = "fedcba9876543210fedcba9876543210"
	mail    = "Subject: synthetic\r\n\r\nbody\r\n"
)

// fakeSession admits by address and answers the content as told.
type fakeSession struct {
	f     *fixture
	begin *relayv1.Begin
}

func (s *fakeSession) Admit(_ context.Context, b *relayv1.Begin) []smtp.Reply {
	s.begin = b
	out := make([]smtp.Reply, len(b.GetRecipients()))

	for i, r := range b.GetRecipients() {
		switch {
		case strings.HasPrefix(r.GetAddress(), "later"):
			out[i] = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"later"}}
		case strings.HasPrefix(r.GetAddress(), "never"):
			out[i] = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"unknown"}}
		default:
			out[i] = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"ok"}}
		}
	}

	return out
}

func (s *fakeSession) Content(_ context.Context, body io.Reader) (smtp.Reply, string, bool) {
	b, err := io.ReadAll(body)

	s.f.mu.Lock()
	defer s.f.mu.Unlock()

	if err != nil {
		s.f.broken++

		return smtp.Reply{Code: 451, Lines: []string{"error"}}, "", true
	}

	s.f.got = append(s.f.got, string(b))
	s.f.begins = append(s.f.begins, s.begin)

	if s.f.unknown {
		return smtp.Reply{}, "", false
	}

	return s.f.final, "Q1", true
}

func (s *fakeSession) Close() {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()

	s.f.closed++
}

type fixture struct {
	t   *testing.T
	ca  *testpki.CA
	reg *Registry
	cfg ServerConfig

	mu      sync.Mutex
	final   smtp.Reply
	unknown bool
	got     []string
	begins  []*relayv1.Begin
	closed  int
	broken  int
	now     time.Time
	log     bytes.Buffer

	addr string
	conn int
	pins int
	gen  func(*Generation)
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

func (f *fixture) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()

	change()
}

func (f *fixture) conns() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.conn
}

func (f *fixture) first() *relayv1.Begin {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.begins[0]
}

func (f *fixture) contents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.got)
}

// Write takes the server's log.
func (f *fixture) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.log.Write(p)
}

type countListener struct {
	net.Listener
	f *fixture
}

func (l countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()

	l.f.mu.Lock()
	l.f.conn++
	l.f.mu.Unlock()

	return c, err
}

// pin gives the registry of the moment; every pin must be released.
func (f *fixture) pin() Generation {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.pins++

	g := Generation{
		Registry: f.reg, MaxBytes: 1 << 20, MaxRecipients: 10, MaxLine: 1000,
		Open:    func(context.Context, *Service) Session { return &fakeSession{f: f} },
		Release: func() { f.set(func() { f.pins-- }) },
	}
	if f.gen != nil {
		f.gen(&g)
	}

	return g
}

func newFixture(t *testing.T, edit func(*ServerConfig)) *fixture {
	t.Helper()

	f := &fixture{t: t, ca: testpki.NewCA(t, "relay CA"), now: time.Now(), final: smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2}, Lines: []string{"Queued"}}}
	f.reg = &Registry{Methods: []string{MethodSecret, MethodMTLS, MethodOAuth2}, Now: f.clock, Services: map[string]*Service{
		"west":  {ID: "west", Methods: []string{MethodSecret}, Permissions: []string{PermSubmit, PermHealth}, Secret: []byte(secretA), Queues: []string{"submission"}},
		"probe": {ID: "probe", Methods: []string{MethodSecret}, Permissions: []string{PermHealth}, Secret: []byte(secretB)},
		"cert":  {ID: "cert", Methods: []string{MethodMTLS}, Permissions: []string{PermSubmit}, DNSSANs: []string{"cert.test"}, Queues: []string{"submission"}, Domains: []string{"dest.test"}},
	}}

	f.cfg = ServerConfig{
		Instance: "egress", Pin: f.pin, Serving: func() bool { return true }, MaxActive: 4,
		Idle: 2 * time.Second, Total: 10 * time.Second, Log: slog.New(slog.NewTextHandler(f, nil)),
	}
	if edit != nil {
		edit(&f.cfg)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.ca.PEM)
	f.reg.ClientCAs = pool

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "relay.test").Cert}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS12})))
	relayv1.RegisterRelayServiceServer(srv, NewServer(f.cfg))

	go func() { _ = srv.Serve(countListener{l, f}) }()

	t.Cleanup(srv.Stop)

	f.addr = l.Addr().String()

	return f
}

func (f *fixture) client(edit func(*ClientConfig)) *Client {
	f.t.Helper()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(f.ca.PEM)

	c := ClientConfig{Endpoint: f.addr, TLS: &tls.Config{RootCAs: pool, ServerName: "relay.test", MinVersion: tls.VersionTLS12}, Method: MethodSecret, Service: "west", Secret: secretA, Timeout: 5 * time.Second, Idle: time.Minute}
	if edit != nil {
		edit(&c)
	}

	cl, err := NewClient(c)
	if err != nil {
		f.t.Fatal(err)
	}

	f.t.Cleanup(cl.Close)

	return cl
}

func begin(to ...string) *relayv1.Begin {
	b := &relayv1.Begin{HandoffId: "h1", AttemptId: "a1", SourceInstance: "submission", DestinationInstance: "egress", QueueId: "Q0", ReversePath: "a@src.test", Size: uint64(len(mail)),
		Provenance: &relayv1.Provenance{Origin: "external", MessageKind: "mail", Account: "acc", AcceptedAtMs: 1}}

	for i, a := range to {
		b.Recipients = append(b.Recipients, &relayv1.Recipient{Id: string(rune('a' + i)), Address: a, RemainingMs: 1000})
	}

	return b
}

func risked([]int) error { return nil }

func outcomes(r smtp.Result) string {
	var out []string
	for _, x := range r.Recipients {
		out = append(out, x.Outcome.String()+"/"+x.Phase.String())
	}

	return strings.Join(out, " ")
}

// TestAcceptance (ARCHITECTURE "Relay hosts for gRPC and SMTP", acceptance
// tests): each recipient is admitted or refused by itself; the admitted ones
// share one final reply, positive or not; the risk is recorded for them
// alone before the end.
func TestAcceptance(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)
	b := begin("one@dest.test", "two@dest.test", "later@dest.test", "never@dest.test")

	var risk []int

	res, qid := c.Handoff(t.Context(), b, strings.NewReader(mail), func(idx []int) error { risk = idx; return nil })
	if got := outcomes(res); got != "accepted/final accepted/final temporary/rcpt permanent/rcpt" || qid != "Q1" || !res.Terminated {
		t.Fatalf("%s %q %v", got, qid, res.Err)
	}

	if len(risk) != 2 || risk[0] != 0 || risk[1] != 1 || len(f.contents()) != 1 || f.contents()[0] != mail || f.first().GetProvenance().GetAccount() != "acc" {
		t.Fatalf("risk %v, content %q", risk, f.contents())
	}

	if r := res.Recipients[3].Reply; r.Code != 550 || r.Enhanced.String() != "5.1.1" {
		t.Fatalf("refusal %+v", r)
	}
}

// TestCommonRefusal: a temporary final reply reopens every admitted
// recipient; without an admitted one no content is sent. All handoffs share
// one channel.
func TestCommonRefusal(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)

	f.set(func() {
		f.final = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3}, Lines: []string{"later"}}
	})

	if res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); outcomes(res) != "temporary/final" {
		t.Fatalf("temporary refusal: %s", outcomes(res))
	}

	// No admitted recipient: no content, no risk, no acceptance.
	res, _ := c.Handoff(t.Context(), begin("never@dest.test"), strings.NewReader(mail), func([]int) error { t.Error("risk without a recipient"); return nil })
	if outcomes(res) != "permanent/rcpt" || len(f.contents()) != 1 || res.Terminated {
		t.Fatalf("refused only: %s, %d contents", outcomes(res), len(f.contents()))
	}

	if f.conns() != 1 {
		t.Fatalf("%d connections for two handoffs, want one channel", f.conns())
	}
}

// TestUncertain: without a final reply after End every admitted recipient is
// uncertain and a refused one stays refused; the same loss before End is
// temporary, and an abandoned risk marker ends the handoff without End.
func TestUncertain(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)
	f.set(func() { f.unknown = true })

	res, _ := c.Handoff(t.Context(), begin("one@dest.test", "never@dest.test"), strings.NewReader(mail), risked)
	if outcomes(res) != "uncertain/final permanent/rcpt" || status.Code(res.Err) != codes.Unavailable {
		t.Fatalf("unresolved publication: %s %v", outcomes(res), res.Err)
	}

	f.set(func() { f.unknown = false })

	res, _ = c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), func([]int) error { return errors.New("lease lost") })
	if outcomes(res) != "temporary/content" || res.Terminated || len(f.contents()) != 1 {
		t.Fatalf("abandoned: %s, %d contents", outcomes(res), len(f.contents()))
	}

	res, _ = c.Handoff(t.Context(), begin("one@dest.test"), io.MultiReader(strings.NewReader(mail), failing{}), risked)
	if outcomes(res) != "temporary/content" || len(f.contents()) != 1 {
		t.Fatalf("source failed: %s", outcomes(res))
	}
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, errors.New("queue gone") }

// TestContentChecks: a line format SMTP refuses, a message over the limit
// and a line too long are refused for good, and nothing is published.
func TestContentChecks(t *testing.T) {
	f := newFixture(t, nil)
	f.gen = func(g *Generation) { g.MaxBytes = 4096 }
	c := f.client(nil)

	for name, body := range map[string]string{
		"bare LF": "Subject: x\n\r\n", "bare CR": "Subject: x\rx\r\n", "no final CRLF": "Subject: x\r\n\r\nx", "long line": strings.Repeat("x", 999) + "\r\n", "long line at a part's end": strings.Repeat("x", 1000) + "\r\n", "size": strings.Repeat(mail, 400),
	} {
		b := begin("one@dest.test")

		res, _ := c.Handoff(t.Context(), b, strings.NewReader(body), risked)
		if got := outcomes(res); got != "permanent/final" {
			t.Errorf("%s: %s %v", name, got, res.Err)
		}
	}

	if len(f.contents()) != 0 {
		t.Fatalf("published %d refused messages", len(f.contents()))
	}

	// The limit counts the CRLF, as on the wire.
	if res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(strings.Repeat("x", 998)+"\r\n"), risked); outcomes(res) != "accepted/final" {
		t.Errorf("a line at the limit: %s %v", outcomes(res), res.Err)
	}
}

// TestTruncatedSource: a source that breaks before its own end is no end of
// the message, whatever end-of-file error it gives.
func TestTruncatedSource(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)

	for _, err := range []error{io.ErrUnexpectedEOF, fmt.Errorf("fetch: %w", io.ErrUnexpectedEOF), fmt.Errorf("fetch: %w", io.EOF)} {
		body := io.MultiReader(strings.NewReader(strings.Repeat(mail, 5000)), iotest.ErrReader(err))

		res, _ := c.Handoff(t.Context(), begin("one@dest.test"), body, func([]int) error { t.Error("risk for a truncated message"); return nil })
		if outcomes(res) != "temporary/content" || len(f.contents()) != 0 {
			t.Fatalf("%v: %s, %d published", err, outcomes(res), len(f.contents()))
		}
	}
}

// TestAttemptEnd: the wait for the final reply ends with the attempt's
// context, and the result is uncertain.
func TestAttemptEnd(t *testing.T) {
	f := newFixture(t, nil)
	stuck := make(chan struct{})

	f.gen = func(g *Generation) {
		g.Open = func(context.Context, *Service) Session { return stuckSession{&fakeSession{f: f}, stuck} }
	}

	defer close(stuck)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	start := time.Now()

	res, _ := f.client(nil).Handoff(ctx, begin("one@dest.test"), strings.NewReader(mail), risked)
	if outcomes(res) != "uncertain/final" || time.Since(start) > 3*time.Second {
		t.Fatalf("%s after %v: %v", outcomes(res), time.Since(start), res.Err)
	}
}

type stuckSession struct {
	*fakeSession
	stuck chan struct{}
}

func (s stuckSession) Content(ctx context.Context, body io.Reader) (smtp.Reply, string, bool) {
	rp, q, ok := s.fakeSession.Content(ctx, body)
	<-s.stuck

	return rp, q, ok
}

// TestOneGeneration: an RPC keeps the generation of its login; the next one
// sees the new rights.
func TestOneGeneration(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)
	pr, pw := io.Pipe()
	done := make(chan smtp.Result, 1)

	go func() {
		res, _ := c.Handoff(context.Background(), begin("one@dest.test"), pr, risked)
		done <- res
	}()

	_, _ = pw.Write([]byte(mail)) // read after the admission

	f.set(func() { f.reg = &Registry{Now: f.clock} })

	_ = pw.Close()

	if res := <-done; outcomes(res) != "accepted/final" {
		t.Errorf("a running handoff: %s %v", outcomes(res), res.Err)
	}

	if res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); status.Code(res.Err) != codes.Unauthenticated {
		t.Errorf("after the reload: %v", res.Err)
	}

	eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()

		return f.pins == 0
	})
}

func TestMailbox(t *testing.T) {
	for v, want := range map[string]bool{
		"a@b.test": true, `"a b>c"@b.test`: true, "ü@b.test": false, "a@[192.0.2.1]": true,
		"a@b.test> ENVID=x SIZE=1": false, "a@b.test>": false, "@x.test:a@b.test": false, "a": false, "": false, "Postmaster": false,
	} {
		if _, ok := Mailbox(v, false); ok != want {
			t.Errorf("%q: %v", v, ok)
		}
	}

	if _, ok := Mailbox("ü@b.test", true); !ok {
		t.Error("UTF-8 refused")
	}
}

// TestBeginChecks: what the receiver cannot judge or the service may not do
// ends before any admission.
func TestBeginChecks(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(nil)

	for name, tc := range map[string]struct {
		edit func(*relayv1.Begin)
		code codes.Code
	}{
		"unknown feature":   {func(b *relayv1.Begin) { b.Required = []string{"future"} }, codes.FailedPrecondition},
		"other destination": {func(b *relayv1.Begin) { b.DestinationInstance = "other" }, codes.FailedPrecondition},
		"foreign queue":     {func(b *relayv1.Begin) { b.SourceInstance = "mx" }, codes.PermissionDenied},
		"no recipient":      {func(b *relayv1.Begin) { b.Recipients = nil }, codes.InvalidArgument},
		"repeated id":       {func(b *relayv1.Begin) { b.Recipients = append(b.Recipients, b.Recipients[0]) }, codes.InvalidArgument},
		"address injection": {func(b *relayv1.Begin) { b.Recipients[0].Address = "a@b.test>\r\nRCPT TO:<c@d.test" }, codes.InvalidArgument},
		"parameter":         {func(b *relayv1.Begin) { b.ReversePath = "a@b.test> ENVID=x" }, codes.InvalidArgument},
		"notify injection":  {func(b *relayv1.Begin) { b.Recipients[0].Notify = "NEVER ORCPT=x" }, codes.InvalidArgument},
		"utf8 undeclared":   {func(b *relayv1.Begin) { b.ReversePath = "ü@src.test" }, codes.InvalidArgument},
		"no provenance":     {func(b *relayv1.Begin) { b.Provenance = nil }, codes.InvalidArgument},
		"size":              {func(b *relayv1.Begin) { b.Size = 1 << 30 }, codes.InvalidArgument},
	} {
		b := begin("one@dest.test")
		tc.edit(b)

		res, _ := c.Handoff(t.Context(), b, strings.NewReader(mail), risked)
		if status.Code(res.Err) != tc.code || res.Terminated || !Permanent(res.Err) {
			t.Errorf("%s: %v", name, res.Err)
		}

		for _, r := range res.Recipients {
			if r.Outcome != smtp.OutcomeTemporary {
				t.Errorf("%s: a contract failure decided a recipient: %v", name, r.Outcome)
			}
		}
	}
}

// TestLimits: a handoff beyond the active ones is refused at once, a silent
// stream ends with the idle limit, and the call window starts no RPC it has
// no room for.
func TestLimits(t *testing.T) {
	opened := make(chan struct{}, 8)

	f := newFixture(t, func(c *ServerConfig) { c.MaxActive, c.Idle = 1, 300*time.Millisecond })
	f.gen = func(g *Generation) {
		open := g.Open
		g.Open = func(ctx context.Context, s *Service) Session {
			opened <- struct{}{}

			return open(ctx, s)
		}
	}

	c := f.client(nil)

	pr, pw := io.Pipe()
	first := make(chan smtp.Result, 1)

	go func() {
		res, _ := c.Handoff(context.Background(), begin("one@dest.test"), pr, risked)
		first <- res
	}()

	<-opened

	if res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); status.Code(res.Err) != codes.ResourceExhausted || outcomes(res) != "temporary/mail" {
		t.Fatalf("beyond the active handoffs: %s %v", outcomes(res), res.Err)
	}

	// The first one sends nothing until the receiver gives up.
	time.Sleep(500 * time.Millisecond)

	_, _ = pw.Write([]byte(mail))
	_ = pw.Close()

	if res := <-first; outcomes(res) != "temporary/content" && outcomes(res) != "uncertain/content" || status.Code(res.Err) != codes.DeadlineExceeded {
		t.Fatalf("silent stream: %s %v", outcomes(res), res.Err)
	}

	calls := &Calls{}
	limit := func(c *ClientConfig) { c.Window, c.MaxCalls, c.Now, c.Calls = time.Minute, 1, f.clock, calls }
	limited := f.client(limit)

	if res, _ := limited.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); res.Err != nil {
		t.Fatal(res.Err)
	}

	var full *ErrCallLimit

	// Also for the client a reload puts in its place.
	res, _ := f.client(limit).Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked)
	if !errors.As(res.Err, &full) || !full.Next.Equal(f.clock().Add(time.Minute)) || !res.Recipients[0].Local {
		t.Fatalf("call window: %v", res.Err)
	}

	// A reload may widen the window: the calls before the old one still count.
	f.mu.Lock()
	f.now = f.now.Add(2 * time.Minute)
	f.mu.Unlock()

	hour := func(c *ClientConfig) { limit(c); c.Window = time.Hour }
	if res, _ := f.client(hour).Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); !errors.As(res.Err, &full) {
		t.Errorf("wider window: %v", res.Err)
	}

	if res, _ := f.client(limit).Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); res.Err != nil {
		t.Errorf("the short window again: %v", res.Err)
	}
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()

	for range 200 {
		if ok() {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("did not happen")
}

// TestIdleChannel: the channel opens with the first handoff, serves the
// next one, closes after its idle time and opens again on demand.
func TestIdleChannel(t *testing.T) {
	f := newFixture(t, nil)
	c := f.client(func(c *ClientConfig) { c.Idle = 300 * time.Millisecond })

	if f.conns() != 0 || c.State() != connectivity.Idle {
		t.Fatal("connected before a handoff")
	}

	for i := range 2 {
		if res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked); res.Err != nil {
			t.Fatal(res.Err)
		}

		eventually(t, func() bool { return c.State() == connectivity.Idle })

		if f.conns() != i+1 {
			t.Fatalf("%d connections after handoff %d", f.conns(), i+1)
		}
	}
}

// TestServerIdentity: another name, another issuer or no verification never
// gets a credential or an envelope.
func TestServerIdentity(t *testing.T) {
	f := newFixture(t, nil)
	other := testpki.NewCA(t, "other CA")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(other.PEM)

	for name, edit := range map[string]func(*ClientConfig){
		"name":   func(c *ClientConfig) { c.TLS.ServerName = "elsewhere.test" },
		"issuer": func(c *ClientConfig) { c.TLS.RootCAs = pool },
	} {
		c := f.client(func(c *ClientConfig) { edit(c); c.Timeout = time.Second })

		res, _ := c.Handoff(t.Context(), begin("one@dest.test"), strings.NewReader(mail), risked)
		if status.Code(res.Err) != codes.Unavailable || outcomes(res) != "temporary/mail" && outcomes(res) != "temporary/greeting" || len(f.contents()) != 0 {
			t.Errorf("%s: %s %v", name, outcomes(res), res.Err)
		}
	}

	if _, err := NewClient(ClientConfig{Endpoint: "x:1", TLS: &tls.Config{InsecureSkipVerify: true, ServerName: "x"}}); err == nil {
		t.Error("a client without verification")
	}
}
