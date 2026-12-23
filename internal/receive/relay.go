package receive

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/relay"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// The relay listener takes handoffs of other instances (M8.1). A handoff is
// an ordinary transaction of a session on the listener "grpc": the same
// mail, relay, recipient, content and quota rules decide it, so an
// authenticated service gains no right a rule does not give it. The SMTP
// dialogue's own checks (connect, HELO, AUTH) have no counterpart; the
// service login takes their place.

// handoffAccess is what a generation decides about handoffs: who may make
// them, the listener's TLS and which SMTP account belongs to which service.
type handoffAccess struct {
	services     *relay.Registry
	relayTLS     *tls.Config
	smtpServices map[string]string
}

func newHandoffAccess(ic config.Instance, profiles map[string]config.TLSProfile) (handoffAccess, error) {
	reg, err := services(ic, profiles, time.Now)
	if err != nil {
		return handoffAccess{}, err
	}

	var tc *tls.Config

	if ic.GRPCRelay.Listen != "" {
		if tc, err = grpcTLS(profiles[string(ic.GRPCRelay.TLSProfile)]); err != nil {
			return handoffAccess{}, fmt.Errorf("grpc.relay: %w", err)
		}

		reg.ClientCAs = tc.ClientCAs
	}

	return handoffAccess{services: reg, relayTLS: tc, smtpServices: smtpServices(ic)}, nil
}

// services builds the registry of a generation; keys and token issuers are
// read when it activates.
func services(ic config.Instance, profiles map[string]config.TLSProfile, now func() time.Time) (*relay.Registry, error) {
	r := &relay.Registry{Methods: ic.GRPCRelay.Methods, Services: map[string]*relay.Service{}, Now: now}

	for id, c := range ic.GRPCRelay.Services {
		s := &relay.Service{ID: id, Methods: c.Methods, Permissions: c.Permissions, DNSSANs: c.DNSSANs, Queues: c.SourceInstances, Domains: c.RecipientDomains}

		for _, a := range c.IPSANs {
			s.IPSANs = append(s.IPSANs, net.ParseIP(a))
		}

		var err error

		if s.Secret, err = relaySecret(c.Secret, "grpc.secret"); err != nil {
			return nil, fmt.Errorf("grpc service %s: %w", id, err)
		}

		if s.Previous, err = relaySecret(c.PreviousSecret, "grpc.previous_secret"); err != nil {
			return nil, fmt.Errorf("grpc service %s: %w", id, err)
		}

		if c.PreviousUntil != "" {
			if s.PreviousUntil, err = time.Parse(time.RFC3339, c.PreviousUntil); err != nil {
				return nil, fmt.Errorf("grpc service %s: %w", id, err)
			}
		}

		if c.Issuer != "" {
			if s.Token, err = tokenVerifier(c, profiles, now); err != nil {
				return nil, fmt.Errorf("grpc service %s: %w", id, err)
			}
		}

		r.Services[id] = s
	}

	return r, nil
}

// relaySecret reads a key; nil without one.
func relaySecret(s config.Secret, field string) ([]byte, error) {
	if !s.IsSet() {
		return nil, nil
	}

	k, err := credfile.ReadSecret(s, field)
	if err != nil {
		return nil, err
	}

	if len(k) < relay.MinSecret || len(k) > relay.MaxSecret {
		return nil, fmt.Errorf("%s: %d to %d octets", field, relay.MinSecret, relay.MaxSecret)
	}

	return []byte(k), nil
}

func tokenVerifier(c config.GRPCService, profiles map[string]config.TLSProfile, now func() time.Time) (relay.TokenVerifier, error) {
	var tc *tls.Config

	if c.IssuerTLSProfile != "" {
		// The key set may be served under another name of the same trust.
		p, err := credfile.ClientTLS(profiles[string(c.IssuerTLSProfile)], "")
		if err != nil {
			return nil, err
		}

		tc = p
	}

	hc := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: nil, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	return relay.NewJWTVerifier(relay.JWTConfig{Issuer: c.Issuer, Audience: c.Audience, Subject: c.Subject, Scope: c.Scope, HTTP: hc, Now: now}), nil
}

// smtpServices maps the authenticated accounts under which a service submits
// over SMTP to its ID.
func smtpServices(ic config.Instance) map[string]string {
	out := map[string]string{}

	for id, c := range ic.GRPCRelay.Services {
		for _, a := range c.SMTPAccounts {
			out[a] = id
		}
	}

	return out
}

// grpcTLS is the TLS of a gRPC listener: a client certificate is verified when
// given, and the method mtls requires one per RPC.
func grpcTLS(p config.TLSProfile) (*tls.Config, error) {
	cfg, err := credfile.ServerTLS(config.TLSProfile{MinVersion: p.MinVersion, Certificates: p.Certificates, SNI: p.SNI, Reload: p.Reload})
	if err != nil {
		return nil, err
	}

	cfg.NextProtos = []string{"h2"}

	if p.ClientCAFile != "" {
		ca, err := credfile.ReadPEM(p.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("client CA file: %w", err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("client CA file: no certificate")
		}

		cfg.ClientCAs, cfg.ClientAuth = pool, tls.VerifyClientCertIfGiven
	}

	return cfg, nil
}

// Handoffs of one service at a time wait no longer for a part of the
// content than relayIdle, and a stream lasts at most relayTotal.
const (
	relayIdle  = 2 * time.Minute
	relayTotal = 30 * time.Minute
)

// relayStop bounds how long a stopping role waits for running handoffs.
const relayStop = 10 * time.Second

// serveRelay opens the relay listener, if the instance has one, and returns
// the call that ends it after the running handoffs.
func (r *role) serveRelay(ctx context.Context, wg *sync.WaitGroup) (func(), error) {
	ic := r.o.Config
	if ic.GRPCRelay.Listen == "" {
		return func() {}, nil
	}

	srv := relay.NewServer(relay.ServerConfig{
		Instance: r.o.Instance, MaxActive: int(ic.GRPCMaxActive), Log: r.o.Log, Idle: relayIdle, Total: relayTotal,
		Pin:     r.pinHandoff,
		Serving: func() bool { return ctx.Err() == nil },
		OnHandoff: func(service, result string, took time.Duration) {
			r.tel.handoff(service, result, took)
		},
	})

	stop, err := r.serveGRPC(wg, config.GRPCListener, ic.GRPCRelay.Listen, int(ic.GRPCMaxActive), func(g *generation) *tls.Config { return g.relayTLS }, func(s *grpc.Server) {
		relayv1.RegisterRelayServiceServer(s, srv)
	})
	if err != nil {
		return nil, fmt.Errorf("grpc.relay: %w", err)
	}

	return stop, nil
}

// serveGRPC opens a gRPC listener under the name rules use for it and returns
// the call that ends it after the running calls.
func (r *role) serveGRPC(wg *sync.WaitGroup, name, address string, active int, tlsOf func(*generation) *tls.Config, register func(*grpc.Server)) (func(), error) {
	// Every connection takes the active generation's certificate and client
	// CA, so a reload renews them.
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		g := r.gens.acquire()
		defer r.gens.release(g)

		return tlsOf(g), nil
	}}

	open, err := r.o.Listen("tcp", address)
	if err != nil {
		return nil, err
	}

	l := boundedListener{Listener: open, slots: r.instance}

	if r.o.Bound != nil {
		r.o.Bound(name, l.Addr())
	}

	keep := r.o.Config.GRPCPolicy

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cfg)),
		grpc.MaxRecvMsgSize(4<<20), grpc.ConnectionTimeout(30*time.Second),
		grpc.MaxConcurrentStreams(uint32(min(active, 1000)+8)), //nolint:gosec // bounded
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: keep.MinInterval.Std(), PermitWithoutStream: keep.Idle}),
	)

	register(srv)

	wg.Go(func() {
		if err := srv.Serve(l); err != nil {
			r.o.Log.Error("gRPC listener failed", "listener", name, "error", err)
		}
	})

	r.o.Log.Info("gRPC listener ready", "listener", name, "address", l.Addr().String())

	return func() {
		t := time.AfterFunc(relayStop, srv.Stop)
		defer t.Stop()

		srv.GracefulStop()
	}, nil
}

// boundedListener counts the connections against smtpd.max_connections like
// those of the SMTP listeners; one beyond it is closed.
type boundedListener struct {
	net.Listener
	slots *gate
}

func (l boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		if l.slots.enter() {
			return &boundedConn{Conn: c, free: sync.OnceFunc(l.slots.leave)}, nil
		}

		_ = c.Close()
	}
}

type boundedConn struct {
	net.Conn
	free func()
}

func (c *boundedConn) Close() error {
	defer c.free()

	return c.Conn.Close()
}

// handoffSession is one handoff as a transaction.
type handoffSession struct{ s *session }

// pinHandoff gives an RPC the active generation until its end.
func (r *role) pinHandoff() relay.Generation {
	g := r.gens.acquire()

	return relay.Generation{
		Registry: g.services, Release: func() { r.gens.release(g) },
		Open:     func(ctx context.Context, svc *relay.Service) relay.Session { return r.openHandoff(ctx, g, svc) },
		MaxBytes: g.cfg.Limits.MaxMessageBytes, MaxRecipients: int(g.cfg.Limits.MaxAcceptedRecipients), MaxLine: int(g.cfg.Limits.MaxDataLineBytes),
	}
}

func (r *role) openHandoff(ctx context.Context, g *generation, svc *relay.Service) relay.Session {
	s := r.grpcSession(ctx, g, config.GRPCListener, "relay")
	s.service = svc.ID

	return &handoffSession{s: s}
}

var replyRelaySyntax = smtp.Reply{Code: 501, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 4}, Lines: []string{"Invalid envelope"}}

// Admit runs MAIL and RCPT with the paths and parameters the SMTP parser
// would have given for the same envelope.
func (h *handoffSession) Admit(ctx context.Context, b *relayv1.Begin) []smtp.Reply {
	h.s.helo = b.GetSourceInstance()
	h.s.source = sourceOf(b)
	out := make([]smtp.Reply, len(b.GetRecipients()))

	all := func(rp smtp.Reply) []smtp.Reply {
		for i := range out {
			out[i] = rp
		}

		return out
	}

	from := smtp.MailFrom{Path: smtp.Path{Null: true}, Params: mailParams(b), SMTPUTF8: b.GetSmtputf8()}

	if v := b.GetReversePath(); v != "" {
		var ok bool
		if from.Path, ok = relay.Mailbox(v, b.GetSmtputf8()); !ok {
			return all(replyRelaySyntax)
		}
	}

	if h.gated(ctx, b) {
		return all(replyDataDefer)
	}

	if rp := h.s.Mail(ctx, from); rp.Code != 0 {
		return all(rp)
	}

	// Copies come last, so that the visible recipients are numbered without them.
	order := make([]int, 0, len(b.GetRecipients()))
	for _, hidden := range []bool{false, true} {
		for i, r := range b.GetRecipients() {
			if r.GetHidden() == hidden {
				order = append(order, i)
			}
		}
	}

	for _, i := range order {
		r := b.GetRecipients()[i]

		path, ok := relay.Mailbox(r.GetAddress(), b.GetSmtputf8())
		if !ok {
			out[i] = replyRelaySyntax

			continue
		}

		before := h.mark()

		if out[i] = h.s.Rcpt(ctx, smtp.RcptTo{Path: path, Params: params([2]string{"NOTIFY", r.GetNotify()}, [2]string{"ORCPT", r.GetOrcpt()})}); out[i].Code == 0 {
			h.handed(before, r)

			out[i] = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"Recipient OK"}}
		}
	}

	return out
}

// gated runs the submission.handoff calls over the envelope as the service
// handed it over and reports a deferral. A native submission has calls of its
// own.
func (h *handoffSession) gated(ctx context.Context, b *relayv1.Begin) bool {
	r := h.s.p.Rules
	if h.s.submission != nil || !r.hasCalls("submission.handoff") {
		return false
	}

	n := &nativeCall{service: h.s.service, sender: b.GetReversePath(), kind: "message"}
	if k := b.GetProvenance().GetMessageKind(); k != "" && k != "mail" {
		n.kind = "dsn"
	}

	for _, rc := range b.GetRecipients() {
		n.rcpts = append(n.rcpts, rc.GetAddress())
	}

	return r.callGate(ctx, "submission.handoff", h.s.facts(), extRequest{stage: "handoff", native: n}) == "defer"
}

// sourceOf is what the source instance recorded about the message.
func sourceOf(b *relayv1.Begin) *queuewire.Accepted {
	p := b.GetProvenance()

	return &queuewire.Accepted{Instance: b.GetSourceInstance(), QueueID: b.GetQueueId(), Session: p.GetSession(), Ingress: p.GetIngress(), Origin: p.GetOrigin(), Kind: p.GetMessageKind(), Account: p.GetAccount(), AtMs: p.GetAcceptedAtMs()}
}

// handoffMark is the transaction before a RCPT.
type handoffMark struct{ rcpts, origins int }

func (h *handoffSession) mark() handoffMark {
	return handoffMark{rcpts: len(h.s.rcpts), origins: h.s.origins}
}

// handed gives the recipients the RCPT since m reached what the source instance knows
// of them: the time left, and that a copy is one.
func (h *handoffSession) handed(m handoffMark, r *relayv1.Recipient) {
	var end time.Time
	if r.GetRemainingMs() > 0 {
		end = time.Now().Add(time.Duration(min(r.GetRemainingMs(), int64(maxHandoffLifetime/time.Millisecond))) * time.Millisecond).UTC().Truncate(time.Microsecond)
	}

	if r.GetHidden() {
		h.hide(m, r.GetAddress(), end)

		return
	}

	for i := range h.s.rcpts {
		e := &h.s.rcpts[i]

		switch {
		case i >= m.rcpts:
			e.Expires = end
		case slices.ContainsFunc(e.Via, func(v queuewire.Via) bool { return v.Origin == m.origins }):
			// One copy serves both, for as long as either may wait.
			e.Expires = longer(e.Expires, end)
		}
	}
}

// longer is the later end of two lifetimes; zero is the queue's own.
func longer(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}

	if a.After(b) {
		return a
	}

	return b
}

// hide makes the RCPT since m an automatic copy as it was at the source: no report
// about it leaves, nobody else on the message learns of it, and it is not copied
// again. One mailbox gets one copy.
func (h *handoffSession) hide(m handoffMark, address string, end time.Time) {
	s := h.s
	of := func(v queuewire.Via) bool { return v.Origin == m.origins }
	kept := slices.Clone(s.rcpts[:m.rcpts])
	added := slices.Clone(s.rcpts[m.rcpts:])

	for i := range kept {
		if slices.ContainsFunc(kept[i].Via, of) {
			c := kept[i]
			added = append(added, c)
			kept[i].Via = slices.DeleteFunc(slices.Clone(c.Via), of)
		}
	}

	for _, c := range added {
		i := slices.IndexFunc(kept, func(e cleanupwire.Recipient) bool {
			return e.Effective == c.Effective && e.Route == c.Route && len(e.Via) == 1 && e.Via[0].Hidden
		})
		if i >= 0 {
			kept[i].Expires = longer(kept[i].Expires, end)

			continue
		}

		c.Via, c.Expires = []queuewire.Via{{Origin: queuewire.NoOrigin, Address: address, Rule: "bcc", RuleID: "handoff", Hidden: true}}, end
		kept = append(kept, c)
	}

	s.rcpts = kept

	if m.origins < len(s.sources) {
		s.sources[m.origins].hidden = true
	}
}

// maxHandoffLifetime keeps a handed over lifetime within what a duration holds.
const maxHandoffLifetime = 365 * 24 * time.Hour

// mailParams are the MAIL parameters of an envelope.
func mailParams(b *relayv1.Begin) []smtp.Param {
	size := ""
	if b.GetSize() > 0 {
		size = strconv.FormatUint(b.GetSize(), 10)
	}

	out := params([2]string{"RET", b.GetRet()}, [2]string{"ENVID", b.GetEnvid()}, [2]string{"SIZE", size})

	if b.GetEightBit() {
		out = append(out, smtp.Param{Keyword: "BODY", Value: "8BITMIME", HasValue: true})
	}

	if b.GetSmtputf8() {
		out = append(out, smtp.Param{Keyword: "SMTPUTF8"})
	}

	if b.GetRequireTls() {
		out = append(out, smtp.Param{Keyword: "REQUIRETLS"})
	}

	return out
}

// params are those of the named parameters that have a value.
func params(ps ...[2]string) []smtp.Param {
	var out []smtp.Param

	for _, p := range ps {
		if p[1] != "" {
			out = append(out, smtp.Param{Keyword: p[0], Value: p[1], HasValue: true})
		}
	}

	return out
}

// Content runs DATA; a closed session without a reply is an outcome nobody
// may claim.
func (h *handoffSession) Content(ctx context.Context, body io.Reader) (smtp.Reply, string, bool) {
	if rp := h.s.DataStart(ctx); rp.Code != 0 && rp.Code != 354 {
		return rp, "", true
	}

	res := h.s.Data(ctx, body)
	if res.Close || len(res.Replies) != 1 {
		return smtp.Reply{}, "", false
	}

	rp := res.Replies[0]

	// A message a filter discarded has no queue ID.
	qid, ok := strings.CutPrefix(strings.Join(rp.Lines, " "), "Queued as ")
	if !ok {
		qid = ""
	}

	return rp, qid, true
}

// Close ends the transaction.
func (h *handoffSession) Close() {
	h.s.journal.end()
	h.s.endTrace()
	h.s.milters.close()
	h.s.closeCleanup()
	h.s.releaseTransaction()
}

// handoff counts a finished handoff by service and result.
func (t *Telemetry) handoff(service, result string, took time.Duration) {
	if t == nil {
		return
	}

	t.handoffs.Inc(metrics.Value(strings.ToLower(service)), result)
	t.handoffTime.Observe(took.Seconds(), metrics.Value(strings.ToLower(service)), result)
}
