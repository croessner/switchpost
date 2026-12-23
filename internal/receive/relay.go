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
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/manage"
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

	tc, err := relayTLS(ic, profiles)
	if err != nil {
		return handoffAccess{}, fmt.Errorf("grpc.relay: %w", err)
	}

	if tc != nil {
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

// relayTLS is the listener's TLS, nil without a listener: a client certificate is verified when
// given, and the method mtls requires one per RPC.
func relayTLS(ic config.Instance, profiles map[string]config.TLSProfile) (*tls.Config, error) {
	if ic.GRPCRelay.Listen == "" {
		return nil, nil //nolint:nilnil // no listener is no error
	}

	p := profiles[string(ic.GRPCRelay.TLSProfile)]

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

	// Every connection takes the active generation's certificate and client
	// CA, so a reload renews them.
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		g := r.gens.acquire()
		defer r.gens.release(g)

		return g.relayTLS, nil
	}}

	open, err := r.o.Listen("tcp", ic.GRPCRelay.Listen)
	if err != nil {
		return nil, fmt.Errorf("grpc.relay: %w", err)
	}

	l := boundedListener{Listener: open, slots: r.instance}

	if r.o.Bound != nil {
		r.o.Bound(config.GRPCListener, l.Addr())
	}

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cfg)),
		grpc.MaxRecvMsgSize(4<<20), grpc.ConnectionTimeout(30*time.Second),
		grpc.MaxConcurrentStreams(uint32(min(ic.GRPCMaxActive, 1000)+8)), //nolint:gosec // bounded
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: ic.GRPCPolicy.MinInterval.Std(), PermitWithoutStream: ic.GRPCPolicy.Idle}),
	)

	relayv1.RegisterRelayServiceServer(srv, relay.NewServer(relay.ServerConfig{
		Instance: r.o.Instance, MaxActive: int(ic.GRPCMaxActive), Log: r.o.Log, Idle: relayIdle, Total: relayTotal,
		Pin:     r.pinHandoff,
		Serving: func() bool { return ctx.Err() == nil },
		OnHandoff: func(service, result string, took time.Duration) {
			r.tel.handoff(service, result, took)
		},
	}))

	wg.Go(func() {
		if err := srv.Serve(l); err != nil {
			r.o.Log.Error("relay listener failed", "error", err)
		}
	})

	r.o.Log.Info("relay listener ready", "address", l.Addr().String(), "services", len(ic.GRPCRelay.Services))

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
	slots chan struct{}
}

func (l boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		if admit(l.slots) {
			return &boundedConn{Conn: c, free: sync.OnceFunc(func() { <-l.slots })}, nil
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
	client := ""

	var remote netip.Addr

	if p, ok := peer.FromContext(ctx); ok {
		if ap, err := netip.ParseAddrPort(p.Addr.String()); err == nil {
			remote = ap.Addr().Unmap()
			client = remote.String()
		}
	}

	s := newSession(g.p, client, false)
	s.fixed, s.tel, s.peer, s.service = g, r.tel, remote, svc.ID
	s.listener, s.ingress = config.GRPCListener, "relay"
	s.srsModes, s.srsBindings = g.srsModes, g.srsBindings
	s.protocol = cleanupwire.ProtocolHandoff
	s.journal = r.journals.start(manage.SessionRecord{Session: s.sid, Listener: s.listener, Client: client})

	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			s.tls = &cleanupwire.TLS{Version: tls.VersionName(info.State.Version), Cipher: tls.CipherSuiteName(info.State.CipherSuite)}
		}
	}

	return &handoffSession{s: s}
}

var replyRelaySyntax = smtp.Reply{Code: 501, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 4}, Lines: []string{"Invalid envelope"}}

// Admit runs MAIL and RCPT with the paths and parameters the SMTP parser
// would have given for the same envelope.
func (h *handoffSession) Admit(ctx context.Context, b *relayv1.Begin) []smtp.Reply {
	h.s.helo = b.GetSourceInstance()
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

	if rp := h.s.Mail(ctx, from); rp.Code != 0 {
		return all(rp)
	}

	for i, r := range b.GetRecipients() {
		path, ok := relay.Mailbox(r.GetAddress(), b.GetSmtputf8())
		if !ok {
			out[i] = replyRelaySyntax

			continue
		}

		if out[i] = h.s.Rcpt(ctx, smtp.RcptTo{Path: path, Params: params([2]string{"NOTIFY", r.GetNotify()}, [2]string{"ORCPT", r.GetOrcpt()})}); out[i].Code == 0 {
			out[i] = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"Recipient OK"}}
		}
	}

	return out
}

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

	return rp, strings.TrimPrefix(strings.Join(rp.Lines, " "), "Queued as "), true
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
