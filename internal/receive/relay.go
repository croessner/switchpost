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

	cfg, err := credfile.ServerTLS(config.TLSProfile{MinVersion: p.MinVersion, Certificates: p.Certificates})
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

	l, err := r.o.Listen("tcp", ic.GRPCRelay.Listen)
	if err != nil {
		return nil, fmt.Errorf("grpc.relay: %w", err)
	}

	if r.o.Bound != nil {
		r.o.Bound(config.GRPCListener, l.Addr())
	}

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cfg)),
		grpc.MaxRecvMsgSize(4<<20), grpc.ConnectionTimeout(30*time.Second),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: ic.GRPCPolicy.MinInterval.Std(), PermitWithoutStream: ic.GRPCPolicy.Idle}),
	)

	relayv1.RegisterRelayServiceServer(srv, relay.NewServer(relay.ServerConfig{
		Instance: r.o.Instance, MaxActive: int(ic.GRPCMaxActive), Log: r.o.Log, Idle: relayIdle, Total: relayTotal,
		MaxBytes: ic.Limits.MaxMessageBytes, MaxRecipients: int(ic.Limits.MaxAcceptedRecipients), MaxLine: int(ic.Limits.MaxDataLineBytes),
		Registry: func() *relay.Registry {
			g := r.gens.acquire()
			defer r.gens.release(g)

			return g.services
		},
		Open:    r.openHandoff,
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

// handoffSession is one handoff as a transaction.
type handoffSession struct {
	r  *role
	g  *generation
	s  *session
	id string
}

func (r *role) openHandoff(ctx context.Context, svc *relay.Service) relay.Session {
	g := r.gens.acquire()

	client := ""

	var remote netip.Addr

	if p, ok := peer.FromContext(ctx); ok {
		if ap, err := netip.ParseAddrPort(p.Addr.String()); err == nil {
			remote = ap.Addr().Unmap()
			client = remote.String()
		}
	}

	s := newSession(g.p, client, false)
	s.gens, s.tel, s.peer, s.service = r.gens, r.tel, remote, svc.ID
	s.listener, s.ingress = config.GRPCListener, "relay"
	s.srsModes, s.srsBindings = g.srsModes, g.srsBindings
	s.protocol = cleanupwire.ProtocolHandoff

	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			s.tls = &cleanupwire.TLS{Version: tls.VersionName(info.State.Version), Cipher: tls.CipherSuiteName(info.State.CipherSuite)}
		}
	}

	return &handoffSession{r: r, g: g, s: s, id: svc.ID}
}

var replyRelaySyntax = smtp.Reply{Code: 501, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 4}, Lines: []string{"Invalid envelope"}}

// Admit runs MAIL and RCPT. The arguments go through the SMTP parser, so an
// envelope means exactly what it would mean on the wire.
func (h *handoffSession) Admit(ctx context.Context, b *relayv1.Begin) []smtp.Reply {
	h.s.helo = b.GetSourceInstance()
	out := make([]smtp.Reply, len(b.GetRecipients()))

	all := func(rp smtp.Reply) []smtp.Reply {
		for i := range out {
			out[i] = rp
		}

		return out
	}

	from, err := smtp.ParseMailFrom(mailArgument(b), smtp.MailOptions{SMTPUTF8Offered: true})
	if err != nil {
		return all(replyRelaySyntax)
	}

	if rp := h.s.Mail(ctx, from); rp.Code != 0 {
		return all(rp)
	}

	for i, r := range b.GetRecipients() {
		arg := "TO:<" + r.GetAddress() + ">" + param("NOTIFY", r.GetNotify()) + param("ORCPT", r.GetOrcpt())

		to, err := smtp.ParseRcptTo(arg, smtp.RcptOptions{SMTPUTF8: from.SMTPUTF8})
		if err != nil {
			out[i] = replyRelaySyntax

			continue
		}

		if out[i] = h.s.Rcpt(ctx, to); out[i].Code == 0 {
			out[i] = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"Recipient OK"}}
		}
	}

	return out
}

func mailArgument(b *relayv1.Begin) string {
	arg := "FROM:<" + b.GetReversePath() + ">" + param("RET", b.GetRet()) + param("ENVID", b.GetEnvid())
	if b.GetSize() > 0 {
		arg += fmt.Sprintf(" SIZE=%d", b.GetSize())
	}

	for _, p := range []struct {
		set  bool
		text string
	}{{b.GetEightBit(), " BODY=8BITMIME"}, {b.GetSmtputf8(), " SMTPUTF8"}, {b.GetRequireTls(), " REQUIRETLS"}} {
		if p.set {
			arg += p.text
		}
	}

	return arg
}

func param(k, v string) string {
	if v == "" {
		return ""
	}

	return " " + k + "=" + v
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

// Close releases the transaction and the generation.
func (h *handoffSession) Close() {
	h.s.endTrace()
	h.s.milters.close()
	h.s.closeCleanup()
	h.s.releaseTransaction()
	h.r.gens.release(h.g)
}

// handoff counts a finished handoff by service and result.
func (t *Telemetry) handoff(service, result string, took time.Duration) {
	if t == nil {
		return
	}

	t.handoffs.Inc(metrics.Value(strings.ToLower(service)), result)
	t.handoffTime.Observe(took.Seconds(), metrics.Value(strings.ToLower(service)), result)
}
