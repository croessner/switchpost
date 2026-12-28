package receive

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/dkim2/daemonconf"
	"github.com/croessner/switchpost/internal/dnsprofile"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/proxyproto"
	"github.com/croessner/switchpost/internal/worker"
	"github.com/croessner/switchpost/smtp"
)

// CleanupSocket is the cleanup role's socket in the runtime directory.
const CleanupSocket = "cleanup.sock"

// probeInterval spaces readiness probes of cleanup.
const probeInterval = time.Second

// replyBusy refuses a connection over a connection limit. It is written
// in plaintext, also on an implicit-TLS listener: no session started, and
// a client that expects TLS just sees a failed handshake.
const replyBusy = "421 4.3.2 Service not available, closing connection\r\n"

// RoleOptions start the receive role.
type RoleOptions struct {
	Instance string
	Config   config.Instance
	// TLS holds the global TLS profiles the listeners reference.
	TLS map[string]config.TLSProfile
	// Nauthilus holds the authentication profiles.
	Nauthilus map[string]config.NauthilusProfile
	// Routes are routing.routes; receive reads which of them write
	// X-Original-To (M4.1 WP-3).
	Routes map[string]config.Route
	// DNS holds the resolver profiles of smtpd.dns_profile_ref (M5).
	DNS map[string]config.DNSProfile
	Log *slog.Logger
	// Ready is called once every listener accepts connections.
	Ready func()
	// Listen opens a listener; default net.Listen. Tests use port 0.
	Listen func(network, address string) (net.Listener, error)
	// Bound receives each listener's address after it was opened.
	Bound func(name string, addr net.Addr)
	// Metrics receives the role's metric families (M4.5 WP-4b); nil
	// records none.
	Metrics *metrics.Registry

	// Reload offers a new configuration; Candidates returns it. A
	// candidate that cannot be built, or that changes what only a
	// restart can change, is refused and the active generation stays.
	Reload <-chan struct{}
	// Activated runs after a candidate became the active generation,
	// for settings outside the role such as the log level.
	Activated func(Candidate)
	// verifyBudget is the role's one DKIM2 verification budget, shared
	// by every generation: dkim2.working_set_bytes is restart-only, and
	// transactions of an older generation still hold from it.
	verifyBudget *dkim2.Budget
	// closed lets tests observe when a generation closed its clients.
	closed func(id uint64)
	// built lets tests inspect a generation once it is complete.
	built func(g *generation)
	// Gen is the compiled generation of Config, if known.
	Gen        *config.Generation
	Candidates func() (Candidate, error)
	// Reloaded reports each reload attempt: the active generation's ID
	// and the refusal, nil on success.
	Reloaded func(id uint64, err error)

	// AdminRoles grant users rights on the role's management socket (M16.3);
	// Audit receives its records past every logging.level.
	AdminRoles  map[string]config.AdminRole
	AdminRemote map[string]config.AdminRemote
	Audit       *slog.Logger
	// authHook lets tests replace the Nauthilus paths.
	authHook func(*authService)
	// dns lets tests replace the resolver of smtpd.dns_profile_ref.
	dns dnsChecker
	// testPolicy lets tests adjust a compiled generation policy, such as
	// binding a test adapter into a stage list.
	testPolicy func(*Policy)
}

// rolePolicy opens the lookup clients and compiles the rules.
func rolePolicy(o RoleOptions) (*Policy, *lookups, error) {
	lk, err := openLookups(o.Instance, o.Config, o.TLS)
	if err != nil {
		return nil, nil, err
	}

	if ref := o.Config.DNSCheckProfile; o.dns != nil {
		lk.dns = o.dns
	} else if ref != "" {
		res, err := dnsprofile.New(config.Config{DNS: o.DNS, TLS: o.TLS}, ref)
		if err != nil {
			lk.close()

			return nil, nil, fmt.Errorf("smtpd.dns_profile_ref: %w", err)
		}

		lk.dns = resolverChecker{res}
	}

	p := policy(o.Instance, o.Config)
	p.OriginalTo, p.Onward = originalTo(o.Routes), onward(o.Routes)
	p.Rules = compileRules(o.Config, lk, o.Log)

	if p.DKIM2, err = openVerifier(o.Config, o.TLS, o.Log, o.verifyBudget); err != nil {
		lk.close()

		return nil, nil, err
	}

	return p, lk, nil
}

// openVerifier builds the daemon client of an instance that verifies
// (M3.5 WP-7c3); nil without verification. The capability file holds
// the daemon's 32 raw bytes.
func openVerifier(ic config.Instance, profiles map[string]config.TLSProfile, log *slog.Logger, budget *dkim2.Budget) (*Verifier, error) {
	d := ic.DKIM2
	if !d.Enabled || !d.Verify {
		return nil, nil //nolint:nilnil // no verification is no error
	}

	capability, err := credfile.ReadPEM(d.ProcessCapability.FilePath())
	if err != nil {
		return nil, fmt.Errorf("dkim2.process_capability: %w", err)
	}

	c, err := daemonconf.Open(d, profiles, map[dkim2.Route]dkim2.Capability{dkim2.RouteProcess: capability})
	if err != nil {
		return nil, err
	}

	return &Verifier{
		Processor: c, Tenant: d.Tenant, AuthservID: strings.ToLower(cmp.Or(d.AuthservID, ic.Hostname)),
		MessageBytes: d.MessageBytes, Budget: cmp.Or(budget, dkim2.NewBudget(d.WorkingSetBytes)), Log: log,
	}, nil
}

// RunRole serves the instance's listeners until ctx ends. Listeners open
// only after cleanup answers a probe; in M1 only loopback addresses are
// served (design D3).
func RunRole(ctx context.Context, o RoleOptions) error {
	ic := o.Config
	if ic.RuntimeDirectory == "" {
		return errors.New("core.runtime_directory is required to run the receive role")
	}

	if err := clearSpool(filepath.Join(ic.RuntimeDirectory, SpoolDirectory)); err != nil {
		return fmt.Errorf("receive spool: %w", err)
	}

	if o.Listen == nil {
		o.Listen = net.Listen
	}

	o.verifyBudget = dkim2.NewBudget(ic.DKIM2.WorkingSetBytes)

	first, err := buildGeneration(o, 1)
	if err != nil {
		return err
	}

	r := &role{o: o, tel: NewTelemetry(o.Metrics), journals: &journals{max: int(ic.Limits.DecisionHistory)}, adm: newAdmission(), gens: &gens{cur: first}, instance: newGate(ic.MaxConnections), handshakes: newGate(ic.MaxHandshakes)}
	defer r.gens.stop()

	if r.review, err = luahost.NewReviewer(o.Instance, ic, o.Gen, o.Log); err != nil {
		return fmt.Errorf("receive: lua: %w", err)
	}

	defer func() { r.review.Close() }()

	if waitForCleanup(ctx, first.p, o.Log); ctx.Err() != nil {
		return nil // stopped before cleanup became ready
	}

	lns, err := sockets(nil).bind(o, ic)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup

	stopRelay, err := r.serveRelay(ctx, &wg)
	if err != nil {
		lns.drop()

		return err
	}

	stopSubmit, err := r.serveSubmit(&wg)
	if err != nil {
		stopRelay()
		lns.drop()

		return err
	}

	if o.Ready != nil {
		o.Ready()
	}

	o.Log.Info("receive role ready", "instance", o.Instance, "listeners", len(lns.all))

	r.started = func(s *socket) { wg.Go(func() { r.accept(ctx, s, &wg) }) }
	r.use(lns, ic)

	for _, s := range lns.fresh {
		r.started(s)
	}

	var control sync.WaitGroup

	control.Go(func() { r.watchCertificates(ctx) })

	manage.Watch(ctx, &control, manage.RoleOptions{Role: "receive", Instance: o.Instance, Directory: ic.RuntimeDirectory, Roles: o.AdminRoles, Remote: o.AdminRemote, QueueUID: o.Config.IPC.QueueUID, Log: o.Log, Audit: o.Audit},
		r.control(), o.Reload, func(s *manage.Server) { s.AddMaps(r.askMap); s.AddDecisions(r.journals.find) })

	<-ctx.Done()
	control.Wait() // no socket opens after this

	for _, s := range r.open {
		_ = s.l.Close()
	}

	stopRelay()
	stopSubmit()

	wg.Wait()
	o.Log.Info("receive role stopped", "instance", o.Instance)

	return nil
}

// prepare reads the TLS and authentication files the listeners need.
func prepare(o RoleOptions) (map[string]*listenerTLS, *authService, error) {
	tlsByListener, err := buildTLS(o.Config.Listeners, o.TLS)
	if err != nil {
		return nil, nil, err
	}

	warnCertificates(tlsByListener, time.Now(), o.Log)

	for _, lt := range tlsByListener {
		if lt.crl != nil {
			lt.crl.log = o.Log
		}
	}

	auth, err := buildAuth(o.Config, o.Nauthilus, o.TLS, o.Log)
	if err != nil {
		return nil, nil, err
	}

	if auth != nil && o.authHook != nil {
		o.authHook(auth)
	}

	return tlsByListener, auth, nil
}

type role struct {
	handshakes *gate // smtpd.max_tls_handshakes
	open       sockets
	limits     map[string]*gate // smtpd.max_connections by listener
	// change is held while the generation and its listeners are replaced.
	change sync.RWMutex
	// started runs the accept loop of a new socket.
	started  func(*socket)
	tel      *Telemetry
	adm      *admission
	load     queueLoad
	o        RoleOptions
	gens     *gens
	instance *gate // smtpd.max_connections
	// review runs the active generation's config.check bindings over a
	// candidate (M7.1).
	review *luahost.Reviewer
	// journals keeps what the last sessions decided (M16.1).
	journals *journals
}

// control serves SIGHUP and the management API over the role (M16.3); a failed
// candidate keeps the active generation (POLICY "Preserve the last valid
// generation").
func (r *role) control() *manage.Control[Candidate] {
	var c *manage.Control[Candidate]

	c = manage.NewControl(manage.Loader[Candidate]{
		Load: func() (Candidate, error) {
			if r.o.Candidates == nil {
				return Candidate{}, errors.New("no configuration source for reload")
			}

			return r.o.Candidates()
		},
		Revision: func(c Candidate) string { return manage.Revision(c.Gen) },
		Trusts:   func(active, next Candidate) error { return active.Gen.AllowsNext(next.Gen, time.Now()) },
		Judge: func(ctx context.Context, n Candidate) (manage.ConfigPlan, error) {
			plan := manage.Compare(r.o.Gen, c.Active().Gen, n.Gen, "receive", r.o.Instance, restartBound(r.o, n), manage.RenewsTLS(r.o.Gen))
			findings, err := r.review.Findings(ctx, n.Config, n.Gen, strconv.FormatUint(r.gens.current(), 10))
			plan.Findings = manage.Findings(findings)

			return plan, err
		},
		Build: r.build, Changed: r.o.Reloaded, Draining: r.gens.draining,
		Bounds: func(c Candidate) config.ReloadBounds { return manage.Bounds(c.Gen) },
	}, Candidate{Config: r.o.Config, TLS: r.o.TLS, Nauthilus: r.o.Nauthilus, Routes: r.o.Routes, DNS: r.o.DNS, Gen: r.o.Gen, LogLevel: manage.LogLevel(r.o.Gen, "receive")}, r.o.Log)

	return c
}

// build makes a candidate ready; it replaces the active generation at once when it
// is published.
func (r *role) build(ctx context.Context, c Candidate, id uint64) (*manage.Ready, error) {
	o := r.o
	o.Config, o.TLS, o.Nauthilus, o.Routes, o.DNS, o.Gen = c.Config, c.TLS, c.Nauthilus, c.Routes, c.DNS, c.Gen

	review, err := r.review.Next(ctx, c.Config, c.Gen, r.gens.current())
	if err != nil {
		return nil, err
	}

	g, err := buildGeneration(o, id)
	if err != nil {
		review.Close()

		return nil, err
	}

	var bound plan

	drop := func() {
		bound.drop()
		review.Close()
		g.close()
	}

	active := r.gens.acquire()
	err = unsoundRenewal(active.tls, g.tls)
	r.gens.release(active)

	if err != nil {
		drop()

		return nil, err
	}

	// Bound now, so that a port that is taken refuses the candidate; served once
	// it is published.
	if bound, err = r.open.bind(r.o, c.Config); err != nil {
		drop()

		return nil, err
	}

	return &manage.Ready{Drop: drop, Publish: func() {
		r.change.Lock()
		r.gens.swap(g)
		r.use(bound, c.Config)
		r.change.Unlock()

		for _, s := range bound.fresh {
			r.started(s)
		}

		r.review.Close()
		r.review = review

		if r.o.Activated != nil {
			r.o.Activated(c)
		}
	}}, nil
}

// askMap answers an operator's question to a map of the active generation.
func (r *role) askMap(ctx context.Context, name, key string) (manage.MapAnswer, bool) {
	g := r.gens.acquire()
	defer r.gens.release(g)

	res, live, ok := g.lk.set.Query(ctx, g.cfg, name, key)

	return manage.Answered(res, live), ok
}

// refuse answers a connection over a limit with 421; a PROXY listener
// closes it silently, because no SMTP reply may precede a validated
// header (ARCHITECTURE "Optional PROXY protocol per listener").
func (r *role) refuse(l *listener, c net.Conn) {
	if v := l.cfg.ProxyProtocol.Version; v == "v1" || v == "v2" {
		r.tel.proxyRefused(l.name, "busy")

		_ = c.Close()

		return
	}

	busy(c, func() { r.tel.busy(l.name) })
}

func admit(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// refusers bounds the goroutines that answer refused connections, so
// that the accept loop never waits on a client.
var refusers = make(chan struct{}, 32)

// busy answers a connection over the limit with 421 and closes it; when
// too many refusals are pending it closes at once.
func busy(c net.Conn, sent func()) {
	if !admit(refusers) {
		_ = c.Close()

		return
	}

	go func() {
		defer func() { <-refusers }()

		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte(replyBusy)); err == nil {
			sent()
		}

		_ = c.Close()
	}()
}

// hookProxyOf describes the header to MTA hooks. One without a client conveyed
// nothing.
func hookProxyOf(c *proxyproto.Conn, version string) hookProxy {
	p := hookProxy{protocol: "proxy-" + version}

	if ap, err := netip.ParseAddrPort(c.Conn.RemoteAddr().String()); err == nil {
		p.port = ap.Port()
	}

	if c.Client.IsValid() {
		p.overridden = []string{"/session/client/ip", "/session/client/port"}
	}

	return p
}

// connAddrs records the client port and the server address the hooks
// name for the connection.
func (s *session) connAddrs(c net.Conn, proxy string) {
	if pc, ok := c.(*proxyproto.Conn); ok {
		s.hooks.proxy = hookProxyOf(pc, proxy)
	}

	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		s.hooks.conn.clientPort = ap.Port()
	}

	if ap, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil {
		s.hooks.conn.server = ap
	}
}

// refusePrepared refuses a client outside a prepared listener's
// prefixes before the session starts: the exemptions of a prepared copy
// reach only the forwarding service's egress (M6.1, RFC 5321 §3.1). On an
// implicit TLS port it closes without a byte: the client expects a TLS
// handshake first (RFC 8314 §3.3).
func refusePrepared(c net.Conn, lc config.Listener, client, hostname string, implicit bool) bool {
	if !lc.Prepared || rcptExempt(client, lc.PreparedClients) {
		return false
	}

	if !implicit {
		_, _ = c.Write([]byte("554 5.7.1 " + hostname + " Service not available to this client\r\n"))
	}

	return true
}

// configure gives the session what its listener and generation say.
func (s *session) configure(g *generation, name string, lc config.Listener, log *slog.Logger) {
	s.home, s.listener, s.ingress, s.admitted = g, name, lc.Protocol, lc

	s.milterService, s.removeBcc, s.addMissingHeaders, s.prepared = lc.MilterService, lc.RemoveBcc, lc.AddMissingHeaders, lc.Prepared
	s.grant.key, s.grant.log = g.grantKeys[name], log.With("listener", name)
	s.redirectAccounts, s.redirectMarker, s.redirectRoute = lc.RedirectAccounts, g.redirectMarker, string(g.cfg.RoutingDefaults.RelayHost)
	s.srsModes, s.srsBindings, s.keepOrigin = g.srsModes, g.srsBindings, g.keepOrigin

	s.maxMessage, s.maxRecipients = g.cfg.Limits.MaxMessageBytes, int(g.cfg.Limits.MaxAcceptedRecipients)
}

// serverConfig is what the SMTP layer of the session holds the client to.
func (s *session) serverConfig(ic config.Instance, lc config.Listener) smtp.ServerConfig {
	cfg := smtp.ServerConfig{
		Hostname: ic.Hostname, LMTP: s.lmtp, EightBitMIME: offers(ic, "8BITMIME"), SMTPUTF8: offers(ic, "SMTPUTF8"), RequireTLS: lc.OfferRequireTLS && offers(ic, "REQUIRETLS"), DSN: offers(ic, "DSN"),
		NoPipelining: !offers(ic, "PIPELINING"), Chunking: slices.Contains(ic.Extensions, "CHUNKING"), NoLimits: !offers(ic, "LIMITS"), HandshakeTimeout: ic.Timeouts.Handshake.Std(),
		MaxMessageBytes: ic.Limits.MaxMessageBytes, MaxRecipients: int(ic.Limits.MaxAcceptedRecipients),
		MaxMessages: int(ic.Limits.MaxSessionMessages), MaxDataLine: int(ic.Limits.MaxDataLineBytes),
		MaxPipelined: int(ic.Limits.MaxPipelinedCommands), CommandDiscard: int(ic.Limits.MaxCommandBufferBytes),
		MaxErrors: int(ic.Admission.MaxSessionErrors), MaxNonProgress: int(ic.Admission.MaxNonprogressCommands),
		ErrorDelay: ic.Admission.ErrorDelay.Std(), ErrorDelayAfter: int(ic.Admission.ErrorDelayAfter),
		MinDataRate: ic.Admission.MinDataBytesPerSecond, ProgressGrace: ic.Admission.ProgressGrace.Std(),
		CommandTimeout: ic.Timeouts.Command.Std(), DataTimeout: ic.Timeouts.Data.Std(), SessionTimeout: ic.Timeouts.Session.Std(),
		OnReply: s.replied, OnHandshake: s.handshakeDone,
		GreetingDelay: lc.GreetingDelay.Std(), ForbidUnauthPipelining: lc.RejectUnauthPipelining,
		SpaceBeforePath: slices.Contains(lc.ClientWorkarounds, workaroundSpaceBeforePath), OnSpaceBeforePath: s.spaceBeforePath,
		PrivateMailParam: s.grant.keyword(),
		// A submission listener accepts no transaction without a login (RFC
		// 6409 §4.3).
		AuthRequired: lc.Protocol == "submission",
	}

	// RCPTMAX names the DKIM2 verification ceiling when it applies
	// (rcptGate).
	cfg.RcptLimit = func() int {
		if s.verifies() {
			return dkim2.MaxRecipients
		}

		return 0
	}

	return cfg
}

// workaroundSpaceBeforePath is the smtpd.client_workarounds name.
const workaroundSpaceBeforePath = "whitespace-before-path"

// spaceBeforePath counts a command the workaround applied to and logs the
// first of the session, so an operator sees whether it is still needed.
func (s *session) spaceBeforePath() {
	s.tel.workaround(s.listener, workaroundSpaceBeforePath)

	if !s.workaroundLogged {
		s.workaroundLogged = true
		s.logger().Info("client workaround applied", "session", s.sid, "listener", s.listener, "workaround", workaroundSpaceBeforePath)
	}
}

// serve runs a connection to listener l of generation g, which the caller holds.
func (r *role) serve(ctx context.Context, g *generation, l *listener, c net.Conn) {
	opened := time.Now()

	sid := newSessionID() // also a refused PROXY header has one

	c, peer, ok := r.unwrap(ctx, l, c, sid)
	if !ok {
		return
	}

	client := remoteIP(c)
	ic, lc := g.cfg, l.cfg

	if refusePrepared(c, lc, client, ic.Hostname, g.tls[l.name] != nil && g.tls[l.name].implicit) {
		return
	}

	lmtp := l.cfg.Protocol == "lmtp"
	sess := newSession(g.p, client, lmtp)
	sess.opened, sess.sid = opened, sid
	sess.peer, sess.proxied, sess.hideClient = peer, isProxied(c), lc.TraceClient == "hide"
	sess.gens = r.gens
	sess.tel, sess.load = r.tel, &r.load
	sess.hooks.adm, sess.hooks.rules = r.adm, g.p.Rules
	sess.adm, sess.admLimits, sess.admExempt = r.adm, ic.Admission, rcptExempt(client, ic.Admission.RcptExemptClientIPs)

	defer r.tel.connected(l.name)()

	lt := g.tls[l.name]
	sess.tlsInfo = lt
	sess.configure(g, l.name, lc, r.o.Log)

	sess.connAddrs(c, lc.ProxyProtocol.Version)

	sess.journal = r.journals.start(manage.SessionRecord{Session: sess.sid, Listener: l.name, Client: client})
	sess.journal.serve(g)

	defer sess.journal.end()

	defer sess.milters.close()

	defer sess.releaseTransaction()
	defer sess.closeCleanup()

	// A session that ends before its handshake gives the slot back too.
	sess.handshakes = r.handshakes
	defer sess.freeHandshake()

	cfg := sess.serverConfig(ic, lc)
	cfg.OnPanic = func(v any) { r.o.Log.Error("session handler panic", "listener", l.name, "type", fmt.Sprintf("%T", v)) }

	if lt != nil {
		cfg.TLS, cfg.ImplicitTLS, cfg.TLSRequired = r.currentTLS(sess, l.name), lt.implicit, lt.required
	}

	// A trusted XCLIENT intermediary is not counted as a client: it
	// carries many clients, each counted once XCLIENT names it, and the
	// listener's connection limit still bounds it.
	cfg.XClient, cfg.XForward = xclientOffer(lc.XClient, peer), xforwardOffer(lc.XForward, peer)

	admitted := ic.Admission
	if cfg.XClient != nil {
		admitted.MaxConnectionsPerIP, admitted.MaxConnectionStarts = 0, 0
	}

	release, ok := r.admit(sess, c, client, admitted, &cfg)
	if !ok {
		return
	}

	// XCLIENT may replace the slot with the new client's.
	sess.admRelease = release
	defer func() { sess.admRelease() }()

	// The connect list decides before the greeting (RFC 5321 §3.1),
	// unless admission already refused the connection.
	if g.p.Rules != nil && cfg.Refuse.Code == 0 {
		cfg.Refuse = sess.connected(ctx)
	}

	if g.auth != nil && len(lc.AuthMechanisms) > 0 {
		cfg.MaxAuthAttempts = g.auth.attempts
		sess.auth = &sessionAuth{svc: g.auth, listener: l.name, mechs: lc.AuthMechanisms, proxies: lc.AuthProxyAccounts, domains: lc.AuthProxyDomains, facts: connFacts(c, sess.sid)}
	}

	err := worker.Protect("receive", "session", func() error { return cfg.Serve(ctx, c, sess) })
	_ = worker.Protect("receive", "disconnect", func() error { sess.disconnected(err); return nil })

	if errors.Is(err, smtp.ErrShutdown) {
		err = nil
	}

	sess.ended(err)
}

// remoteIP is the connection's client address, empty when it has none.
func remoteIP(c net.Conn) string {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return ""
	}

	return ap.Addr().Unmap().String()
}

// offers reports an extension within the ceiling smtpd.extensions sets.
func offers(ic config.Instance, name string) bool {
	return len(ic.Extensions) == 0 || slices.Contains(ic.Extensions, name)
}

// unwrap returns the connection to serve and the connecting peer; on a
// PROXY listener the connection names the header's client, and a refused
// header ends the connection without a reply.
func (r *role) unwrap(ctx context.Context, l *listener, c net.Conn, sid string) (net.Conn, netip.Addr, bool) {
	var peer netip.Addr
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		peer = ap.Addr().Unmap()
	}

	pp := l.cfg.ProxyProtocol
	if pp.Version != "v1" && pp.Version != "v2" {
		return c, peer, true
	}

	pc, err := r.proxied(ctx, c, peer, pp)
	if err != nil {
		r.tel.proxyRefused(l.name, proxyReason(err))
		r.o.Log.Info("proxy header refused", "session", sid, "listener", l.name, "peer", peer.String(), "reason", err)

		return nil, peer, false
	}

	return pc, peer, true
}

var errUntrustedProxy = errors.New("peer is not a trusted proxy")

// proxyReason is the metric label of a refused PROXY connection.
func proxyReason(err error) string {
	if errors.Is(err, errUntrustedProxy) {
		return "untrusted"
	}

	return "header"
}

func isProxied(c net.Conn) bool {
	_, ok := c.(*proxyproto.Conn)

	return ok
}

// proxied checks that the peer is a trusted proxy and reads its header
// (ARCHITECTURE "Optional PROXY protocol per listener").
func (r *role) proxied(ctx context.Context, c net.Conn, peer netip.Addr, pp config.ProxyProtocol) (net.Conn, error) {
	if !peer.IsValid() || !slices.ContainsFunc(prefixes(pp.TrustedPeers), func(p netip.Prefix) bool { return p.Contains(peer) }) {
		return nil, errUntrustedProxy
	}

	return proxyproto.Read(ctx, c, pp.Version, pp.HeaderTimeout.Std())
}

// connFacts are the session ID and the addresses Nauthilus receives with a password
// check: one ID for the login, the log, the footer and the session's record.
func connFacts(c net.Conn, session string) nauthilus.Facts {
	f := nauthilus.Facts{SessionID: session}

	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		f.ClientIP, f.ClientPort = ap.Addr().Unmap().String(), strconv.Itoa(int(ap.Port()))
	}

	if ap, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil {
		f.LocalIP, f.LocalPort = ap.Addr().Unmap().String(), strconv.Itoa(int(ap.Port()))
	}

	return f
}

// originalTo names the routes whose copies carry X-Original-To.
func originalTo(routes map[string]config.Route) map[string]bool {
	out := map[string]bool{}

	for name, r := range routes {
		if r.DeliveryHeaders.XOriginalTo {
			out[name] = true
		}
	}

	return out
}

func policy(name string, ic config.Instance) *Policy {
	p := &Policy{
		Instance: name, Hostname: ic.Hostname, Domains: map[string]string{}, Postmaster: cmp.Or(ic.PostmasterTarget, ic.Postmaster), MaxFinal: int(ic.MaxFinalRecipient), MaxReceived: int(ic.Limits.MaxReceivedHeaders), SoftBounce: ic.SoftBounce,
		SessionTimeout: ic.Timeouts.Session.Std(), HandoffTimeout: ic.HandoffTimeout.Std(),
		CleanupSocket: filepath.Join(ic.RuntimeDirectory, CleanupSocket), SpoolDir: filepath.Join(ic.RuntimeDirectory, SpoolDirectory), CleanupUID: ipc.ServerUID(ic.IPC.CleanupUID), DialTimeout: 5 * time.Second,
	}

	p.MaxPerDomain = int(ic.Limits.MaxPerDomain)
	// Instances built by hand, as in tests, take cleanup's defaults.
	if l := ic.Limits; l.MaxHeaderBytes > 0 {
		p.Parse = &cleanupwire.ParseLimits{HeaderBytes: int(l.MaxHeaderBytes), HeaderFields: int(l.MaxHeaderFields), MIMEDepth: int(l.MaxMIMEDepth), MIMEParts: int(l.MaxMIMEParts), BoundaryBytes: int(l.MaxMIMEBoundary)}
	}

	for _, d := range ic.InboundDomains {
		if d.Domain != "" {
			p.Domains[config.DomainKey(d.Domain)] = string(d.Route)
		}
	}

	p.Footers = map[string]string{}
	for _, f := range ic.RejectFooters {
		p.Footers[f.ReplyKey] = f.Text
	}

	p.Findings = newFindingPolicy(ic)

	p.Disclosure, p.Dispositions = ic.UnknownRecipientReply, map[string]string{}
	for _, r := range ic.RejectPolicy {
		p.Dispositions[r.ReplyKey] = r.Disposition
	}

	return p
}

// listenNetwork is the address family of a listener address: an IPv4
// address, the unspecified 0.0.0.0 included, never accepts IPv6, and an
// IPv6 address never accepts IPv4, so 0.0.0.0 and :: are two listeners.
func listenNetwork(a string) string {
	if ip, err := netip.ParseAddr(a); err == nil && ip.Unmap().Is4() {
		return "tcp4"
	}

	return "tcp6"
}

// waitForCleanup probes cleanup until it answers the handshake: receive
// accepts no connection it could not hand on.
func waitForCleanup(ctx context.Context, p *Policy, log *slog.Logger) {
	for warned := false; ; {
		c, err := dialCleanup(ctx, p)
		if err == nil {
			_ = c.Close()

			return
		}

		if !warned {
			log.Warn("waiting for cleanup", "error", err)

			warned = true
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(probeInterval):
		}
	}
}

func sortedNames(m map[string]config.Listener) []string {
	return slices.Sorted(maps.Keys(m))
}

// admit applies admission before the greeting: the client's open
// connections, connection starts and, on an implicit TLS port, TLS
// starts. Without TLS a refusal is a 421 greeting; before an implicit
// handshake nothing can be said, so the connection is closed and ok is
// false. release ends the connection's place.
func (r *role) admit(sess *session, c net.Conn, client string, a config.Admission, cfg *smtp.ServerConfig) (release func(), ok bool) {
	release, limit := r.adm.connect(client, a)
	if limit == "" && cfg.ImplicitTLS {
		if limit = r.adm.tlsStart(client, a); limit == "" && !sess.takeHandshake() {
			limit = limitHandshakes
		}

		if limit != "" {
			release()
		}
	}

	if limit == "" {
		return release, true
	}

	// Counted, and logged at debug level only: a flood of refused
	// connections must not become a flood of log lines.
	sess.tel.admission(sess.listener, limit)
	sess.logger().Debug("connection refused by admission limit", "listener", sess.listener, "limit", limit)

	if cfg.ImplicitTLS {
		_ = c.Close()

		return nil, false
	}

	cfg.Refuse = replyConnections
	if limit == limitClientEntries {
		cfg.Refuse = replyTableFull
	}

	return func() {}, true
}
