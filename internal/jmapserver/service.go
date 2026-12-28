package jmapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus/profile"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/proxyproto"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
)

const (
	headerTimeout = 5 * time.Second
	readTimeout   = time.Minute
	idleTimeout   = 2 * time.Minute
	maxHeaders    = 32 << 10
	// oldPeers is how long replaced clients live: longer than any call.
	oldPeers = 15 * time.Minute
	gauges   = 15 * time.Second
	// maxHeadersPending bounds connections whose PROXY header is awaited.
	maxHeadersPending = 256
)

// Options configure Run. Reload requests a reload (SIGHUP) and Candidates
// compiles the configuration again; Gen is the generation the program started
// with. Every setting of the service is restart-class: a reload reads the
// certificates, CA files and secrets again and applies the log level
// (Activated).
type Options struct {
	Config     config.Config
	Log        *slog.Logger
	Reload     <-chan struct{}
	Candidates func() (config.Config, *config.Generation, error)
	Gen        *config.Generation
	Activated  func(config.Config)
	Metrics    *metrics.Registry
}

// connect builds the clients of the services behind the server.
func connect(c config.Config) (_ *peers, err error) {
	svc, p := c.JMAPService, &peers{}

	defer func() {
		if err != nil {
			p.close()
		}
	}()

	n := c.Nauthilus[string(svc.Authentication.Profile)]

	pw, err := profile.Password(n.Password, c.TLS)
	if err != nil {
		return nil, err
	}

	p.password = pw
	p.closers = append(p.closers, func() { _ = pw.Close() })

	tok, err := profile.OAuth(n.OAuth, c.TLS)
	if err != nil {
		return nil, err
	}

	if tok != nil {
		p.token = tok
		p.closers = append(p.closers, tok.Close)
	}

	u, err := url.Parse(svc.MailStore.SessionURL)
	if err != nil {
		return nil, errors.New("jmap.session_url is no URL")
	}

	tc, err := credfile.ClientTLS(c.TLS[string(svc.MailStore.TLSProfile)], u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("jmap.mail_store: %w", err)
	}

	if p.mail, err = newMailStore(svc.MailStore.SessionURL, tc, svc.MailStore.Timeout.Std()); err != nil {
		return nil, err
	}

	p.closers = append(p.closers, p.mail.close)

	host, _, _ := net.SplitHostPort(svc.Handoff.Endpoint)

	if tc, err = credfile.ClientTLS(c.TLS[string(svc.Handoff.TLSProfile)], host); err != nil {
		return nil, fmt.Errorf("jmap.handoff: %w", err)
	}

	if p.conn, err = dial(svc.Handoff.Endpoint, tc); err != nil {
		return nil, errors.New("jmap.handoff: invalid endpoint")
	}

	p.closers = append(p.closers, func() { _ = p.conn.Close() })

	return p, nil
}

func newDispatcher(s *Server) *dispatcher {
	return &dispatcher{
		store: s.store, log: s.log, instance: s.settings.Handoff.Instance, timeout: s.settings.Handoff.Timeout.Std(), retention: s.settings.Retention.Std(), poll: pollEvery,
		addresses: s.addresses, changed: s.events.wake,
		api: func() submissionv1.SubmissionServiceClient {
			return submissionv1.NewSubmissionServiceClient(s.peers.Load().conn)
		},
	}
}

func openDatabase(ctx context.Context, c config.Config) (*store, error) {
	svc := c.JMAPService

	conn, err := pgpool.FromProfile(c.PostgreSQL[string(svc.Storage)], c.TLS)
	if err != nil {
		return nil, fmt.Errorf("jmap.storage_profile_ref: %w", err)
	}

	return openStore(ctx, conn, storeSettings{
		instance: svc.Handoff.Instance,
		pending:  svc.Limits.Pending, pendingBytes: svc.Limits.PendingBytesAccount, pendingTotal: svc.Limits.PendingBytes, retention: svc.Retention.Std(),
	})
}

// Run serves JMAP until ctx ends. When it returns, no request and no handoff
// runs any more.
func Run(ctx context.Context, o Options) error {
	svc := o.Config.JMAPService
	if svc.Listen == "" {
		return errors.New("jmap.service.jmap.listen is required to run the JMAP submission server")
	}

	listener, err := credfile.ServerTLS(o.Config.TLS[string(svc.TLSProfile)])
	if err != nil {
		return fmt.Errorf("jmap.tls_profile_ref: %w", err)
	}

	p, err := connect(o.Config)
	if err != nil {
		return err
	}

	st, err := openDatabase(ctx, o.Config)
	if err != nil {
		p.close()

		return err
	}
	defer st.close()

	s := newServer(svc, st, p, o.Log, o.Metrics)
	defer func() { s.peers.Load().close() }()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", svc.Listen)
	if err != nil {
		return err
	}

	r := &reloader{options: o, server: s}
	r.listener.Store(listener)

	ctx, stop := context.WithCancel(ctx)

	var wg sync.WaitGroup

	wg.Go(func() { r.run(ctx) })
	wg.Go(func() { s.events.run(ctx) })
	wg.Go(func() { s.dispatcher.run(ctx) })
	wg.Go(func() { s.measure(ctx, o.Metrics) })

	o.Log.Info("jmap submission server ready", "listen", ln.Addr().String(), "public_url", svc.PublicURL, "instance", svc.Handoff.Instance)

	err = s.listen(ctx, tls.NewListener(announce(ctx, ln, svc.TrustedProxies), &tls.Config{
		MinVersion:         tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return r.listener.Load(), nil },
	}))

	stop()
	wg.Wait()

	if err == nil {
		o.Log.Info("jmap submission server stopped")
	}

	return err
}

// listen answers on ln until ctx ends and then lets running requests finish.
func (s *Server) listen(ctx context.Context, ln net.Listener) error {
	// The longest request sends one more message right before startTime.
	whole := startTime + 5*s.settings.MailStore.Timeout.Std() + s.settings.Handoff.Timeout.Std() + readTimeout

	// Event streams end with the server, other requests finish.
	streams, end := context.WithCancel(context.WithoutCancel(ctx))
	defer end()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == pathEvents {
				rctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				defer context.AfterFunc(streams, cancel)()

				r = r.WithContext(rctx)
			}

			s.handler.ServeHTTP(w, r)
		}),
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		ReadHeaderTimeout: headerTimeout, ReadTimeout: readTimeout, WriteTimeout: whole, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaders,
	}

	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)

		end()

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), whole)
		defer cancel()

		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	})

	err := srv.Serve(ln)

	if !stop() {
		<-stopped
	}

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// measure keeps the gauges of what is stored.
func (s *Server) measure(ctx context.Context, reg *metrics.Registry) {
	count := reg.Gauge("switchpost_jmap_submissions", "Submissions that have not ended, by phase.", "phase")
	bytes := reg.Gauge("switchpost_jmap_pending_bytes", "Size of the messages not handed over yet.")
	foreign := reg.Gauge("switchpost_jmap_foreign_submissions", "Submissions that have not ended and only another submission instance can finish.")

	tick := time.NewTicker(gauges)
	defer tick.Stop()

	for {
		if b, err := s.store.backlog(ctx); err == nil {
			bytes.Set(float64(b.bytes))
			foreign.Set(float64(b.foreign))

			for phase, c := range b.count {
				count.Set(float64(c), phase)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// announced is a listener whose trusted peers start with a PROXY header. The
// header is read beside Accept, so that a silent peer delays nobody.
type announced struct {
	net.Listener

	trusted []netip.Prefix
	ready   chan net.Conn
	failed  chan error
	done    chan struct{}
	once    sync.Once
}

func announce(ctx context.Context, ln net.Listener, proxies []string) net.Listener {
	if len(proxies) == 0 {
		return ln
	}

	a := &announced{Listener: ln, ready: make(chan net.Conn), failed: make(chan error, 1), done: make(chan struct{})}
	for _, p := range proxies {
		a.trusted = append(a.trusted, netip.MustParsePrefix(p)) // validated at load
	}

	go a.run(ctx)

	return a
}

func (a *announced) run(ctx context.Context) {
	places := make(chan struct{}, maxHeadersPending)

	for {
		c, err := a.Listener.Accept()
		if err != nil {
			a.failed <- err

			return
		}

		peer, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if !slices.ContainsFunc(a.trusted, func(p netip.Prefix) bool { return p.Contains(peer.Addr().Unmap()) }) {
			a.give(c)

			continue
		}

		places <- struct{}{}

		go func() {
			defer func() { <-places }()

			pc, err := proxyproto.Read(ctx, c, "v2", headerTimeout)
			if err != nil {
				_ = c.Close()

				return
			}

			_ = c.SetReadDeadline(time.Time{})

			a.give(pc)
		}()
	}
}

func (a *announced) give(c net.Conn) {
	select {
	case a.ready <- c:
	case <-a.done:
		_ = c.Close()
	}
}

func (a *announced) Accept() (net.Conn, error) {
	select {
	case c := <-a.ready:
		return c, nil
	case err := <-a.failed:
		return nil, err
	}
}

func (a *announced) Close() error {
	a.once.Do(func() { close(a.done) })

	return a.Listener.Close()
}

// reloader applies SIGHUP.
type reloader struct {
	options  Options
	server   *Server
	listener atomic.Pointer[tls.Config]
}

func (r *reloader) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.options.Reload:
			if err := r.reload(ctx); err != nil {
				r.options.Log.Error("reload refused, keeping the active generation", "error", err)
			} else {
				r.options.Log.Info("reload activated")
			}
		}
	}
}

// reload refuses a candidate that changes a restart-class value and otherwise
// reads every file again before it uses one.
func (r *reloader) reload(ctx context.Context) error {
	c, g, err := r.options.Candidates()
	if err != nil {
		return err
	}

	if bound := config.RestartChanges(r.options.Gen, g, "jmap", ""); len(bound) > 0 {
		return fmt.Errorf("changes need a restart of the JMAP submission server: %s", strings.Join(bound, ", "))
	}

	// A stop during the compile activates nothing.
	if err := ctx.Err(); err != nil {
		return err
	}

	listener, err := credfile.ServerTLS(c.TLS[string(c.JMAPService.TLSProfile)])
	if err != nil {
		return fmt.Errorf("jmap.tls_profile_ref: %w", err)
	}

	p, err := connect(c)
	if err != nil {
		return err
	}

	r.listener.Store(listener)

	old := r.server.peers.Swap(p)
	time.AfterFunc(oldPeers, old.close)

	r.options.Activated(c)

	return nil
}
