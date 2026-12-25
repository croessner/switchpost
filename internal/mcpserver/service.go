//go:build unix

package mcpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/metrics"
)

const (
	headerTimeout = 5 * time.Second
	idleTimeout   = time.Minute
	// writeMargin is left for reading a request and writing its answer beside
	// the bounded steps.
	writeMargin = 10 * time.Second
	drainTime   = 10 * time.Second
	maxHeader   = 16 << 10
)

// Options configure Run. Reload requests a reload (SIGHUP) and Candidates
// compiles the configuration again; Gen is the generation the program started
// with. Every setting of the service is restart-class, so a reload only
// reads the certificates, CA files and the client secret again and applies the
// log level (Activated).
type Options struct {
	Config config.Config
	Log    *slog.Logger
	// Audit writes the access record, which no logging.level filters.
	Audit      *slog.Logger
	Reload     <-chan struct{}
	Candidates func() (config.Config, *config.Generation, error)
	Gen        *config.Generation
	Activated  func(config.Config)
	Metrics    *metrics.Registry
}

// files are what a reload reads again: the listener's TLS settings, nil without
// TLS, and the way to the issuer.
type files struct {
	listener *tls.Config
	issuer   *issuer
}

func load(c config.Config) (files, error) {
	var f files

	var err error

	svc := c.MCPService
	if svc.TLSProfile != "" {
		if f.listener, err = credfile.ServerTLS(c.TLS[string(svc.TLSProfile)]); err != nil {
			return f, fmt.Errorf("mcp.service: mcp.tls_profile_ref: %w", err)
		}
	}

	o := svc.OAuth
	client := &tls.Config{MinVersion: tls.VersionTLS12}

	if o.TLSProfile != "" {
		if client, err = credfile.ClientTLS(c.TLS[string(o.TLSProfile)], ""); err != nil {
			return f, fmt.Errorf("mcp.oauth: mcp.tls_profile_ref: %w", err)
		}
	}

	secret, err := credfile.ReadSecret(o.ClientSecret, "mcp.client_secret")
	if err != nil {
		return f, err
	}

	f.issuer = newIssuer(o.IntrospectionURL, o.ClientID, secret, o.Timeout.Std(), client)

	return f, nil
}

// Run serves the endpoint until ctx ends. When it returns, no request runs any
// more.
func Run(ctx context.Context, o Options) error {
	svc := o.Config.MCPService
	if svc.Listen == "" {
		return errors.New("mcp.service.mcp.listen is required to run the MCP endpoint")
	}

	f, err := load(o.Config)
	if err != nil {
		return err
	}

	s, err := newServer(options{service: svc, tokens: f.issuer, log: o.Log, audit: o.Audit, metrics: o.Metrics})
	if err != nil {
		return fmt.Errorf("mcp.service: %w", err)
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", svc.Listen)
	if err != nil {
		return err
	}

	r := &reloader{options: o, server: s, issuer: f.issuer}

	if f.listener != nil {
		r.listener.Store(f.listener)

		ln = tls.NewListener(ln, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return r.listener.Load(), nil },
		})
	}

	ctx, stop := context.WithCancel(ctx)

	var wg sync.WaitGroup

	wg.Go(func() { r.run(ctx) })

	o.Log.Info("mcp endpoint ready", "listen", ln.Addr().String(), "resource", svc.OAuth.Resource, "instances", len(svc.Instances))

	err = s.serve(ctx, ln)

	stop()
	wg.Wait()
	r.issuer.close()

	if err == nil {
		o.Log.Info("mcp endpoint stopped")
	}

	return err
}

// serve answers on ln until ctx ends and then lets running requests finish.
func (s *Server) serve(ctx context.Context, ln net.Listener) error {
	// One request's time from its first byte: longer than a tool call may take,
	// since an expired read deadline would end the call.
	whole := headerTimeout + s.service.OAuth.Timeout.Std() + 2*slotWait + s.service.Limits.Timeout.Std() + writeMargin

	var running sync.WaitGroup

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			running.Add(1)
			defer running.Done()

			s.handler.ServeHTTP(w, r)
		}),
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		ReadHeaderTimeout: headerTimeout, ReadTimeout: whole, WriteTimeout: whole, IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeader,
	}

	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTime)
		defer cancel()

		if srv.Shutdown(sctx) != nil {
			_ = srv.Close() // ends the connections and their contexts
		}
	})

	err := srv.Serve(ln)

	if !stop() {
		<-stopped
	}

	running.Wait()

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// reloader applies SIGHUP.
type reloader struct {
	options  Options
	server   *Server
	listener atomic.Pointer[tls.Config]
	issuer   *issuer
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

	if bound := config.RestartChanges(r.options.Gen, g, "mcp", ""); len(bound) > 0 {
		return fmt.Errorf("changes need a restart of the MCP endpoint: %s", strings.Join(bound, ", "))
	}

	// A stop during the compile activates nothing.
	if err := ctx.Err(); err != nil {
		return err
	}

	f, err := load(c)
	if err != nil {
		return err
	}

	if f.listener != nil {
		r.listener.Store(f.listener)
	}

	r.server.tokens.Store(&tokenSource{f.issuer})
	r.issuer.close()
	r.issuer = f.issuer

	r.options.Activated(c)

	return nil
}
