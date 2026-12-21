package metrics

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// MaxScrapeConns bounds the open scrape connections of one listener, so a
// flood of idle peers cannot exhaust the role's descriptors.
const MaxScrapeConns = 16

// ContentType is the text exposition format's media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// ServeConfig is one scrape listener (telemetry contract, "Configuration
// design").
type ServeConfig struct {
	// Listen is host:port.
	Listen string
	// Path is the one path that answers, /metrics by default.
	Path string
	// Timeout bounds reading a request and writing its answer.
	Timeout time.Duration
	// TLS, when set, serves HTTPS; the caller requires client
	// certificates in it.
	TLS *tls.Config
	Log *slog.Logger
}

// Handler answers GET and HEAD on path with the registries' text, in
// order. A scrape reads the registries only: it starts no lookup, store
// read or external call (telemetry contract, failure scenarios).
func Handler(path string, regs ...*Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)

			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

			return
		}

		var buf bytes.Buffer

		for _, reg := range regs {
			reg.render(&buf)
		}

		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")

		if r.Method == http.MethodGet {
			_, _ = w.Write(buf.Bytes()) // the scraper sees a short answer
		}
	})
}

// Serve answers scrapes on c.Listen until ctx ends. It returns nil after
// a stop and the listener's error otherwise.
func Serve(ctx context.Context, c ServeConfig, regs ...*Registry) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return err
	}

	return ServeListener(ctx, l, c, regs...)
}

// DefaultTimeout bounds reading a request and writing its answer when
// ServeConfig.Timeout is not set.
const DefaultTimeout = 3 * time.Second

// ServeListener is Serve on an open listener, which it closes.
func ServeListener(ctx context.Context, l net.Listener, c ServeConfig, regs ...*Registry) error {
	path := c.Path
	if path == "" {
		path = "/metrics"
	}

	// Without a timeout a slow peer would hold a slot without bound.
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}

	l = limit(l, MaxScrapeConns)
	if c.TLS != nil {
		l = tls.NewListener(l, c.TLS)
	}

	srv := &http.Server{
		Handler:           Handler(path, regs...),
		ReadHeaderTimeout: c.Timeout,
		ReadTimeout:       c.Timeout,
		WriteTimeout:      c.Timeout,
		IdleTimeout:       4 * c.Timeout,
		MaxHeaderBytes:    8192,
		ErrorLog:          nil,
	}

	if c.Log != nil {
		srv.ErrorLog = slog.NewLogLogger(c.Log.Handler(), slog.LevelDebug)
		c.Log.Info("metrics listener ready", "listen", l.Addr().String(), "path", path, "tls", c.TLS != nil)
	}

	stopped, failed := make(chan struct{}), make(chan struct{})

	go func() {
		defer close(stopped)

		select {
		case <-ctx.Done():
		case <-failed:
			return
		}

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.Timeout)
		defer cancel()

		// A scrape cut short is retried by the scraper; connections
		// still open at the deadline are closed.
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	}()

	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped

		return nil
	}

	close(failed)
	<-stopped

	_ = srv.Close()

	return err
}

// limitListener accepts at most n open connections; further peers wait
// in the kernel's backlog.
type limitListener struct {
	net.Listener

	sem    chan struct{}
	closed chan struct{}
	once   sync.Once
}

func limit(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), closed: make(chan struct{})}
}

// Close also ends an Accept that waits for a free slot, so a shutdown
// with every slot held by an idle connection is not delayed.
func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.closed) })

	return l.Listener.Close()
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}

	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem

		return nil, err
	}

	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn

	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)

	return err
}
