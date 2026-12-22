package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkimsign"
	"github.com/croessner/switchpost/internal/dnsprofile"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/pgpool"
)

// NewReportClient posts reports to the targets a domain published: every
// host is resolved through the trusted resolver and dialed only at an
// address allow permits (dnsres.PublicUnicast when nil), the certificate
// is verified against roots (the system roots when nil), and neither a
// proxy nor a redirect is followed.
func NewReportClient(r dnsres.AddrResolver, allow func(netip.Addr) bool, roots *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dnsres.GuardedDial(ctx, r, allow, 0, network, addr)
			},
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// RunRole runs the reporting service of c until ctx ends. A journal
// failure stops it with an error, so the supervisor restarts it and the
// journal is replayed.
func RunRole(ctx context.Context, c config.Config, log *slog.Logger) error {
	return Run(ctx, RoleOptions{Config: c, Log: log})
}

// RoleOptions configure Run. Reload requests a reload (SIGHUP, M4.5
// WP-1) and Candidates compiles the configuration again; Gen is the
// generation the role started with. Every setting of the service is
// restart-class, so a reload only reads the TLS profile's files again,
// a rotated certificate or client CA included, and applies the log level
// (Activated). Reloaded reports each reload's outcome.
type RoleOptions struct {
	Config     config.Config
	Log        *slog.Logger
	Reload     <-chan struct{}
	Candidates func() (config.Config, *config.Generation, error)
	Gen        *config.Generation
	Activated  func(config.Config)
	Reloaded   func(error)
	// Metrics receives the service's families (M4.5 WP-4b).
	Metrics *metrics.Registry
}

// Run is RunRole with reload.
func Run(ctx context.Context, o RoleOptions) error {
	c, log := o.Config, o.Log

	sc := c.TLSRPTService
	if sc.Listen == "" {
		return errors.New("tlsrpt.service.tlsrpt.listen is required to run the reporting service")
	}

	tlsCfg, err := credfile.ServerTLS(c.TLS[string(sc.TLSProfile)])
	if err != nil {
		return fmt.Errorf("tlsrpt service: %w", err)
	}

	orgs, err := openOrganizations(c, log)

	defer func() {
		for _, o := range orgs {
			_ = o.Journal.Close()
		}
	}()

	if err != nil {
		return err
	}

	svc, receiver, err := newService(o, orgs)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	fatal := make(chan error, 1)

	go func() {
		select {
		case err := <-svc.Fatal:
			fatal <- err

			cancel()
		case <-ctx.Done():
		}
	}()

	// The listener asks for the current TLS settings per handshake, so a
	// reload rotates the certificate for the next connection.
	var current atomic.Pointer[tls.Config]
	current.Store(tlsCfg)

	ln, err := tls.Listen("tcp", sc.Listen, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return current.Load(), nil },
	})
	if err != nil {
		return err
	}

	received, err := receiver.serve(ctx, c)
	if err != nil {
		_ = ln.Close()

		return err
	}

	defer func() { cancel(); received() }()

	srv := httpServer(svc, log)

	ran := make(chan struct{})

	go func() {
		defer close(ran)

		svc.Run(ctx)
	}()

	defer func() { <-ran }() // before the journals close

	go func() {
		<-ctx.Done()

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		_ = srv.Shutdown(sctx)
	}()

	// The reloader is joined before Run returns, so no reload reports
	// after it.
	var reloads sync.WaitGroup

	defer func() {
		cancel()
		reloads.Wait()
	}()

	if o.Reload != nil {
		reloads.Go(func() { reloadLoop(ctx, o, &current) })
	}

	log.Info("tls reporting service ready", "listen", sc.Listen, "organizations", len(orgs))

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	<-ran

	select {
	case err := <-fatal:
		return err
	default:
	}

	log.Info("tls reporting service stopped")

	return nil
}

// newService builds the service with its ways out and, when an organization
// asks for it, the receiver of foreign reports.
func newService(o RoleOptions, orgs map[string]*Organization) (*Service, *Receiver, error) {
	c, sc := o.Config, o.Config.TLSRPTService

	resolver, err := dnsprofile.New(c, sc.DNSProfile)
	if err != nil {
		return nil, nil, err
	}

	submission, err := newSubmission(c)
	if err != nil {
		return nil, nil, fmt.Errorf("tlsrpt service: %w", err)
	}

	telemetry := NewTelemetry(o.Metrics)

	receiver, err := newReceiver(c, o.Log, telemetry)
	if err != nil {
		return nil, nil, err
	}

	return &Service{
		Telemetry: telemetry, Orgs: orgs, Resolver: resolver, Client: NewReportClient(resolver, nil, nil), Submission: submission,
		FollowUp: sc.FollowUp.Std(), Log: o.Log, Fatal: make(chan error, 1),
	}, receiver, nil
}

// openOrganizations opens every organization's state. After an error the
// caller still closes those returned.
func openOrganizations(c config.Config, log *slog.Logger) (map[string]*Organization, error) {
	orgs := map[string]*Organization{}

	for name, oc := range c.TLSRPT {
		j, err := openStore(c, name, oc, log)
		if err != nil {
			return orgs, fmt.Errorf("tlsrpt organization %s: %w", name, err)
		}

		orgs[name] = &Organization{Name: name, Contact: oc.Sender, Sources: oc.Sources, RetryWindow: oc.RetryWindow.Std(), Journal: j}

		if err := orgs[name].transports(oc); err != nil {
			return orgs, fmt.Errorf("tlsrpt organization %s: %w", name, err)
		}
	}

	return orgs, nil
}

func openStore(c config.Config, name string, oc config.TLSRPTOrganization, log *slog.Logger) (Store, error) {
	if oc.Storage == "postgresql" {
		conn, err := pgpool.FromProfile(c.PostgreSQL[string(oc.StorageProfile)], c.TLS)
		if err != nil {
			return nil, err
		}

		// A nil *Shared must not become a Store.
		s, err := OpenShared(context.Background(), conn, name, oc.Retention.Std(), nil)
		if err != nil {
			return nil, err
		}

		return s, nil
	}

	j, err := OpenJournal(oc.Directory, oc.Retention.Std(), nil)
	if err != nil {
		return nil, err
	}

	if j.Torn > 0 {
		log.Warn("tls report journal dropped a torn last line", "organization", name)
	}

	return j, nil
}

// transports sets how the organization's reports go out: https alone unless
// configured otherwise.
func (o *Organization) transports(oc config.TLSRPTOrganization) error {
	o.NoHTTPS = len(oc.Transports) > 0 && !slices.Contains(oc.Transports, "https")

	if !slices.Contains(oc.Transports, "mailto") {
		return nil
	}

	key, err := credfile.ReadPEM(oc.DKIMKey.FilePath())
	if err != nil {
		return fmt.Errorf("tlsrpt.dkim_key: %w", err)
	}

	o.DKIM, err = dkimsign.New(o.submitter(), oc.DKIMSelector, key)

	return err
}

func newSubmission(c config.Config) (*Submission, error) {
	sc := c.TLSRPTService
	if sc.Submission == "" {
		return nil, nil
	}

	s := &Submission{Endpoint: sc.Submission}

	if sc.SubmissionTLS != "" {
		host, _, err := net.SplitHostPort(sc.Submission)
		if err != nil {
			return nil, err
		}

		if s.TLS, err = credfile.ClientTLS(c.TLS[string(sc.SubmissionTLS)], host); err != nil {
			return nil, fmt.Errorf("tlsrpt.submission_tls_profile_ref: %w", err)
		}
	}

	return s, nil
}

// reloadLoop applies candidates on SIGHUP until ctx ends.
func reloadLoop(ctx context.Context, o RoleOptions, current *atomic.Pointer[tls.Config]) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.Reload:
			err := reload(ctx, o, current)
			if err != nil {
				o.Log.Error("reload refused, keeping the active generation", "error", err)
			} else {
				o.Log.Info("reload activated")
			}

			if o.Reloaded != nil {
				o.Reloaded(err)
			}
		}
	}
}

// reload refuses a candidate that changes a restart-class value of the
// service's view and otherwise reads the TLS profile's files again.
func reload(ctx context.Context, o RoleOptions, current *atomic.Pointer[tls.Config]) error {
	if o.Candidates == nil {
		return errors.New("no configuration source for reload")
	}

	c, g, err := o.Candidates()
	if err != nil {
		return err
	}

	if o.Gen == nil || g == nil {
		return errors.New("no compiled generation to compare")
	}

	if bound := config.RestartChanges(o.Gen, g, "tlsrpt", ""); len(bound) > 0 {
		return fmt.Errorf("changes need a restart of the tls reporting role: %s", strings.Join(bound, ", "))
	}

	tlsCfg, err := credfile.ServerTLS(c.TLS[string(c.TLSRPTService.TLSProfile)])
	if err != nil {
		return fmt.Errorf("tlsrpt service: %w", err)
	}

	// A stop during the compile activates nothing.
	if err := ctx.Err(); err != nil {
		return err
	}

	current.Store(tlsCfg)

	if o.Activated != nil {
		o.Activated(c)
	}

	return nil
}
