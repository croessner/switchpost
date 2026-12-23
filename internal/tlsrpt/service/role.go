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

// tlsSettings are the TLS configurations in use: of the batch listener, the
// listener for foreign reports and the way to the submission server. A reload
// builds all of them before it replaces one.
type tlsSettings struct {
	batches, receiving, submission atomic.Pointer[tls.Config]
}

func (t *tlsSettings) load(c config.Config) error {
	sc := c.TLSRPTService

	batches, err := credfile.ServerTLS(c.TLS[string(sc.TLSProfile)])
	if err != nil {
		return fmt.Errorf("tlsrpt service: %w", err)
	}

	var receiving, submission *tls.Config

	if sc.ReceiveListen != "" {
		if receiving, err = credfile.ServerTLS(c.TLS[string(sc.ReceiveTLS)]); err != nil {
			return fmt.Errorf("tlsrpt.receive_tls_profile_ref: %w", err)
		}
	}

	if sc.SubmissionTLS != "" {
		host, _, err := net.SplitHostPort(sc.Submission)
		if err != nil {
			return fmt.Errorf("tlsrpt.submission: %w", err)
		}

		if submission, err = credfile.ClientTLS(c.TLS[string(sc.SubmissionTLS)], host); err != nil {
			return fmt.Errorf("tlsrpt.submission_tls_profile_ref: %w", err)
		}
	}

	t.batches.Store(batches)
	t.receiving.Store(receiving)
	t.submission.Store(submission)

	return nil
}

// Run is RunRole with reload. When it returns, no request, report or reload
// runs any more, and every organization's state is closed.
func Run(ctx context.Context, o RoleOptions) error {
	c, log := o.Config, o.Log

	sc := c.TLSRPTService
	if sc.Listen == "" {
		return errors.New("tlsrpt.service.tlsrpt.listen is required to run the reporting service")
	}

	settings := &tlsSettings{}
	if err := settings.load(c); err != nil {
		return err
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

	svc, receiver, err := newService(o, orgs, settings)
	if err != nil {
		return err
	}

	defer receiver.close()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", sc.Listen)
	if err != nil {
		return err
	}

	// A journal that fails ends the role; the cause is its error.
	ctx, stop := context.WithCancelCause(ctx)

	received, err := receiver.serve(ctx, sc.ReceiveListen, &settings.receiving, stop)
	if err != nil {
		stop(nil)

		_ = ln.Close()

		return err
	}

	var wg sync.WaitGroup

	wg.Go(func() { svc.Run(ctx) })
	wg.Go(func() {
		select {
		case err := <-svc.Fatal:
			stop(err)
		case <-ctx.Done():
		}
	})

	if o.Reload != nil {
		wg.Go(func() { reloadLoop(ctx, o, settings) })
	}

	log.Info("tls reporting service ready", "listen", sc.Listen, "organizations", len(orgs))

	err = serveUntil(ctx, tls.NewListener(ln, following(&settings.batches)), svc, log)

	stop(err)
	wg.Wait()
	received()

	if cause := context.Cause(ctx); err == nil && !errors.Is(cause, context.Canceled) && !errors.Is(cause, context.DeadlineExceeded) {
		err = cause
	}

	if err != nil {
		return err
	}

	log.Info("tls reporting service stopped")

	return nil
}

// newService builds the service with its ways out and, when an organization
// asks for it, the receiver of foreign reports.
func newService(o RoleOptions, orgs map[string]*Organization, settings *tlsSettings) (*Service, *Receiver, error) {
	c, sc := o.Config, o.Config.TLSRPTService

	resolver, err := dnsprofile.New(c, sc.DNSProfile)
	if err != nil {
		return nil, nil, err
	}

	var submission *Submission
	if sc.Submission != "" {
		submission = &Submission{Endpoint: sc.Submission, TLS: settings.submission.Load}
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

// reloadLoop applies candidates on SIGHUP until ctx ends.
func reloadLoop(ctx context.Context, o RoleOptions, settings *tlsSettings) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.Reload:
			err := reload(ctx, o, settings)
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
// service's view and otherwise reads the files of its TLS profiles again.
func reload(ctx context.Context, o RoleOptions, settings *tlsSettings) error {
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

	// A stop during the compile activates nothing.
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := settings.load(c); err != nil {
		return err
	}

	if o.Activated != nil {
		o.Activated(c)
	}

	return nil
}
