package deliver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/dkim2/daemonconf"
	"github.com/croessner/switchpost/internal/dnsprofile"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/mtasts/pgsts"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/smtp"
)

// QueueSocket is the queue's deliver socket in the runtime directory.
const QueueSocket = "queue-deliver.sock"

// ShutdownBudget bounds how long attempts in progress may run after a
// stop (design r2 §11).
const ShutdownBudget = 30 * time.Second

// RoleOptions start the deliver role.
type RoleOptions struct {
	Instance string
	Config   config.Config
	Log      *slog.Logger
	// Reload requests a reload (SIGHUP, M3.6 WP-1); Candidates compiles
	// the configuration again. Gen is the compiled generation of Config:
	// with it, a changed reload=restart value is refused.
	Reload     <-chan struct{}
	Candidates func() (Candidate, error)
	Gen        *config.Generation
	// Reloaded reports each reload's outcome with the active generation;
	// Activated is called with each activated candidate.
	Reloaded  func(id uint64, err error)
	Activated func(Candidate)
	// AdminRoles grant users rights on the role's management socket (M16.3);
	// Audit receives its records past every logging.level.
	AdminRoles  map[string]config.AdminRole
	AdminRemote map[string]config.AdminRemote
	Audit       *slog.Logger
	// Metrics is the registry the role counts into (M4.5 WP-4b); nil
	// counts nothing.
	Metrics *metrics.Registry
}

// Candidate is a configuration offered for reload.
type Candidate struct {
	Config config.Config
	Gen    *config.Generation
	// LogLevel is logging.level; Activated applies it.
	LogLevel string
}

// buildRoutes builds the routes of c for instance ic.
func buildRoutes(c config.Config, ic config.Instance, gate *relayGate) (map[string]Route, error) {
	routes := map[string]Route{}
	archive := config.ArchiveRoutes(c)

	for name, r := range c.Routes {
		if r.Transport == "grpc" {
			// A handoff has its own channel instead of a next hop.
			rl, err := openRelay(r, c.TLS, name, gate)
			if err != nil {
				closeRelays(routes)

				return nil, fmt.Errorf("deliver: route %s: %w", name, err)
			}

			routes[name] = Route{Relay: rl, NextHop: r.GRPCEndpoint, MaxRecipients: int(r.MaxRecipients), Binding: config.EgressIdentity(name, r, ic), Archive: archive[name]}

			continue
		}

		ct, err := routeTLS(r, c.TLS)
		if err != nil {
			closeRelays(routes)

			return nil, fmt.Errorf("deliver: route %s: %w", name, err)
		}

		auth, err := routeAuth(r)
		if err != nil {
			closeRelays(routes)

			return nil, fmt.Errorf("deliver: route %s: %w", name, err)
		}

		routes[name] = Route{Auth: auth, LMTP: r.Transport == "lmtp", Discard: r.Transport == "discard", NextHop: r.NextHop, FinalDelivery: r.FinalDelivery, Headers: r.DeliveryHeaders, MaxRecipients: int(r.MaxRecipients), TLS: ct, MX: r.NextHop == "mx", DANEOnly: r.TLSPolicy == "dane_only",
			LocalName: r.EHLOName, Source: ParseSource(config.Inherit(r.BindIPv4, ic.BindIPv4), config.Inherit(r.BindIPv6, ic.BindIPv6)),
			Binding: config.EgressIdentity(name, r, ic), Archive: archive[name], Temporary: temporaryReplies(r.TemporaryReplies), Chunking: r.Chunking, Reuse: r.ConnectionReuse, Provenance: r.Provenance, Networks: networks(r.AllowedNetworks), PolicyMap: r.PolicyMap, TLSVersion: tlsVersion(r.TLSPolicy, r.TLSProfile, r.SPKI)}

		if r.Transport == "srsmail" {
			s, err := routeSRSMail(r)
			if err != nil {
				closeRelays(routes)

				return nil, fmt.Errorf("deliver: route %s: %w", name, err)
			}

			rt := routes[name]
			rt.SRSMail = s
			routes[name] = rt
		}
	}

	return routes, nil
}

// networks parses CIDR lists the configuration checked.
func networks(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))

	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}

	return out
}

// routeSRSMail reads the srsmail settings of a route; the token file is
// read again at every activation, so a reload picks up a rotated token.
func routeSRSMail(r config.Route) (*SRSMail, error) {
	token, err := credfile.ReadSecret(r.SRSMail.Token, "forwarding.token")
	if err != nil {
		return nil, err
	}

	s := r.SRSMail

	return &SRSMail{Socket: strings.TrimPrefix(r.NextHop, "unix:"), Token: token, Instance: s.Instance, Route: s.Route, SigningDomain: s.SigningDomain,
		RequireTLS: s.RequireTLS, MarkerField: s.MarkerField, Unmarked: string(s.UnmarkedRoute), Timeout: s.Timeout.Std(),
		MaxBytes: s.MaxMessageBytes, Budget: dkim2.NewBudget(s.WorkingSetBytes),
		Return: s.Mode == "return", ClassicLocal: s.ClassicLocalRoute, Local: localDomains(s.LocalDomains)}, nil
}

// localDomains is the set of a return route's local domains in their
// comparable spelling.
func localDomains(ds []string) map[string]bool {
	m := make(map[string]bool, len(ds))
	for _, d := range ds {
		m[config.DomainKey(d)] = true
	}

	return m
}

// routeAuth reads the service account of a route with smtp.auth; the
// password file is read again at every activation, so a reload picks up
// a rotated password.
func routeAuth(r config.Route) (*smtp.ClientAuth, error) {
	if !r.Auth.Set() || r.NextHop == "mx" {
		return nil, nil //nolint:nilnil // no login is no error
	}

	password, err := credfile.ReadSecret(r.Auth.Password, "smtp.password")
	if err != nil {
		return nil, err
	}

	a := &smtp.ClientAuth{Mechanism: r.Auth.Mechanism, Username: r.Auth.Username, Password: password}
	if a.AuthResponseLen() > smtp.MaxAuthResponse {
		return nil, errors.New("smtp.password: too long for the PLAIN response line")
	}

	return a, nil
}

// localName is the instance's EHLO name.
func localName(ic config.Instance) string {
	if ic.EHLOName != "" {
		return ic.EHLOName
	}

	return ic.Hostname
}

// openHooks builds the registrations of smtp.outbound_hooks in order; a
// registration that cannot be built (TLS profile, secret) fails the start.
func openHooks(ic config.Instance, profiles map[string]config.TLSProfile) ([]*hookhost.Reg, error) {
	regs := make([]*hookhost.Reg, 0, len(ic.OutboundHooks))

	for _, name := range ic.OutboundHooks {
		r, err := hookhost.Open(ic.Hostname, name, ic.HookRegistrations[name], profiles)
		if err != nil {
			for _, o := range regs {
				o.Close()
			}

			return nil, fmt.Errorf("hooks registration %s: %w", name, err)
		}

		regs = append(regs, r)
	}

	return regs, nil
}

// openDKIM2 builds the daemon client of an instance that signs
// (M3.5 WP-7c2); nil without signing. The capability file holds the
// daemon's 32 raw bytes, read once at start.
func openDKIM2(d config.DKIM2Daemon, profiles map[string]config.TLSProfile) (*DKIM2, error) {
	if !d.Enabled || (!d.Sign && !d.Forward) {
		return nil, nil //nolint:nilnil // no signing is no error
	}

	caps := map[dkim2.Route]dkim2.Capability{}

	for _, r := range []struct {
		on    bool
		route dkim2.Route
		key   string
		file  string
	}{
		{d.Sign, dkim2.RouteSign, "dkim2.sign_capability", d.SignCapability.FilePath()},
		{d.Forward, dkim2.RouteRevise, "dkim2.revise_capability", d.ReviseCapability.FilePath()},
		{d.Forward && d.BatchReviseCapability.FilePath() != "", dkim2.RouteBatch, "dkim2.batch_revise_capability", d.BatchReviseCapability.FilePath()},
	} {
		if !r.on {
			continue
		}

		capability, err := credfile.ReadPEM(r.file)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.key, err)
		}

		caps[r.route] = capability
	}

	c, err := daemonconf.Open(d, profiles, caps)
	if err != nil {
		return nil, err
	}

	return &DKIM2{
		Signer: c, Submitted: d.Sign, Forwarded: d.Forward, Batch: caps[dkim2.RouteBatch] != nil, Tenant: d.Tenant,
		NullSender:   d.Sign && len(d.NullSenderAccounts) > 0,
		MessageBytes: d.MessageBytes, Budget: dkim2.NewBudget(d.WorkingSetBytes),
	}, nil
}

// unverifiedTLS is the policy of may and encrypt: TLS without
// authenticating the peer, so its certificate is not checked (RFC 7435
// opportunistic security). The name documents the missing verification
// for static analysis.
func unverifiedTLS(host string, required bool) *smtp.ClientTLS {
	return &smtp.ClientTLS{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, Required: required} //nolint:gosec // no identity is claimed under may or encrypt
}

// mxConfig builds the resolver and the self set of mx routes.
// shut ends the connections of the policy store.
func (m MXConfig) shut() {
	if m.close != nil {
		m.close()
	}
}

// logStore tells the operator of policies that cannot be read or kept.
func (m MXConfig) logStore(log *slog.Logger) {
	if m.STS != nil {
		m.STS.StoreError = func(domain string, err error) {
			log.Warn("mta-sts policy state not usable", "domain", domain, "error", err)
		}
	}
}

// selfOf names this instance among mail exchangers.
func selfOf(ic config.Instance) Self {
	self := Self{Names: map[string]bool{strings.ToLower(ic.Hostname): true}, Addrs: map[netip.Addr]bool{}}

	// EHLO names are no claim to an exchanger name: one may be another
	// machine's MX of the same organization. Only
	// core.hostname and smtp.self_endpoints name this instance.

	for _, e := range ic.SelfEndpoints {
		host, port, err := net.SplitHostPort(e)
		if err != nil || port != "25" {
			continue
		}

		if a, err := netip.ParseAddr(host); err == nil {
			self.Addrs[a.Unmap()] = true
		} else {
			self.Names[strings.ToLower(host)] = true
		}
	}

	if inputs := ownEndpoints(ic); inputs.on(25) {
		self.Input = func(a netip.Addr) bool { return inputs.reaches(netip.AddrPortFrom(a, 25)) }
	}

	return self
}

func mxConfig(ctx context.Context, c config.Config, instance string, ic config.Instance) (MXConfig, error) {
	m := MXConfig{MaxAddresses: int(ic.MXLimits.MaxAddresses), MaxSessions: int(ic.MXLimits.MaxSessions), Port: 25, Outage: ic.TargetOutage}
	m.Self = selfOf(ic)

	if ic.DNSProfile == "" {
		return m, nil
	}

	p := c.DNS[string(ic.DNSProfile)]
	m.Budget = p.Timeout.Std()

	r, err := dnsprofile.New(c, ic.DNSProfile)
	if err != nil {
		return m, fmt.Errorf("deliver: %w", err)
	}

	m.Resolver = r
	// MTA-STS is always on for mx routes (smtp.security stays a draft);
	// the policies in force persist per resolver profile (RFC 8461 §5.1).
	m.STS = &mtasts.Cache{Source: STSSource{Resolver: r}}

	if ic.STSStateProfile != "" {
		conn, err := pgpool.FromProfile(c.PostgreSQL[string(ic.STSStateProfile)], c.TLS)
		if err != nil {
			return m, fmt.Errorf("deliver: %w", err)
		}

		st, err := pgsts.Open(ctx, conn, instance+"/"+string(ic.DNSProfile))
		if err != nil {
			return m, fmt.Errorf("deliver: %w", err)
		}

		m.STS.Store, m.close = st, st.Close
	}

	if ic.STSStateDirectory != "" {
		if !filepath.IsLocal(string(ic.DNSProfile)) {
			return m, fmt.Errorf("deliver: resolver profile %q is not a directory name", ic.DNSProfile)
		}

		st, err := mtasts.OpenDirStore(filepath.Join(ic.STSStateDirectory, string(ic.DNSProfile)))
		if err != nil {
			return m, fmt.Errorf("deliver: %w", err)
		}

		m.STS.Store = st
	}

	return m, nil
}

// routeTLS builds a route's STARTTLS policy (M3.4 WP-2a).
func routeTLS(r config.Route, profiles map[string]config.TLSProfile) (*smtp.ClientTLS, error) {
	policy := r.TLSPolicy
	if policy == "" {
		policy = "may"
		if strings.HasPrefix(r.NextHop, "unix:") || r.Transport == "discard" {
			policy = "none"
		}
	}

	host, _, err := net.SplitHostPort(r.NextHop)
	if r.NextHop == "mx" {
		host, err = "", nil // set per exchanger
	}

	if policy != "none" && err != nil {
		return nil, err
	}

	switch policy {
	case "none":
		return nil, nil //nolint:nilnil // cleartext is the absent policy
	case "may", "encrypt", "dane", "dane_only":
		// Opportunistic or encrypted only: the peer is not
		// authenticated, so its certificate is not checked.
		// DANE applies per exchanger on top (deliver/dane.go).
		return unverifiedTLS(host, policy == "encrypt"), nil
	case "fingerprint":
		return pinVerifiedTLS(host, r.SPKI), nil
	}

	cfg, err := credfile.ClientTLS(profiles[string(r.TLSProfile)], host)
	if err != nil {
		return nil, err
	}

	return &smtp.ClientTLS{Config: cfg, Required: true}, nil
}

// RunRole runs the instance's delivery slots until ctx ends, then lets
// attempts in progress finish within ShutdownBudget.
func RunRole(ctx context.Context, o RoleOptions) error {
	ic, ok := o.Config.Instances[o.Instance]
	if !ok {
		return errors.New("deliver: unknown instance")
	}

	if ic.RuntimeDirectory == "" {
		return errors.New("core.runtime_directory is required to run the deliver role")
	}

	gate := newRelayGate(ic)

	routes, err := buildRoutes(o.Config, ic, gate)
	if err != nil {
		return err
	}

	src, budgets, err := openBudgets(ctx, o, ic, routes)
	if err != nil {
		return err
	}

	ctx, closeBudgets := watchBudgets(ctx, budgets)
	defer closeBudgets()

	tel := NewTelemetry(o.Metrics, o.Instance)
	tel.prime(routes)
	sampleBudgets(ctx, budgets, tel)

	local := localName(ic)

	regs, err := openHooks(ic, o.Config.TLS)
	if err != nil {
		return err
	}

	mx, err := mxConfig(ctx, o.Config, o.Instance, ic)
	if err != nil {
		closeHooks(0, gen{hooks: regs})

		return err
	}

	defer mx.shut()

	mx.logStore(o.Log)

	report, stopReports, err := startTLSRPT(ctx, o.Config, ic, o.Instance, o.Log)
	if err != nil {
		closeHooks(0, gen{hooks: regs})

		return err
	}

	defer stopReports()

	mx.Report = report

	signer, err := openDKIM2(ic.DKIM2, o.Config.TLS)
	if err != nil {
		closeHooks(0, gen{hooks: regs})

		return err
	}

	plan, err := openPlans(o.Instance, ic, o.Config.Routes, o.Config.TLS, o.Log)
	if err != nil {
		closeHooks(0, gen{hooks: regs})

		return err
	}

	svc := New(Config{
		DKIM2:    signer,
		MX:       mx,
		Instance: o.Instance, QueueSocket: filepath.Join(ic.RuntimeDirectory, QueueSocket), QueueUID: ipc.ServerUID(ic.IPC.QueueUID),
		LocalName: local, Timeouts: ic.SMTPTimeouts, RenewInterval: ic.Lease.RenewInterval.Std(), Revision: manage.Revision(o.Gen), Active: ic, Parallel: int(ic.MaxParallel), Routes: routes, Selection: plan.sel, Senders: plan.senders, SelectionMaps: plan.maps, LimitMaps: plan.limits, PolicyMaps: plan.policies, TLSProfiles: plan.profiles, Hooks: regs, Lua: plan.lua, Log: o.Log, SourceLimits: src, Budgets: budgets, Telemetry: tel, RelayGate: gate, Own: ownEndpoints(ic),
		OnError: func(component string, err error) {
			o.Log.Warn("delivery slot failed", "component", component, "error", err)
		},
	})

	defer svc.Close()

	// The reload loop ends before the service closes its generation.
	var reloads sync.WaitGroup
	defer reloads.Wait()

	if err := startReloads(ctx, &reloads, &reloader{o: o, svc: svc, budgets: budgets, active: routes}, ic); err != nil {
		return err
	}

	hard, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()

	// After a stop, attempts in progress keep their context for the
	// shutdown budget, less the time their reports need while the queue
	// still drains.
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(ShutdownBudget-resultReserve, cancel) })
	defer stop()

	o.Log.Info("deliver role ready", "instance", o.Instance, "slots", ic.MaxParallel, "outbound_hooks", len(regs))

	err = svc.Run(ctx, hard)

	o.Log.Info("deliver role stopped", "instance", o.Instance)

	if cause := context.Cause(ctx); err == nil && cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}

	return err
}

// startReloads serves the role's reload requests until ctx ends.
func startReloads(ctx context.Context, wg *sync.WaitGroup, r *reloader, ic config.Instance) error {
	if r.o.Reload == nil && len(r.o.AdminRoles)+len(r.o.AdminRemote) == 0 {
		return nil
	}

	review, err := luahost.NewReviewer(r.o.Instance, ic, r.o.Gen, r.o.Log)
	if err != nil {
		return fmt.Errorf("deliver: lua: %w", err)
	}

	r.review = review

	manage.Watch(ctx, wg, manage.RoleOptions{Role: "deliver", Instance: r.o.Instance, Directory: ic.RuntimeDirectory, Roles: r.o.AdminRoles, Remote: r.o.AdminRemote, QueueUID: ic.IPC.QueueUID, Log: r.o.Log, Audit: r.o.Audit},
		r.control(), r.o.Reload, func(s *manage.Server) { s.AddMaps(r.svc.askMap) })

	return nil
}

// watchBudgets ends the role's context when the counters break: that
// restarts the role rather than defer every limited recipient until a
// manual restart. The returned function closes them.
func watchBudgets(ctx context.Context, b *Budgets) (context.Context, func()) {
	if b == nil {
		return ctx, func() {}
	}

	ctx, stop := context.WithCancelCause(ctx)
	b.OnBroken = func(err error) { stop(err) }

	return ctx, func() {
		stop(nil)

		_ = b.Close()
	}
}

// openBudgets sets the routes' destination profiles and opens the
// counters of the egress budgets (M3.4 WP-8). A route's destination map
// must be a map of this instance.
func openBudgets(ctx context.Context, o RoleOptions, ic config.Instance, routes map[string]Route) (map[netip.Addr][]Limit, *Budgets, error) {
	horizon, err := routeLimits(o.Config, ic, routes)
	if err != nil {
		return nil, nil, err
	}

	src := map[netip.Addr][]Limit{}

	for a, w := range ic.SourceIPLimits {
		l := []Limit{{Window: w.Window.Std(), Max: w.MaxRecipientAttempts}}
		src[netip.MustParseAddr(a)] = l
		horizon = max(horizon, l[0].Window)
	}

	if ic.RateStateDirectory == "" {
		if horizon > 0 {
			// Every limited recipient would wait until it expired.
			return nil, nil, errors.New("deliver: egress limits are configured but smtp.rate_state_directory is not set for this instance")
		}

		return src, nil, nil
	}

	// While another process owns the counters, it may still send from
	// these addresses: wait here, before the queue is reached, so no
	// lease is taken and no fresh budget opens (ARCHITECTURE "Exclusive
	// handover"). Waiting in the process keeps the handover independent
	// of a service manager's restart limits.
	waiting := false

	for {
		b, err := OpenBudgets(ic.RateStateDirectory, src, horizon, nil)
		if !errors.Is(err, ErrCountersOwned) {
			if waiting && err == nil {
				o.Log.Info("egress counters taken over", "directory", ic.RateStateDirectory)
			}

			return src, b, err
		}

		if !waiting {
			o.Log.Warn("waiting for egress counters owned by another process", "directory", ic.RateStateDirectory)

			waiting = true
		}

		select {
		case <-ctx.Done():
			return nil, nil, err
		case <-time.After(time.Second):
		}
	}
}

// unusedLimits names no map: the limits of a route this instance does not use.
const unusedLimits = "(route not used by this instance)"

// routeLimits sets the routes' destination profiles and returns the
// longest window among them.
func routeLimits(c config.Config, ic config.Instance, routes map[string]Route) (time.Duration, error) {
	limits := func(p config.RateProfile) []Limit {
		out := make([]Limit, 0, len(p.Windows))
		for _, w := range p.Windows {
			out = append(out, Limit{Window: w.Window.Std(), Max: w.MaxRecipientAttempts})
		}

		return out
	}

	var horizon time.Duration

	widest := func(ls []Limit) {
		for _, l := range ls {
			horizon = max(horizon, l.Window)
		}
	}

	for name, r := range c.Routes {
		rt := routes[name]

		// A job an operator moved here waits: this instance keeps no counters for a
		// route it does not use.
		if ic.UsesRoutes != nil && !ic.UsesRoutes[name] && (r.DefaultDestinationLimit != "" || r.DestinationLimitMap != "") {
			rt.LimitMap = unusedLimits
			routes[name] = rt

			continue
		}

		rt.DefaultLimits = limits(c.RateLimits[string(r.DefaultDestinationLimit)])
		widest(rt.DefaultLimits)

		if r.DestinationLimitMap != "" {
			m, ok := ic.Maps[r.DestinationLimitMap]
			if !ok {
				return 0, fmt.Errorf("deliver: route %s: destination map %s is not a lookup.maps entry of this instance", name, r.DestinationLimitMap)
			}

			rt.DestinationLimits = map[string][]Limit{}

			for k, v := range m.Entries {
				rt.DestinationLimits[budgetDomain(k)] = limits(c.RateLimits[v[0]])
				widest(rt.DestinationLimits[budgetDomain(k)])
			}

			// Any other map may name every profile.
			if !plainMap(m) {
				rt.LimitMap, rt.LimitProfiles = r.DestinationLimitMap, map[string][]Limit{}

				for p, w := range c.RateLimits {
					rt.LimitProfiles[p] = limits(w)
					widest(rt.LimitProfiles[p])
				}
			}
		}

		routes[name] = rt
	}

	return horizon, nil
}

// temporaryReplies compiles smtp.temporary_replies; the configuration
// has checked every expression.
func temporaryReplies(exprs []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(exprs))
	for _, e := range exprs {
		out = append(out, regexp.MustCompile(e))
	}

	return out
}
