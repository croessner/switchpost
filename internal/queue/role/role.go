// Package role starts the queue role from a compiled configuration: it
// opens the store, binds the ingest and deliver sockets and runs the
// service until shutdown or a store failure.
package role

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/dkim2/daemonconf"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/admin"
	"github.com/croessner/switchpost/internal/queue/dsn"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/pgstore"
	"github.com/croessner/switchpost/internal/queue/service"
)

// Socket names in the instance's runtime directory.
const (
	IngestSocket  = "queue-ingest.sock"
	DeliverSocket = "queue-deliver.sock"
	// CleanupSocket is cleanup's socket, where the queue manager submits
	// its reports (M3.5 WP-2).
	CleanupSocket = "cleanup.sock"
)

// ShutdownBudget bounds the drain after a stop (design r2 §11).
const ShutdownBudget = 30 * time.Second

// ErrStoreFailed ends the role after a store sync failure: the supervisor
// restarts it and recovery decides.
var ErrStoreFailed = errors.New("queue store stopped after a sync failure")

// Options start the role.
type Options struct {
	Instance string
	Config   config.Instance
	// Profiles are the configuration's PostgreSQL profiles.
	Profiles map[string]config.PostgreSQLProfile
	// Routes are the configuration's routes; an mx route leases one
	// recipient domain at a time.
	Routes map[string]config.Route
	// Quotas are the configuration's admission quota profiles; the
	// instance activates its selection (M3.4 WP-8b).
	Quotas map[string]config.InboundRateProfile
	// Templates are the configuration's report texts; the instance
	// selects one with dsn.template_ref (M3.5 WP-5b).
	Templates  map[string]config.DSNTemplate
	Generation string
	Log        *slog.Logger
	// Audit receives the management API's audit records at a level no
	// logging.level filters; nil uses Log.
	Audit *slog.Logger
	// Reload requests a reload (SIGHUP, M4.5 WP-1); Candidates compiles
	// the configuration again. Gen is the compiled generation of the
	// configuration the role started with. Reloaded reports each
	// reload's outcome, Activated each activated candidate.
	Reload     <-chan struct{}
	Candidates func() (Candidate, error)
	Gen        *config.Generation
	Reloaded   func(err error)
	Activated  func(Candidate)
	// AdminRoles grant local users rights on the management socket
	// (M4.5 WP-2).
	AdminRoles map[string]config.AdminRole
	// AdminRemote and TLS serve the management API over mutual TLS when
	// AdminRemote has an entry for Instance (M4.5 WP-2d).
	AdminRemote map[string]config.AdminRemote
	TLS         map[string]config.TLSProfile
	// Ready is called once the store is recovered and both sockets serve.
	Ready func()
	// Metrics is the registry the role counts into, served to scrapers
	// by the caller (M4.5 WP-4); nil keeps a registry of its own and
	// samples the store only for a metrics file.
	Metrics *metrics.Registry
	// ScrapeTLS is the TLS profile the scrape listener serves, if any: a
	// change to it needs a restart, as one to the remote management
	// listener's does.
	ScrapeTLS string
}

// Run serves until ctx ends or the store fails.
func Run(ctx context.Context, o Options) error {
	ic := o.Config
	if ic.RuntimeDirectory == "" {
		return errors.New("core.runtime_directory is required to run the queue role")
	}

	ingestPeers, err := uids(ic.IPC.QueueIngest)
	if err != nil {
		return fmt.Errorf("core.queue_ingest_peer_uids: %w", err)
	}

	deliverPeers, err := uids(ic.IPC.QueueDeliver)
	if err != nil {
		return fmt.Errorf("core.queue_deliver_peer_uids: %w", err)
	}

	sign, err := openReportSigning(ic.DKIM2, o.TLS, o.Log)
	if err != nil {
		return err
	}

	policy := retryPolicy(ic.Retry)

	// The configuration and operations Lua rows run with the management
	// API (M4.5 WP-3); a script that cannot start fails the start, as in
	// every other role, before any store or socket is opened.
	lg, err := openLuaGen(o.Instance, ic)
	if err != nil {
		return fmt.Errorf("queue: lua: %w", err)
	}

	lua := &luaHolder{log: o.Log}
	lua.swap(lg)

	defer lua.swap(nil)

	// Recovery comes first: nothing is served before the state is known.
	tel := newTelemetry(o.Log, o.Metrics)

	st, err := openStore(ctx, o, policy, tel.copyEnded)
	if err != nil {
		return fmt.Errorf("queue store: %w", err)
	}
	defer st.Close()

	in, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(ic.RuntimeDirectory, IngestSocket), AllowedUIDs: ingestPeers})
	if err != nil {
		return fmt.Errorf("ingest socket: %w", err)
	}

	de, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(ic.RuntimeDirectory, DeliverSocket), AllowedUIDs: deliverPeers})
	if err != nil {
		_ = in.Close()

		return fmt.Errorf("deliver socket: %w", err)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	tel.deletion, tel.inventory = st.Deletion, st.Inventory
	tel.capacity(o.Config.Store.MaxBytes, o.Config.Store.MaxMessages)
	tel.holdCapacity(holdLimits(o.Config))
	tel.prime(slices.Sorted(maps.Keys(o.Routes)))

	mx, bindings := map[string]bool{}, map[string]string{}

	for name, r := range o.Routes {
		if r.NextHop == "mx" {
			mx[name] = true
		}

		bindings[name] = config.EgressIdentity(name, r, ic)
	}

	reports := &service.Reports{
		Hostname:      ic.Hostname,
		CleanupSocket: filepath.Join(ic.RuntimeDirectory, CleanupSocket), CleanupUID: ipc.ServerUID(ic.IPC.CleanupUID),
		Sign: sign,
		OnDiscard: func(d service.Discarded) {
			o.Log.Warn("undeliverable "+d.Kind+" discarded", "qid", d.QueueID, "kind", d.Kind, "reason", d.Reason)
		},
		OnReport: func(r service.GeneratedReport) {
			o.Log.Info("delivery status report published", "qid", r.Original, "report_qid", r.Report, "recipients", r.Recipients)
		},
		OnError: func(qid queue.QueueID, reason string) {
			o.Log.Warn("delivery status report not generated", "qid", qid, "reason", reason)
		},
	}

	liveReports(reports, ic, o.Templates)

	svc := service.New(service.Config{
		Reports: reports,
		Advice:  lua, Classes: classLimits(ic), Overload: overload(ic, tel.onAdmission), ReclaimEvery: ic.Store.ReclaimInterval.Std(), Shared: ic.Store.Shared,
		OnPublish: tel.onPublish, OnReplay: tel.onReplay, OnReport: tel.onReport, OnCopyFailure: tel.copyFailed, OneDomain: mx, SignSubmitted: ic.DKIM2.Enabled && ic.DKIM2.Sign, SignNullSender: ic.DKIM2.NullSenderAccounts, ForwardReturn: forwardReturn(ic.DKIM2), AliasReturn: ic.AliasForwardReturn, ForwardBatch: forwardBatch(ic.DKIM2), FinalRoutes: finalRoutes(o.Routes), SRSModes: srsModes(o.Routes), SRSMarkers: srsMarkers(o.Routes), OneRecipient: perRecipient(o.Routes), RecipientCaps: recipientCaps(o.Routes), Bindings: bindings, OnBindingWait: tel.onBindingWait,
		OnHookData: func(qid string, err error) { o.Log.Warn("hook data not kept", "queue_id", qid, "error", err) },
		Store:      st, Retry: policy, SoftBounce: ic.SoftBounce, DSNMaxAge: ic.Retry.DSNMaxAge.Std(), Instance: o.Instance, Generation: o.Generation, Drain: ShutdownBudget,
		Outage: service.Outage{
			Threshold: int(ic.TargetOutage.FailureThreshold), Pause: ic.TargetOutage.Pause.Std(), MaxProbes: int(ic.TargetOutage.MaxProbes),
			OnPause: tel.onPause, OnProbe: tel.onProbe,
		},
		Limits: service.Limits{
			MaxActive: int(ic.Concurrency.MaxActive), PerDomain: int(ic.Concurrency.PerRecipientDom), PerRoute: int(ic.Concurrency.PerNextHop),
			Route: routeConcurrency(o.Routes), Interval: routeIntervals(o.Routes),
		},
		OnFailed: func(err error) { cancel(fmt.Errorf("%w: %w", ErrStoreFailed, err)) },
		OnError: func(component string, err error) {
			o.Log.Warn("queue connection failed", "component", component, "error", err)
		},
	})

	if o.Ready != nil {
		o.Ready()
	}

	o.Log.Info("queue role ready", "instance", o.Instance)

	written := make(chan struct{})
	stopWriting := make(chan struct{})

	go func() {
		defer close(written)

		tel.writeLoop(stopWriting, ic.MetricsFile, o.Metrics != nil, time.Second)
	}()

	var reloads sync.WaitGroup

	// active counts the activated generations since start, 1 for the
	// start generation; the management status reports it.
	var active atomic.Uint64

	active.Store(1)

	// SIGHUP and the management API's check and activate calls share one
	// reloader, so candidates are planned and activated one at a time.
	var control admin.ConfigControl

	if o.Reload != nil {
		r := newReloader(o, svc, *reports)
		r.admission = tel.onAdmission
		r.activated, r.generation, r.lua = func() { active.Add(1) }, active.Load, lua
		control = configControl{r: r, stop: ctx}

		reloads.Go(func() { r.loop(ctx) })
	}

	reloads.Go(func() { newHoldWatch(o, st, svc).run(ctx) })

	// The management socket serves beside the service; a failure to bind
	// it is logged and mail keeps flowing.
	reloads.Go(func() {
		_ = serveAdmin(ctx, o, st, active.Load, control, lua) // each listener logs its own failure
	})

	_ = svc.Run(ctx, in, de)

	reloads.Wait()

	close(stopWriting)
	<-written

	if cause := context.Cause(ctx); errors.Is(cause, ErrStoreFailed) {
		return cause
	}

	o.Log.Info("queue role stopped", "instance", o.Instance)

	return nil
}

// tuning are the store's own settings (M15.1).
func tuning(ic config.Instance) queue.Tuning {
	s := ic.Store

	return queue.Tuning{
		ChunkBytes: s.ChunkBytes, ReclaimBatchBytes: s.ReclaimBatchBytes, MaxStagedBytes: s.MaxStagedBytes, ReserveBytes: ic.ReserveBytes,
		OrphanGrace: s.OrphanGrace.Std(), LeaseDuration: ic.Lease.Duration.Std(), LeaseMax: ic.Lease.MaxDuration.Std(),
	}
}

// overload are the thresholds of the instance's store.
func overload(ic config.Instance, changed func(service.Admission, int64)) service.Overload {
	o := ic.Overload

	return service.Overload{
		Throttle: o.ThrottlePercent, Refuse: o.RefusePercent, Release: o.ReleasePercent, Delay: o.Delay.Std(),
		MaxMessages: ic.Store.MaxMessages, MaxBytes: ic.Store.MaxBytes, OnChange: changed,
	}
}

func holdLimits(ic config.Instance) queue.HoldLimits {
	return queue.HoldLimits{MaxMessages: ic.Hold.MaxMessages, MaxBytes: ic.Hold.MaxBytes}
}

// newHoldWatch watches the instance's hold area.
func newHoldWatch(o Options, st queue.Store, svc *service.Service) *holdWatch {
	h := &holdWatch{cfg: o.Config.Hold, instance: o.Instance, inventory: st.Inventory, log: o.Log, now: time.Now, leading: svc.Leading}
	if o.Config.HoldNotifyByMail {
		h.mail = svc.HoldDigest
	}

	return h
}

// openStore opens the instance's configured store.
func openStore(ctx context.Context, o Options, policy queue.RetryPolicy, copyEnded func(queue.EndedCopy)) (queue.Store, error) {
	sc := o.Config.Store

	switch sc.Type {
	case "file":
		st, err := filestore.Open(filestore.Config{Dir: sc.Directory, Retry: policy, MaxMessages: sc.MaxMessages, MaxBytes: sc.MaxBytes, Tuning: tuning(o.Config), Hold: holdLimits(o.Config), Quotas: quotas(o), CopyEnded: copyEnded})
		if err != nil {
			return nil, err
		}

		return st.Contract(), nil
	case "postgresql":
		p, ok := o.Profiles[string(sc.ProfileRef)]
		if !ok {
			return nil, fmt.Errorf("postgresql profile %q not found", sc.ProfileRef)
		}

		conn, err := pgpool.FromProfile(p, o.TLS)
		if err != nil {
			return nil, err
		}

		return waitStore(ctx, o, pgstore.Config{
			Conn: conn, Namespace: sc.Namespace, Shared: sc.Shared, Durability: p.Durability, AcceptTimeline: sc.AcceptTimeline, ReservedDispatch: int(p.ReservedDispatch),
			Clock: clock.System{}, Retry: policy, MaxMessages: sc.MaxMessages, MaxBytes: sc.MaxBytes, Tuning: tuning(o.Config), Hold: holdLimits(o.Config), Quotas: quotas(o),
			CopyEnded: copyEnded,
		})
	default:
		return nil, fmt.Errorf("queue.type %q is not implemented", sc.Type)
	}
}

// storeRetry spaces the attempts to reach the database at the start.
const storeRetry = time.Second

// waitStore opens the PostgreSQL store. A server that is not there, still a
// standby or without its synchronous standby may be one that is being switched:
// the role waits for it, serving nothing, and is ready within a second of the new
// primary (M15.4). Anything else ends the start.
func waitStore(ctx context.Context, o Options, cfg pgstore.Config) (queue.Store, error) {
	for told := false; ; {
		st, err := pgstore.Open(ctx, cfg)
		if err == nil {
			return st, nil
		}

		if !errors.Is(err, queue.ErrUnavailable) {
			return nil, err
		}

		if !told {
			o.Log.Warn("queue store not available, waiting for it", "cause", err)

			told = true
		}

		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(storeRetry):
		}
	}
}

// quotas are the profiles the instance activates, validated at load.
func quotas(o Options) []queue.QuotaProfile {
	var out []queue.QuotaProfile

	for _, name := range o.Config.RateLimitsRef {
		p := o.Quotas[name]
		qp := queue.QuotaProfile{Key: p.Key}

		for _, w := range p.Windows {
			qp.Limits = append(qp.Limits, queue.QuotaLimit{Window: w.Window.Std(), Messages: w.MaxMessages, Accepted: w.MaxAcceptedRcpts, Final: w.MaxFinalRecipients})
		}

		out = append(out, qp)
	}

	// The services of the relay listener share one quota over both
	// transports (M8.1): accepted recipients, as the source named them.
	if q := o.Config.PerService; q.MaxMessages+q.MaxRecipients+q.MaxBytes > 0 {
		out = append(out, queue.QuotaProfile{Key: queue.QuotaService, Limits: []queue.QuotaLimit{
			{Window: q.Window.Std(), Messages: q.MaxMessages, Accepted: q.MaxRecipients, Bytes: q.MaxBytes},
		}})
	}

	return out
}

func uids(in []int64) ([]uint32, error) {
	out := make([]uint32, 0, len(in))

	for _, u := range in {
		if u < 0 || u > math.MaxUint32 {
			return nil, errors.New("a user ID is out of range")
		}

		out = append(out, uint32(u))
	}

	return out, nil
}

// reportRoute routes a report to its recipient, the original sender: the
// route of a served domain, else the relay host (M3.5 WP-2).
func reportRoute(ic config.Instance) func(string) (string, bool) {
	domains := map[string]string{}

	for _, d := range ic.InboundDomains {
		if d.Domain != "" { // a domain map's domains report via the relay host
			domains[config.DomainKey(d.Domain)] = string(d.Route)
		}
	}

	relay := string(ic.RoutingDefaults.RelayHost)

	return func(addr string) (string, bool) {
		at := strings.LastIndexByte(addr, '@')
		if at < 0 {
			return "", false
		}

		if r, ok := domains[config.DomainKey(addr[at+1:])]; ok {
			return r, true
		}

		return relay, relay != ""
	}
}

// dsnMaxAge is the effective lifetime of a generated report or alert:
// queue.dsn_max_age, else queue.max_age (ARCHITECTURE "Configuration
// changes").
func dsnMaxAge(r config.Retry) time.Duration {
	return cmp.Or(r.DSNMaxAge.Std(), r.MaxAge.Std())
}

// maxFull bounds a complete return by half the report headroom of
// queue.max_bytes, so a full report fits next to its retained original
// even in a full queue; a larger original returns its
// headers, as above dsn.max_full_message_bytes.
func maxFull(fr config.FailureReport, st config.QueueStore) int64 {
	return min(fr.MaxFullMessageBytes, queue.ReportHeadroom(st.MaxBytes)/2)
}

// template is the instance's selected report text, nil without one; the
// configuration has validated the reference and the texts.
func template(ref config.Ref, all map[string]config.DSNTemplate) *dsn.Template {
	t, ok := all[string(ref)]
	if ref == "" || !ok {
		return nil
	}

	return &dsn.Template{
		Failure: dsn.Text{Subject: t.Failure.Subject, Body: t.Failure.Body},
		Delay:   dsn.Text{Subject: t.Delay.Subject, Body: t.Delay.Body},
	}
}

// delayAfter is the delay notice interval, zero when disabled (M3.5
// WP-3b).
func delayAfter(d config.DelayNotice) time.Duration {
	if !d.Enabled {
		return 0
	}

	return d.After.Std()
}

// openReportSigning reads the DSN capability when the instance signs its
// reports (dkim2.sign_reports, M3.5 WP-7c4a): only the queue manager,
// which generates them, holds it. nil when it does not sign.
func openReportSigning(d config.DKIM2Daemon, profiles map[string]config.TLSProfile, log *slog.Logger) (*service.ReportSigning, error) {
	if !d.Enabled || !d.SignReports {
		return nil, nil //nolint:nilnil // no signing is no error
	}

	capability, err := credfile.ReadPEM(d.DSNCapability.FilePath())
	if err != nil {
		return nil, fmt.Errorf("dkim2.dsn_capability: %w", err)
	}

	c, err := daemonconf.Open(d, profiles, map[dkim2.Route]dkim2.Capability{dkim2.RouteReport: capability})
	if err != nil {
		return nil, err
	}

	return &service.ReportSigning{
		Signer: c, Tenant: d.Tenant, MessageBytes: d.MessageBytes, Budget: dkim2.NewBudget(d.WorkingSetBytes),
		OnUnsigned: func(qid queue.QueueID, reason string, fault bool) {
			level := slog.LevelInfo
			if fault {
				level = slog.LevelWarn
			}

			log.Log(context.Background(), level, "delivery status report left without DKIM2 signature", "queue_id", qid, "reason", reason)
		},
	}, nil
}

// forwardReturn is the local part of the forwarder-owned reverse-path
// when the instance revises forwarded copies (M3.5 WP-7c4b), else empty.
func forwardReturn(d config.DKIM2Daemon) string {
	if !d.Enabled || !d.Forward {
		return ""
	}

	return d.ForwardReturn
}

// finalRoutes names the routes of final delivery, LMTP included: a copy
// they deliver is never forwarded (M3.5 WP-7c4b).
func finalRoutes(routes map[string]config.Route) map[string]bool {
	final := map[string]bool{}

	for name, r := range routes {
		final[name] = r.FinalDelivery || r.Transport == "lmtp" || r.Transport == "discard"
	}

	return final
}

// srsMarkers holds the forwarding.marker_field of the srsmail routes.
func srsMarkers(routes map[string]config.Route) map[string]string {
	out := map[string]string{}

	for name, r := range routes {
		if r.Transport == "srsmail" {
			out[name] = r.SRSMail.MarkerField
		}
	}

	return out
}

// srsModes holds the forwarding.mode of the srsmail routes (M6.1).
func srsModes(routes map[string]config.Route) map[string]string {
	out := map[string]string{}

	for name, r := range routes {
		if r.Transport == "srsmail" {
			out[name] = r.SRSMail.Mode
		}
	}

	return out
}

// routeConcurrency holds the routes' smtp.max_concurrency (M5).
func routeConcurrency(routes map[string]config.Route) map[string]int {
	out := map[string]int{}

	for name, r := range routes {
		if r.MaxConcurrency > 0 {
			out[name] = int(r.MaxConcurrency)
		}
	}

	return out
}

// routeIntervals holds the routes' smtp.min_transaction_interval (M11.2).
func routeIntervals(routes map[string]config.Route) map[string]time.Duration {
	out := map[string]time.Duration{}

	for name, r := range routes {
		if r.MinTransactionInterval > 0 {
			out[name] = r.MinTransactionInterval.Std()
		}
	}

	return out
}

// recipientCaps holds the routes' smtp.max_recipients (M5).
func recipientCaps(routes map[string]config.Route) map[string]int {
	out := map[string]int{}

	for name, r := range routes {
		if r.MaxRecipients > 0 {
			out[name] = int(r.MaxRecipients)
		}
	}

	return out
}

// perRecipient names the routes whose copies carry per-recipient
// delivery headers (M4.1 WP-1).
func perRecipient(routes map[string]config.Route) map[string]bool {
	out := map[string]bool{}

	for name, r := range routes {
		if r.DeliveryHeaders.PerRecipient() {
			out[name] = true
		}
	}

	return out
}

// forwardBatch reports whether deliver holds the batch route, so the
// queue plans fan-outs for it (M3.5 WP-7c4c).
func forwardBatch(d config.DKIM2Daemon) bool {
	return forwardReturn(d) != "" && d.BatchReviseCapability.FilePath() != ""
}
