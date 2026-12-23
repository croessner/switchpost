// Package service is the queue role: it owns the queue store and serves
// the ingest socket (cleanup) and the deliver socket (deliver). It is the
// only writer of queue state (POLICY "Delivery invariants").
package service

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/worker"
)

// Limits bound concurrent deliveries (queue.max_active_deliveries,
// queue.max_per_recipient_domain, queue.max_per_next_hop). In M1 the route
// stands for the next hop.
type Limits struct {
	MaxActive int
	PerDomain int
	PerRoute  int
	// Route holds a route's own smtp.max_concurrency, which replaces
	// PerRoute for it (M5).
	Route map[string]int
	// Interval is the least time between two leases of a route
	// (smtp.min_transaction_interval, M11.2).
	Interval map[string]time.Duration
}

// routeLimit is the concurrent lease limit of route; 0 sets none.
func (l Limits) routeLimit(route string) int {
	if n := l.Route[route]; n > 0 {
		return n
	}

	return l.PerRoute
}

// Config configures the service.
type Config struct {
	// SoftBounce retries a permanent delivery failure instead of ending
	// the recipient: the peer's reply stays as its last reply, the
	// lifetime and the attempt cap still end it (core.soft_bounce, M3.5
	// WP-6b).
	SoftBounce bool
	// OneDomain names the routes whose leases carry the recipients of one
	// domain only: an mx route connects to that domain's exchangers
	// (M3.4 WP-2b).
	OneDomain map[string]bool
	// OneRecipient names the routes whose leases carry one recipient:
	// deliver adds Delivered-To or X-Original-To to a copy of its own
	// (M4.1 WP-1).
	OneRecipient map[string]bool
	// RecipientCaps holds the routes' smtp.max_recipients: their leases
	// carry at most that many recipients (M5).
	RecipientCaps map[string]int
	// SignSubmitted marks leases of mail an authenticated account
	// submitted for DKIM2 signing in deliver and gives each of them one
	// recipient (dkim2.sign, M3.5 WP-7c2).
	SignSubmitted bool
	// SignNullSender names the accounts whose mail with the null
	// reverse-path is signed for its author's domain (M12.5).
	SignNullSender []string
	// ForwardReturn is the local part of the forwarder-owned reverse-path
	// a forwarded copy leaves with, at the received recipient's domain;
	// empty revises nothing (dkim2.forward, M3.5 WP-7c4b). FinalRoutes
	// name the routes of final delivery, whose copies are never revised.
	ForwardReturn string
	// AliasReturn is the same local part for every forwarded copy, signed
	// or not, which hides its destination from the originator
	// (lookup.alias_forward_return, M12.5); empty forwards with the
	// received reverse-path.
	AliasReturn string
	FinalRoutes map[string]bool
	// SRSModes are the srsmail routes' forwarding modes; publication
	// records the return routes its recipients take and the redirect
	// routes its alias forwards take (M6.1).
	SRSModes map[string]string
	// SRSMarkers are the srsmail routes' marker fields. A recipient
	// whose admission its route no longer matches gets no first binding,
	// so restoring the setting lets it go (M6.1).
	SRSMarkers map[string]string
	// ForwardBatch revises fan-outs through the daemon's batch route
	// (dkim2.batch_revise_capability, M3.5 WP-7c4c).
	ForwardBatch bool
	// Bindings are the routes' current egress identities
	// (config.EgressIdentity); a lease stores one with each recipient
	// that has none yet (M3.4 WP-6b).
	Bindings map[string]string
	// OnBindingWait is called once per job and route when recipients wait
	// because they are bound to another egress identity than their route
	// has now. Nil ignores it.
	OnBindingWait func(qid, route, bound, current string)
	// OnHookData is called when what outbound hooks keep with a message could
	// not be stored (M14).
	OnHookData func(qid string, err error)
	Store      queue.Store
	Clock      clock.Clock
	Retry      queue.RetryPolicy
	// DSNMaxAge is the lifetime of a generated report or alert from its
	// own publication (queue.dsn_max_age); zero inherits Retry.MaxAge
	// (M3.5 WP-4).
	DSNMaxAge  time.Duration
	Limits     Limits
	Outage     Outage
	Instance   string
	Generation string
	// HandshakeTimeout bounds a client's Hello; zero means 5s.
	HandshakeTimeout time.Duration
	// RequestTimeout bounds one request including its content; zero means
	// 10m.
	RequestTimeout time.Duration
	// IdleRetry is the delay suggested when nothing is due; zero means 1s.
	IdleRetry time.Duration
	// Tick is the maintenance interval (lease expiry, sweep); zero means 1s.
	Tick time.Duration
	// Drain is the shutdown budget: after ctx ends no new lease is
	// granted, but renewals, risk markers and reports are served until no
	// lease is active or Drain has passed. Zero stops at once.
	Drain time.Duration
	// OnFailed is called once when the store stops after a sync failure:
	// the role must withdraw readiness and exit.
	OnFailed func(error)
	// OnError receives connection-level errors for diagnostics. It never
	// receives message content or tokens.
	OnError func(component string, err error)
	// OnPublish is called after a durable release; OnReport after a
	// durable report, with each reported recipient's new state. Both are
	// for logs and metrics and never receive tokens or content.
	OnPublish func(Published)
	// OnReplay is called when a prepared copy was submitted again and
	// answered with its first queue ID (M6.1).
	OnReplay func(queue.QueueID)
	OnReport func(Reported)
	// OnCopyFailure escalates a durable failure record of an automatic
	// copy to the operator; the maintenance tick calls it for every
	// pending record, then marks them escalated, so a record reaches it
	// at least once, also after a crash (M4.5f). nil leaves them pending.
	OnCopyFailure func(queue.CopyFailure)
	// Advice runs the queue role's Lua rows; nil runs none (M7.1).
	Advice Advisor
	// Classes bound the parallel deliveries per delivery class
	// (queue.classes).
	Classes map[string]int
	// Overload throttles and refuses new messages by occupancy, ReclaimEvery
	// spaces the deletion of released content; zero does it every tick (M15.1).
	Overload     Overload
	ReclaimEvery time.Duration
	// Shared says that other managers serve the same queue (M15.2): a stop
	// waits for this one's leases only.
	Shared bool
	// Reports enables the generated failure reports; nil leaves the
	// obligations pending (M3.5 WP-2).
	Reports *Reports
}

// Published describes one durable release.
type Published struct {
	QID queue.QueueID
	// Trace is the acceptance's span context, empty without a trace.
	Trace      string
	Recipients int
	Length     int64
}

// Reported describes one durable report.
type Reported struct {
	QID     queue.QueueID
	Route   string
	Attempt int64
	Results []queue.Result
	// After is each result's recipient state after the report, in the
	// order of Results; Due is the next attempt of a deferred one and
	// Age the time since acceptance.
	After []queue.RecipientInfo
	Age   time.Duration
	// Copies marks results of automatic copies, in the order of Results;
	// their failure alerts the operator instead of the sender.
	Copies []bool
	// Softened marks failures that soft bounce stored as deferred, in
	// the order of Results; Results keep the observed outcome.
	Softened []bool
}

// Service is the queue role.
type Service struct {
	cfg  Config
	out  *outages
	pick sync.Mutex // serializes reservations so limits hold
	// started is when each route leased last, passed until when another
	// manager's turn is let go by, both guarded by pick; born is the start of
	// the service.
	started, passed map[string]time.Time
	born            time.Time
	failOnce        sync.Once
	draining        atomic.Bool
	closing         atomic.Bool // connections are being cut at the end of the drain
	// bindWarned holds "qid/route" keys already reported to
	// OnBindingWait; it is cleared when it reaches maxBindWarned, so a
	// long wait may be reported again.
	bindMu     sync.Mutex
	recentMu   sync.Mutex
	recent     recentFailures
	bindWarned map[string]bool
	// admission is the Admission state (M15.1).
	admission atomic.Int32
	// leading: this manager does the queue's upkeep; granted are the leases it
	// gave, until they are gone (M15.2, upkeep.go).
	leading atomic.Int64
	granted grants
	// cur holds the values a reload may change (M4.5 WP-1).
	cur atomic.Pointer[Live]
}

// Live are the values a queue reload changes in place: soft bounce, the
// report lifetime and the report settings. A report or attempt takes
// the values current when it starts.
type Live struct {
	SoftBounce bool
	DSNMaxAge  time.Duration
	Reports    *Reports
	Classes    map[string]int
	Overload   Overload
	Retry      queue.RetryPolicy
	Limits     Limits
	Routes     Routes
}

// Routes is what leases and publications follow of the routes (M16.3); the fields
// are those of Config.
type Routes struct {
	OneDomain, OneRecipient, FinalRoutes map[string]bool
	RecipientCaps                        map[string]int
	SRSModes, SRSMarkers, Bindings       map[string]string
}

// Reload replaces the live values (M4.5 WP-1); the caller has checked
// that nothing else changed.
func (s *Service) Reload(l Live) { s.cur.Store(&l) }

// live is the current live values; a service built without New (tests)
// reads its configuration.
func (s *Service) live() *Live {
	if l := s.cur.Load(); l != nil {
		return l
	}

	return &Live{SoftBounce: s.cfg.SoftBounce, DSNMaxAge: s.cfg.DSNMaxAge, Reports: s.cfg.Reports, Classes: s.cfg.Classes, Overload: s.cfg.Overload, Retry: s.cfg.Retry, Limits: s.cfg.Limits, Routes: Routes{
		OneDomain: s.cfg.OneDomain, OneRecipient: s.cfg.OneRecipient, FinalRoutes: s.cfg.FinalRoutes, RecipientCaps: s.cfg.RecipientCaps,
		SRSModes: s.cfg.SRSModes, SRSMarkers: s.cfg.SRSMarkers, Bindings: s.cfg.Bindings,
	}}
}

// routes is the current shape of the routes.
func (s *Service) routes() *Routes { return &s.live().Routes }

// reports is the current report settings, or nil.
func (s *Service) reports() *Reports { return s.live().Reports }

// New returns a service with defaults applied.
func New(cfg Config) *Service {
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}

	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}

	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Minute
	}

	if cfg.IdleRetry <= 0 {
		cfg.IdleRetry = time.Second
	}

	if cfg.Tick <= 0 {
		cfg.Tick = time.Second
	}

	if cfg.OnFailed == nil {
		cfg.OnFailed = func(error) {}
	}

	if cfg.OnError == nil {
		cfg.OnError = func(string, error) {}
	}

	if cfg.OnReplay == nil {
		cfg.OnReplay = func(queue.QueueID) {}
	}

	if cfg.OnPublish == nil {
		cfg.OnPublish = func(Published) {}
	}

	if cfg.OnReport == nil {
		cfg.OnReport = func(Reported) {}
	}

	s := &Service{cfg: cfg, out: newOutages(cfg.Outage), started: map[string]time.Time{}, passed: map[string]time.Time{}, born: cfg.Clock.Now()}
	s.Reload(*s.live())

	return s
}

// Run serves both listeners and runs maintenance until ctx ends. It
// closes the listeners and waits for every connection before it returns.
func (s *Service) Run(ctx context.Context, ingest, deliver *ipc.Listener) error {
	var wg sync.WaitGroup

	// Connections live until the drain ends; reservations stop with ctx.
	hard, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()

	wg.Go(func() { s.accept(hard, ingest, queuewire.RoleCleanup, s.ingestHandler, &wg) })
	wg.Go(func() { s.accept(hard, deliver, queuewire.RoleDeliver, func() handler { return s.deliver }, &wg) })
	wg.Go(func() { s.maintain(hard) })

	if r := s.reports(); r != nil && r.Route != nil {
		wg.Go(func() { s.reportLoop(ctx) })
	}

	<-ctx.Done()

	s.draining.Store(true)
	s.drain()
	s.closing.Store(true)
	stop()

	_ = ingest.Close()
	_ = deliver.Close()

	wg.Wait()

	return nil
}

type handler func(c *ipc.Conn, m ipc.Message) error

// progress extends a request's deadline while content moves, so that the
// request timeout bounds each content frame, not the transfer. The total stays bounded by the prepare deadline or the
// lease's fixed end. A connection being cut keeps its past deadline.
func (s *Service) progress(c *ipc.Conn) {
	if s.closing.Load() {
		_ = c.SetDeadline(time.Unix(1, 0))

		return
	}

	_ = c.SetDeadline(time.Now().Add(s.cfg.RequestTimeout))
}

// drain waits until no lease is active or the budget has passed, so that
// workers past the risk marker can still report (design WP-E).
func (s *Service) drain() {
	end := time.Now().Add(s.cfg.Drain)

	for time.Now().Before(end) {
		ctx, cancel := s.decide()
		active, err := s.cfg.Store.Active(ctx)

		cancel()

		if err == nil && !s.busy(active) {
			return
		}

		// A failed store records no report: waiting for one only delays
		// the restart that recovery needs.
		if errors.Is(err, queue.ErrFailed) {
			return
		}

		time.Sleep(50 * time.Millisecond)
	}
}

// decide returns the context of one store call: bounded by the request
// timeout and never cancelled by a stop, so that no decision is abandoned
// half-way (design M2.1 r2 N5).
func (s *Service) decide() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), s.cfg.RequestTimeout)
}

// maxConns bounds the connections of one socket; a connection over the
// bound is closed at once.
const maxConns = 512

// acceptBackoff spaces Accept calls after an error such as EMFILE.
const acceptBackoff = 100 * time.Millisecond

// accept serves each connection with a fresh handler from newHandler, so a
// handler may keep per-connection state.
func (s *Service) accept(ctx context.Context, l *ipc.Listener, role string, newHandler func() handler, wg *sync.WaitGroup) {
	slots := make(chan struct{}, maxConns)

	for {
		c, _, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}

			s.cfg.OnError(role, err)
			time.Sleep(acceptBackoff)

			continue
		}

		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()

			s.cfg.OnError(role, errTooManyConns)

			continue
		}

		wg.Go(func() {
			defer func() { <-slots }()

			h := newHandler()

			err := worker.Protect("queue", role, func() error { return s.serve(ctx, c, role, h) })
			if err != nil {
				s.cfg.OnError(role, err)
			}
		})
	}
}

var errTooManyConns = errors.New("queue: connection limit reached")

func (s *Service) serve(ctx context.Context, c *ipc.Conn, role string, h handler) error {
	defer c.Close()

	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if _, err := ipc.ServerHandshake(c, time.Now(), s.cfg.HandshakeTimeout, s.cfg.Instance, s.cfg.Generation, role); err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return nil
		}

		m, err := c.ReadMessage()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || isEOF(err) || ctx.Err() != nil {
				return nil
			}

			return err
		}

		if err := c.SetDeadline(time.Now().Add(s.cfg.RequestTimeout)); err != nil {
			return err
		}

		// A stop that came while the deadline was replaced still ends the
		// wait for a stalled peer.
		if ctx.Err() != nil {
			_ = c.SetDeadline(time.Unix(1, 0))
		}

		if err := h(c, m); err != nil {
			return err
		}

		if err := c.Flush(); err != nil {
			return err
		}

		// Waiting for the next request has no deadline: clients keep
		// connections open; shutdown interrupts the wait.
		if err := c.SetDeadline(time.Time{}); err != nil {
			return err
		}
	}
}

// maintain expires leases and sweeps acceptances.
func (s *Service) maintain(ctx context.Context) {
	var reclaimed time.Time

	s.watchLoad()
	s.lead()

	for {
		t := s.cfg.Clock.NewTimer(s.cfg.Tick)

		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C():
		}

		s.watchLoad()

		if !s.lead() {
			continue
		}

		s.maintainStep(s.cfg.Store.Expire)
		s.escalateCopies()

		// Each step may take its time: the lead is asked for anew.
		if !s.lead() {
			continue
		}

		if now := s.cfg.Clock.Now(); now.Sub(reclaimed) >= s.cfg.ReclaimEvery {
			s.reclaim()

			reclaimed = now
		}

		s.maintainStep(s.cfg.Store.Sweep)
	}
}

// maintainBatches bounds the batches of one maintenance call per tick.
const maintainBatches = 16

// maintainStep runs a batched maintenance step until it reports no more work
// or the bound of one tick is reached.
func (s *Service) maintainStep(step func(context.Context) (bool, error)) {
	for range maintainBatches {
		ctx, cancel := s.decide()
		more, err := step(ctx)

		cancel()

		if err != nil {
			s.failed(err)

			return
		}

		if !more {
			return
		}
	}
}

// escalateLimit bounds the copy failure records of one batch.
const escalateLimit = 256

// escalateCopies hands the pending copy failure records to
// OnCopyFailure and marks them escalated, up to maintainBatches batches
// per tick, so a burst of failures drains like the other maintenance.
func (s *Service) escalateCopies() {
	if s.cfg.OnCopyFailure == nil {
		return
	}

	for range maintainBatches {
		if !s.escalateBatch() {
			return
		}
	}
}

// escalateBatch escalates one batch and reports whether a full batch was
// found, so more may wait.
func (s *Service) escalateBatch() bool {
	ctx, cancel := s.decide()
	defer cancel()

	pending, err := s.cfg.Store.CopyFailures(ctx, 0, escalateLimit, true)
	if err != nil {
		s.failed(err)

		return false
	}

	if len(pending) == 0 {
		return false
	}

	seqs := make([]int64, len(pending))

	if !s.Leading() {
		return false // another manager tells the operator
	}

	for i, c := range pending {
		s.cfg.OnCopyFailure(c)
		seqs[i] = c.Seq
	}

	if err := s.cfg.Store.EscalateCopyFailures(ctx, seqs); err != nil {
		s.failed(err)

		return false
	}

	return len(pending) == escalateLimit
}

// reclaimBudget bounds the wall time content reclamation takes in one
// tick. Within it the reclaimer runs batch after batch, so its rate
// follows the store's speed rather than a fixed count;
// Expire and Sweep still run every tick.
const reclaimBudget = 250 * time.Millisecond

// reclaim deletes marked content until none is left or the budget of
// one tick is spent.
func (s *Service) reclaim() {
	start := time.Now()

	for {
		ctx, cancel := s.decide()
		more, err := s.cfg.Store.Reclaim(ctx)

		cancel()

		if err != nil {
			s.failed(err)

			return
		}

		if !more || time.Since(start) >= reclaimBudget {
			return
		}
	}
}

// failed reports a store failure once; the role stops.
func (s *Service) failed(err error) {
	if !errors.Is(err, queue.ErrFailed) {
		s.cfg.OnError("maintenance", err)

		return
	}

	s.failOnce.Do(func() { s.cfg.OnFailed(err) })
}

// reply answers a request with body, or with the error code for err.
func (s *Service) reply(c *ipc.Conn, op string, body any, err error) error {
	if errors.Is(err, queue.ErrUnknownOutcome) {
		// The store may have applied the write. No reply: the peer treats
		// the closed connection as a lost reply and resolves it (Clarify
		// for an acceptance; a lease is treated as lost and expires under
		// the risk rules). Never a refusal that could be final.
		s.cfg.OnError("store", err)

		return err
	}

	if err != nil {
		if errors.Is(err, queue.ErrFailed) {
			s.failed(err)
		}

		cd := code(err)
		if cd == queuewire.CodeInternal {
			// Store errors name paths and queue IDs, never content.
			s.cfg.OnError("store", err)
		}

		return c.WriteMessage(queuewire.OpError, queuewire.Error{Code: cd})
	}

	return c.WriteMessage(op, body)
}

func code(err error) string {
	for _, m := range []struct {
		err  error
		code string
	}{
		{queue.ErrUnknownAcceptance, queuewire.CodeUnknown},
		{queue.ErrAborted, queuewire.CodeAborted},
		{queue.ErrReleased, queuewire.CodeReleased},
		{queue.ErrConflict, queuewire.CodeConflict},
		{queue.ErrHoldFull, queuewire.CodeHoldFull}, // an ErrFull as well
		{queue.ErrFull, queuewire.CodeFull},
		{queue.ErrRateLimitExceeded, queuewire.CodeOverLimit},
		{queue.ErrRateLimited, queuewire.CodeRateLimit},
		{queue.ErrCopyConflict, queuewire.CodeCopyConflict},
		{queue.ErrCopyExpired, queuewire.CodeCopyExpired},
		{queue.ErrSubmissionConflict, queuewire.CodeSubmissionConflict},
		{queue.ErrSubmissionStale, queuewire.CodeSubmissionStale},
		{queue.ErrNoSubmission, queuewire.CodeUnknown},
		{queue.ErrStaleToken, queuewire.CodeStale},
		{queue.ErrNotDue, queuewire.CodeNotDue},
		{queue.ErrFailed, queuewire.CodeFailed},
		{queue.ErrUnavailable, queuewire.CodeUnavail},
		{queue.ErrHeld, queuewire.CodeHeld},
		{ipc.ErrMalformed, queuewire.CodeProtocol},
	} {
		if errors.Is(err, m.err) {
			return m.code
		}
	}

	return queuewire.CodeInternal
}

func isEOF(err error) bool {
	return errors.Is(err, io.EOF)
}
