package deliver

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/mailobj"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// attempt runs one lease: a control connection renews the lease and
// records the risk, a data connection streams the content. Every lease
// ends with a report; when the report cannot be sent the lease expires
// and the queue decides from the recorded risk.
func (s *Service) attempt(hard context.Context, l queuewire.Lease, h *hand) error {
	// A connection kept from the last attempt that this one did not take
	// ends with it.
	defer h.expire(h.link)

	ctrl, err := s.dialQueue(hard)
	if err != nil {
		return err
	}
	defer ctrl.close()

	// The attempt keeps the generation of its start to its report.
	pin := s.gens.Acquire()
	defer s.gens.Release(pin)

	a := &run{s: s, g: pin.Value, gen: pin.ID, l: l, ctrl: ctrl, deadline: l.Deadline, hand: h, end: pin.Value.attemptEnd(time.Now())}

	// The attempt must end in time to report before the fixed end, and at
	// the end of the shutdown budget (see Run).
	ctx, cancel := context.WithDeadline(hard, l.FixedEnd.Add(-resultReserve))
	defer cancel()

	a.totals = &timing.Totals{}

	ctx, span := attemptTrace(timing.WithTotals(ctx, a.totals), l)
	if c := timing.ParseContext(l.Trace); c.Valid() {
		a.traced = timing.AttemptContext(c, l.QueueID, l.Attempt)
	}

	defer span.End(false)

	// Renewals go on until the transaction has returned, also after ctx
	// ended, so that a late final reply still finds the lease.
	renewCtx, stopRenew := context.WithCancel(context.WithoutCancel(hard))
	renewDone := make(chan struct{})

	go func() {
		defer close(renewDone)

		a.renew(renewCtx, cancel)
	}()

	start := time.Now()
	results := a.withHooks(ctx)
	elapsed := time.Since(start)

	stopRenew()
	<-renewDone

	// Also an attempt that never reached a peer names its configuration.
	for i := range results {
		if results[i].Evidence == "" && a.g.revision != "" {
			results[i].Evidence = "config=" + a.g.revision
		}
	}

	err = a.report(hard, results)
	a.logAttempt(ctx, results, start, elapsed, err)

	if err == nil {
		s.cfg.Telemetry.attempt(l.Route, elapsed, results)

		// After the queue recorded the outcomes (M4.4 WP-3).
		a.luaDelivery(results, elapsed)
	}

	return err
}

// attemptTrace starts the trace of an attempt of a sampled submission,
// linked to its acceptance and to its recipients' last attempts (M7.1).
func attemptTrace(ctx context.Context, l queuewire.Lease) (context.Context, *timing.Span) {
	accepted := timing.ParseContext(l.Trace)
	if !accepted.Valid() {
		return ctx, nil
	}

	links := []timing.SpanContext{accepted}
	for _, n := range l.Prior {
		links = append(links, timing.AttemptContext(accepted, l.QueueID, n))
	}

	return timing.Attempt(ctx, timing.AttemptContext(accepted, l.QueueID, l.Attempt), "delivery", links,
		timing.Attr{Key: "switchpost.queue_id", Value: l.QueueID}, timing.Attr{Key: "switchpost.route", Value: l.Route}, timing.Attr{Key: "switchpost.attempt", Value: strconv.FormatInt(l.Attempt, 10)})
}

// report sends the results, on a fresh connection when the control
// connection fails or the queue answers with a transient refusal, until
// the lease ends or shortly after the shutdown budget.
// Any other refusal is final: the queue decided.
func (a *run) report(hard context.Context, results []queuewire.Result) error {
	rep := queuewire.Report{Token: a.l.Token, Results: results, HookData: a.changedData(), Detached: a.detached}
	c := a.ctrl

	var cutoff time.Time

	defer func() {
		if c != a.ctrl {
			c.close()
		}
	}()

	for {
		m, err := c.call(queuewire.OpReport, rep, time.Now().Add(resultReserve))
		if err == nil {
			err = expectOp(m, nil, queuewire.OpReported)
			if err == nil {
				a.advice(m)

				return nil
			}

			// An older queue refuses the field it does not know, but the
			// outcome must be recorded.
			if refusedAs(err, queuewire.CodeProtocol) && withoutExtras(&rep) {
				continue
			}

			if !transient(err) {
				return err
			}
		}

		a.mu.Lock()
		end := a.deadline
		a.mu.Unlock()

		// After the shutdown budget only one more reserve is spent.
		if hard.Err() != nil && cutoff.IsZero() {
			cutoff = time.Now().Add(resultReserve)
		}

		if !cutoff.IsZero() && cutoff.Before(end) {
			end = cutoff
		}

		if !time.Now().Add(errorBackoff).Before(end) {
			return err
		}

		time.Sleep(errorBackoff)

		ctx, cancel := context.WithDeadline(context.Background(), end)
		fresh, derr := a.s.dialQueue(ctx)

		cancel()

		if derr != nil {
			continue
		}

		if c != a.ctrl {
			c.close()
		}

		c = fresh
	}
}

// advice takes the queue's answer to a report, which is recorded whatever
// the advice says.
func (a *run) advice(m ipc.Message) {
	var rp queuewire.Reported
	if ipc.DecodeBody(m, &rp) == nil {
		a.pace(rp.Brakes)
	}
}

// withoutExtras removes what an older queue does not know, and reports whether
// there was any.
func withoutExtras(rep *queuewire.Report) bool {
	had := withoutEvidence(rep.Results) || rep.HookData != "" || rep.Detached
	rep.HookData, rep.Detached = "", false

	return had
}

// withoutEvidence removes the evidence and reports whether there was any.
func withoutEvidence(results []queuewire.Result) bool {
	had := false

	for i := range results {
		had = had || results[i].Evidence != ""
		results[i].Evidence = ""
	}

	return had
}

// refusedAs reports a refusal of the queue with this code.
func refusedAs(err error, code string) bool {
	var r refusal

	return errors.As(err, &r) && r.code == code
}

// run is the state of one attempt.
type run struct {
	link, linkUse string             // the last connection's ID, and whether it was new or reused
	traced        timing.SpanContext // the attempt of a sampled submission
	s             *Service
	g             gen // the generation pinned for this attempt (M3.6 WP-1)
	gen           uint64
	hand          *hand // the connection kept by this slot
	l             queuewire.Lease
	ctrl          *queueConn
	// srsPending: an srsmail route classifies its recipients by the
	// redirect marker, so no result binds a recipient srsmail has not
	// taken (srsTaken, by lease position; viaSRSMail): an unclassified
	// one may still move to the unmarked route.
	srsPending bool
	srsTaken   map[int]bool

	// source is the address the last budgeted session left from, whose
	// limits a rate reduction lowers (M7.1).
	source netip.Addr

	// detached: a scanner chose the next hop (M14.3).
	detached bool
	// sentAt is when the attempt began, ext and traceID what scanners keep with
	// the message and kept what those of this attempt changed (M14).
	// msg is the message at transmit and dsn, unread why a
	// registration cannot read it.
	msg     *mailobj.Message
	unread  map[string]error
	sentAt  time.Time
	ext     map[string]any
	traceID string
	kept    queuewire.HookData
	// proof is the evidence of the last session (M12.3).
	proof string
	// totals are what the attempt's operations took, said the peer's replies by
	// position in the lease, both for the log.
	totals *timing.Totals
	said   map[int]string
	// bindFailed records a failed source bind during an mx pass, tried its
	// addresses, and reopens when the first paused exchanger opens again.
	bindFailed bool
	tried      int
	reopens    time.Time

	mu       sync.Mutex
	deadline time.Time // current lease deadline
	held     bool      // the queue refused the risk marker: held

	hk  []hookRcpt // outbound hook views; nil without registrations
	sel *selection // route selection of the lease (M3.4 WP-9a)
	lb  luaBudget  // the attempt's Lua budget (M4.4 WP-3)
	// ctx is the attempt's context for outbound.route, which runs
	// inside the route selection walk.
	ctx context.Context //nolint:containedctx // one attempt
	// end is when smtp.attempt stops the delivery before its terminator;
	// zero without a limit.
	end time.Time

	// waits holds, per position in the lease, when a recipient the
	// egress budget refused in the last session may have room (M3.4
	// WP-8); budgetDown marks a session the counters refused.
	waits      map[int]time.Time
	budgetDown bool
	// limits are the profile names limitsFor looked up, by map and domain.
	limits map[string]string
	// waitScope is the deciding limit scope per waiting position, and
	// scopes the scopes of the last reservation's claims (M4.5 WP-4b).
	waitScope map[int]string
	scopes    []string

	// content is the signed copy (M3.5 WP-7c2): read once, sent to
	// every exchanger tried; nil streams from the queue.
	fields     []byte // the signed header fields above content
	content    []byte
	signHeld   func()                                        // releases the signing budget; nil when none is held
	signShrink func(keep int64)                              // returns all but keep once the daemon answered
	signGrow   func(ctx context.Context, total int64) string // raises the reservation for a batch; a reason when it cannot
	authWarned bool                                          // authWarn has logged for this attempt
	revised    bool                                          // the copy leaves revised under the forwarder's reverse-path

	// stream is the copy with its delivery header fields (M4.1 WP-1):
	// read by the one transaction that sends content; nil without them.
	stream io.Reader
	// tlsFrom names the sources of the exchanger's TLS policy for
	// outbound.tls; nil at a fixed next hop.
	tlsFrom []any
	// edited is how much outbound.transmit grew the copy (M4.4 WP-3b).
	edited int64
}

// withHooks runs the outbound stages around the transaction: route over
// the leased recipients, transmit inside deliver once the transaction's
// envelope is final, delivery over the outcomes (MTA Hooks -03 §2.3).
func (a *run) withHooks(ctx context.Context) []queuewire.Result {
	// Route selection runs around the route stage: entries before the
	// first hook entry first, the rest with the scanners' choices
	// (M3.4 WP-9a).
	a.ctx = ctx

	if !a.applyOverride() {
		return a.all(queuewire.OutcomeDeferred, reasonOverride)
	}

	a.selectBefore()

	if len(a.g.hooks) == 0 {
		a.selectAfter()

		return a.bind(a.limited(ctx))
	}

	a.hk = a.hookState()
	a.sentAt = time.Now()
	a.hookData()

	all := make([]int, len(a.l.Recipients))
	for k := range all {
		all[k] = k
	}

	if a.l.Report != "" {
		// A generated report passes the dsn stage only, as a whole,
		// before each attempt (MTA Hooks -03 §§6.5, 6.7; M3.5 WP-7b).
		if _, waits := a.copyStage(); !waits {
			a.stageHooks(ctx, hooks.StageDSN, all)
		}

		a.selectAfter()

		return a.bind(a.hookResults(a.limited(ctx)))
	}

	a.stageHooks(ctx, hooks.StageRoute, all)
	a.selectAfter()

	results := a.limited(ctx)

	a.fromResults(results)
	a.stageHooks(ctx, hooks.StageDelivery, all)

	return a.bind(a.hookResults(results))
}

// renew extends the lease every queue.renew_interval; a failed renewal cancels
// the attempt, which then stops before the terminator.
func (a *run) renew(ctx context.Context, cancel context.CancelFunc) {
	t := time.NewTicker(cmp.Or(a.s.cfg.RenewInterval, renewDefault))
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		var r queuewire.Renewed

		m, err := a.ctrl.call(queuewire.OpRenew, queuewire.Renew{Token: a.l.Token}, time.Now().Add(resultReserve))
		if expectOp(m, err, queuewire.OpRenewed) != nil || ipc.DecodeBody(m, &r) != nil {
			cancel()

			return
		}

		a.mu.Lock()
		a.deadline = r.Deadline
		a.mu.Unlock()
	}
}

// archiveReserved reports a lease of visible recipients on an archive
// route: queued before the route became one, they wait for the operator
// instead of reaching the archive.
func (a *run) archiveReserved(route Route) bool {
	if !route.Archive || (len(a.l.Recipients) > 0 && a.l.Recipients[0].Hidden) {
		return false
	}

	a.s.cfg.Log.Warn("visible recipients wait: their route serves archive copies only", "queue_id", a.l.QueueID, "route", a.l.Route)

	return true
}

// envelope is the lease's envelope without recipients; false for a
// reverse-path the client cannot send.
func (a *run) envelope() (smtp.Envelope, bool) {
	// A lease of automatic copies leaves with the null reverse-path even
	// if the queue supplied a sender (defence in depth across role versions, blind-copy isolation).
	sender := a.l.From
	if a.hiddenLease() {
		sender = ""
	}

	from, ok := path(sender, true)

	return smtp.Envelope{From: from, Size: a.l.Length, EightBit: a.l.EightBit, SMTPUTF8: a.l.SMTPUTF8, UTF8Header: a.l.UTF8Header, RequireTLS: a.l.RequireTLS, Ret: a.l.Ret, EnvID: a.l.EnvID}, ok
}

// limited is deliver within smtp.attempt. After the terminator the limit no
// longer counts: the final reply has its own time.
func (a *run) limited(ctx context.Context) []queuewire.Result {
	if a.end.IsZero() {
		return a.deliver(ctx)
	}

	limited, cancel := context.WithDeadline(ctx, a.end)
	defer cancel()

	return a.deliver(limited)
}

// deliver runs the client transaction and maps its result.
func (a *run) deliver(ctx context.Context) []queuewire.Result {
	route, ok := a.g.routes[a.l.Route]
	if !ok {
		return a.all(queuewire.OutcomeDeferred, "route.unknown")
	}

	if a.archiveReserved(route) {
		return a.all(queuewire.OutcomeDeferred, reasonArchiveReserved)
	}

	env, ok := a.envelope()
	if !ok {
		return a.all(queuewire.OutcomeFailed, "client.address")
	}

	if !a.returnTo(&env) {
		return a.all(queuewire.OutcomeDeferred, "client.address")
	}

	results := make([]queuewire.Result, len(a.l.Recipients))
	// An srsmail route binds no recipient before it read the marker,
	// also when a hook defers every recipient first (viaSRSMail).
	a.srsPending = route.SRSMail.redirect()
	sendIdx := a.recipients(ctx, route, &env, results) // positions in a.l.Recipients that are sent

	if len(env.To) == 0 {
		return results
	}

	if a.luaDSNTransmit(ctx, route, env) {
		return luaDeferFill(results, sendIdx)
	}

	if res, done := a.viaForwarding(ctx, route, &env, sendIdx, results); done {
		return res
	}

	defer a.releaseSign()

	sendIdx, domain := a.reserveSign(ctx, &env, sendIdx, results)
	if len(sendIdx) == 0 {
		return results
	}

	data, sendIdx := a.fetch(ctx, &env, sendIdx, results, domain)
	if len(sendIdx) == 0 {
		return results
	}
	defer data.close()

	if route.MX {
		return a.viaMX(ctx, route, env, sendIdx, data, results)
	}

	route, reason := a.withPolicy(ctx, route, route.NextHop)
	if reason != "" {
		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reason)
	}

	var carry bool
	if env.RequireTLS, carry = requireTLSFor(route, a.l.RequireTLS); !carry {
		return failRequireTLS(results, sendIdx, reasonRequireTLSUnauthenticated)
	}

	if route.Relay != nil {
		return a.viaRelay(ctx, route, env, sendIdx, data, results)
	}

	return a.viaHop(ctx, route, env, sendIdx, data, results)
}

// viaHop sends the message to the route's one next hop.
func (a *run) viaHop(ctx context.Context, route Route, env smtp.Envelope, sendIdx []int, data *queueConn, results []queuewire.Result) []queuewire.Result {
	nw, addr := network(route.NextHop)

	if res, blocked := a.budgetBlocked(route, nw, netip.Addr{}, env, sendIdx); blocked {
		a.collect(ctx, res, route, sendIdx, results)

		return results
	}

	if a.luaConnect(ctx, route, hopEndpoint(route.NextHop)) {
		return luaDeferFill(results, sendIdx)
	}

	lk, err := a.connect(ctx, a.hopKey(route), func(ctx context.Context) (net.Conn, error) {
		return a.s.dialHop(context.WithValue(ctx, networksKey{}, route.Networks), route.Source, nw, addr)
	})
	if err != nil {
		if errors.Is(err, errOwnEndpoint) {
			a.s.cfg.Log.Error("the route leads back to this instance", "route", a.l.Route, "next_hop", route.NextHop)
		}

		if errors.Is(err, errOutsideNetworks) {
			a.s.cfg.Log.Error("the next hop is outside routing.allowed_networks", "route", a.l.Route, "next_hop", route.NextHop)
		}

		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, dialReason(ctx, err))
	}

	a.onLink(lk)

	res := a.transact(ctx, route, route.TLS, lk, hopHost(route.NextHop), env, sendIdx, data)
	a.proof = a.evidence(route, nil, lk.conn, route.TLS, res)

	if unsupported(res) {
		a.prove(sendIdx, results)

		return failRequireTLS(results, sendIdx, reasonRequireTLSUnsupported)
	}

	a.collect(ctx, res, route, sendIdx, results)

	return results
}

// fetch opens the content stream of the lease and signs the copy when
// reserveSign gave a domain. It returns the recipients still to send;
// none means every result is set and nothing is open.
func (a *run) fetch(ctx context.Context, env *smtp.Envelope, sendIdx []int, results []queuewire.Result, domain string) (*queueConn, []int) {
	data, err := a.s.dialQueue(ctx)
	if err != nil {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil, nil
	}

	if err := data.c.WriteMessage(queuewire.OpFetch, queuewire.Fetch{Token: a.l.Token}); err != nil || data.c.Flush() != nil {
		data.close()
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil, nil
	}

	sendIdx = a.capRecipients(a.g.routes[a.l.Route], env, sendIdx, results)

	if sendIdx = a.luaTransmit(ctx, a.g.routes[a.l.Route], data, env, sendIdx, results); len(sendIdx) == 0 {
		data.close()

		return nil, nil
	}

	if sendIdx = a.hookCopy(ctx, data, env, sendIdx, results); len(sendIdx) == 0 {
		data.close()

		return nil, nil
	}

	if sendIdx = a.signCopy(ctx, data, env, sendIdx, results, domain); len(sendIdx) == 0 {
		data.close()

		return nil, nil
	}

	if sendIdx = a.deliveryHeaders(ctx, a.g.routes[a.l.Route], data, env, sendIdx, results); len(sendIdx) == 0 {
		data.close()

		return nil, nil
	}

	return data, sendIdx
}

// transact runs one SMTP or LMTP transaction on lk, which it then keeps for
// another one or ends.
func (a *run) transact(ctx context.Context, route Route, ct *smtp.ClientTLS, lk *link, host string, env smtp.Envelope, sendIdx []int, data *queueConn) smtp.Result {
	conn := lk.conn

	// After the terminator the client ignores cancellation and waits for
	// the final replies. At the shutdown budget, the fixed end or a lost
	// lease the connection is closed instead: the outcome is then
	// uncertain and reported as such (D2).
	// smtp.attempt does not count here.
	stopPeer := context.AfterFunc(a.ctx, func() { _ = conn.Close() })
	defer func() {
		a.finish(route, lk, stopPeer())
	}()

	stopConn := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	defer stopConn()

	if lk.sess == nil {
		cc, stop := a.client(ctx, route, ct, conn, host)
		if stop {
			// No budget was asked for this session: an earlier exchanger's
			// waits do not apply to it.
			a.waits, a.waitScope, a.budgetDown = nil, nil, false

			return luaDeferAll(len(sendIdx))
		}

		lk.sess, lk.auth = cc.NewSession(conn), cc.Auth != nil
	}

	content := a.copyContent(data)

	return a.budgeted(route, conn, env, sendIdx, func(sub smtp.Envelope, subIdx []int) smtp.Result {
		sub.DSN, sub.XForward = a.dsn(subIdx), a.xforward(route)

		hooks := a.luaHooks(ctx, route, conn, host, sub, subIdx)
		hooks.Timed = func(command string, rp smtp.Reply, took time.Duration) {
			timing.Record(ctx, timing.Transport, took, luaProtocol(route), command, timing.ReplyClass(rp.Code))
		}
		hooks.Handshake = func(took time.Duration, err error) {
			timing.Record(ctx, timing.Handshake, took, "outbound", timing.Result(err))
		}
		hooks.BeforeFinalDot = func(accepted []int) error {
			return a.risk(subIdx, accepted)
		}

		res := lk.sess.Send(ctx, sub, content, hooks)
		a.s.cfg.Telemetry.session(a.l.Route, lk.auth, res)

		if lk.auth {
			a.authWarn(res)
		}

		if res.OriginUnsent {
			a.s.cfg.Log.Info("the next hop did not take the origin of the message", "queue_id", a.l.QueueID, "route", a.l.Route)
		}

		return res
	})
}

// client is the configuration of a new session; stop reports that
// outbound.tls deferred it.
func (a *run) client(ctx context.Context, route Route, ct *smtp.ClientTLS, conn net.Conn, host string) (smtp.ClientConfig, bool) {
	local := route.LocalName
	if local == "" {
		local = a.g.local
	}

	ct, stop := a.luaTLS(ctx, ct, conn, host)
	if stop {
		return smtp.ClientConfig{}, true
	}

	cc := smtp.ClientConfig{LocalName: local, LMTP: route.LMTP, TLS: ct, ToASCII: toASCII, Chunking: route.Chunking}
	a.g.setTimeouts(&cc)

	if !route.MX {
		// Credentials stay with their fixed next hop, never an exchanger.
		cc.Auth, cc.XClient = route.Auth, a.xclient(route)
	}

	if a.s.cfg.Client != nil {
		a.s.cfg.Client(&cc)
	}

	return cc, false
}

// authWarn tells the operator once per attempt that a route with a
// service login failed before MAIL: TLS, the login itself or a timeout
// there, also a refused greeting or EHLO without an error (review
// rev149b N2; ARCHITECTURE "Failure handling"). It names the route, the
// stage and the code, never the credentials or the peer's text.
func (a *run) authWarn(res smtp.Result) {
	if a.authWarned || len(res.Recipients) == 0 {
		return
	}

	rr := res.Recipients[0]
	if rr.Hooked || rr.Phase > smtp.PhaseAuth || rr.Outcome == smtp.OutcomeAccepted {
		return
	}

	stage := rr.Phase.String()
	if kind := smtp.TLSFailure(res.Err); kind != "" {
		stage = "tls." + kind
	}

	a.authWarned = true
	a.s.cfg.Log.Warn("outbound session failed before the service login completed", "queue_id", a.l.QueueID, "route", a.l.Route, "stage", stage, "code", rr.Reply.Code)
}

// returnTo gives a forwarded copy the reverse-path the queue chose, without
// the originator's DSN parameters: a success report it asked for comes from
// the queue (RFC 3461 §5.2.7.4). false means that the path cannot be read.
func (a *run) returnTo(env *smtp.Envelope) bool {
	if a.l.Return == "" {
		return true
	}

	env.Ret, env.EnvID, a.revised = "", "", true

	if a.l.Return == "<>" {
		return env.From.Null
	}

	p, ok := path(a.l.Return, false)
	env.From = p

	return ok
}

// dsn lists the DSN parameters the queue derived for the recipients
// sent, in order; the client passes them on only to a peer that offers
// DSN (RFC 3461 §5, M3.5 WP-1).
func (a *run) dsn(sendIdx []int) []smtp.RecipientDSN {
	out := make([]smtp.RecipientDSN, len(sendIdx))
	if a.revised {
		return out
	}

	for i, k := range sendIdx {
		r := a.l.Recipients[k]
		out[i] = smtp.RecipientDSN{Notify: r.Notify, ORCPT: r.ORCPT}
	}

	return out
}

// budgeted reserves the egress budget for the recipients (M3.4 WP-8),
// sends only those granted, records when the others may have room, and
// releases the commands known not to have been written: recipients a
// local check decided and those of a session that ended before MAIL. A
// session that failed at MAIL counts its RCPT commands, since with
// PIPELINING they may have gone out.
func (a *run) budgeted(route Route, conn net.Conn, env smtp.Envelope, sendIdx []int, send func(smtp.Envelope, []int) smtp.Result) smtp.Result {
	a.waits, a.waitScope, a.budgetDown, a.scopes = nil, nil, false, nil

	granted, waits, rsv, err := a.budget(route, conn, env.To)
	if err != nil {
		a.s.cfg.Log.Error("egress budget unavailable", "route", a.l.Route, "error", err)
		a.budgetDown = true

		return refusedAll(len(env.To), errBudgetUnavailable)
	}

	sub, subIdx := env, make([]int, 0, len(sendIdx))
	sub.To = nil

	for i, ok := range granted {
		if ok {
			sub.To, subIdx = append(sub.To, env.To[i]), append(subIdx, sendIdx[i])
			continue
		}

		if a.waits == nil {
			a.waits, a.waitScope = map[int]time.Time{}, map[int]string{}
		}

		a.waits[sendIdx[i]] = waits[i]

		if i < len(a.scopes) {
			a.waitScope[sendIdx[i]] = a.scopes[i]
		}
	}

	if len(sub.To) == 0 {
		return refusedAll(len(env.To), errBudgetWait)
	}

	res := send(sub, subIdx)
	full := refusedAll(len(env.To), res.Err)
	full.Terminated, full.TLS, full.DSN = res.Terminated, res.TLS, res.DSN

	var unsent []int

	j := 0

	for i, ok := range granted {
		if !ok {
			continue
		}

		rr := res.Recipients[j]
		full.Recipients[i] = rr
		j++

		// A content defect marks accepted recipients Local after their
		// RCPT went out: those count.
		if (rr.Local && rr.Phase <= smtp.PhaseRcpt) || rr.Phase < smtp.PhaseMail {
			unsent = append(unsent, i)
		}
	}

	if rsv != nil {
		if err := a.s.cfg.Budgets.Settle(rsv, unsent); err != nil {
			a.s.cfg.Log.Error("egress budget settlement failed", "route", a.l.Route, "error", err)
		}
	}

	return full
}

var errBudgetUnavailable = errors.New("deliver: egress counters unavailable")

// refusedAll is a result in which no recipient was sent: each is
// temporary, decided locally at RCPT.
func refusedAll(n int, err error) smtp.Result {
	res := smtp.Result{Recipients: make([]smtp.RecipientResult, n), Err: err}
	for i := range res.Recipients {
		res.Recipients[i] = smtp.RecipientResult{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt, Local: true}
	}

	return res
}

// collect maps the client's recipient results into the attempt's.
func (a *run) collect(ctx context.Context, res smtp.Result, route Route, sendIdx []int, results []queuewire.Result) {
	a.mu.Lock()
	held := a.held
	a.mu.Unlock()

	// Recipients left out by the peer's LIMITS are due again at once
	// only when the transaction made progress; otherwise they wait for
	// the queue's initial interval without a failure, so a peer that
	// advertises a small RCPTMAX and fails every transaction meets no
	// tight retry loop.
	progress := slices.ContainsFunc(res.Recipients, func(r smtp.RecipientResult) bool { return r.Outcome == smtp.OutcomeAccepted })

	for i, rr := range res.Recipients {
		a.noteReply(sendIdx[i], rr)
		kept := soften(rr, route.Temporary)
		results[sendIdx[i]] = mapResult(results[sendIdx[i]].Recipient, kept, route.FinalDelivery)
		// A next hop that offered DSN got the recipient's DSN parameters
		// (dsn): a NOTIFY=SUCCESS the queue owes is its to answer now
		// (RFC 3461 §5.2.2, §6.2.1; M3.5 WP-3).
		// A revised copy passed none on: the queue answers a SUCCESS
		// itself.
		results[sendIdx[i]].DSN = res.DSN && !a.revised

		if results[sendIdx[i]].Evidence = a.proof + replyFacts(rr, kept); !queuewire.ValidEvidence(results[sendIdx[i]].Evidence) {
			results[sendIdx[i]].Evidence = a.proof
		}

		if kind := smtp.TLSFailure(res.Err); kind != "" {
			results[sendIdx[i]].Reason = "tls." + kind
		}

		if rr.Limited && !progress {
			results[sendIdx[i]].NotBefore = time.Now()
		}

		stopReason(ctx, held, &results[sendIdx[i]])

		switch t, wait := a.waits[sendIdx[i]]; {
		case wait:
			// Waiting for budget is no attempt and no backoff; it is due
			// when the window has room (ARCHITECTURE "Waiting"). Counted
			// once per recipient and attempt, at its final result.
			results[sendIdx[i]] = queuewire.Result{Recipient: results[sendIdx[i]].Recipient, Outcome: queuewire.OutcomeDeferred, Reason: reasonBudgetWait, NotBefore: t}

			a.s.cfg.Telemetry.blocked(a.waitScope[sendIdx[i]], 1, time.Until(t))
		case a.budgetDown:
			results[sendIdx[i]] = queuewire.Result{Recipient: results[sendIdx[i]].Recipient, Outcome: queuewire.OutcomeDeferred, Reason: reasonBudgetUnavailable}

			a.s.cfg.Telemetry.blocked("unavailable", 1, 0)
		}
	}
}

// recipients puts the recipients to send into env and returns their
// positions; an invalid address fails, a recipient a scanner decided is
// left to hookResults, and the transmit stage sees the final envelope.
func (a *run) recipients(ctx context.Context, route Route, env *smtp.Envelope, results []queuewire.Result) []int {
	var sendIdx []int

	for k, r := range a.l.Recipients {
		results[k] = queuewire.Result{Recipient: r.Index}

		if a.hk != nil && !a.hk[k].sent() {
			continue // a scanner decided it at route (hookResults)
		}

		if res, ok := a.reroute(k); ok {
			results[k] = res

			continue
		}

		if r.Binding != "" && r.Binding != route.Binding {
			// The route now leaves with another source or EHLO name: the
			// recipient waits for its own (ARCHITECTURE "Required stable
			// mapping", M3.4 WP-6b).
			results[k].Outcome, results[k].Reason = queuewire.OutcomeDeferred, reasonBindingChanged

			continue
		}

		p, ok := path(r.Address, false)
		if !ok {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 553, "5.1.3", "client.address"

			continue
		}

		env.To = append(env.To, p)
		sendIdx = append(sendIdx, k)
	}

	if a.hk == nil || len(sendIdx) == 0 {
		return sendIdx
	}

	sendIdx = a.transmit(ctx, sendIdx)
	a.envTo(env, sendIdx)

	return sendIdx
}

// envTo sets the envelope's recipients to those of sendIdx, whose
// addresses recipients already checked.
func (a *run) envTo(env *smtp.Envelope, sendIdx []int) {
	env.To = env.To[:0]

	for _, k := range sendIdx {
		p, _ := path(a.l.Recipients[k].Address, false)
		env.To = append(env.To, p)
	}
}

var errLeaseShort = errors.New("deliver: lease too short for the terminator")

// risk records the handoff risk durably before the terminator and checks
// that enough lease remains to report afterwards.
func (a *run) risk(sendIdx, accepted []int) error {
	// The final replies need time before the fixed end;
	// without it no risk is recorded and the terminator is not sent.
	if time.Until(a.l.FixedEnd) < resultReserve+finalAllowance {
		return errLeaseShort
	}

	idx := make([]int, 0, len(accepted))
	for _, i := range accepted {
		idx = append(idx, a.l.Recipients[sendIdx[i]].Index)
	}

	m, err := a.ctrl.call(queuewire.OpRisk, queuewire.Risk{Token: a.l.Token, Recipients: idx}, time.Now().Add(resultReserve))
	if err := expectOp(m, err, queuewire.OpRiskOK); err != nil {
		var r refusal
		if errors.As(err, &r) && r.code == queuewire.CodeHeld {
			a.mu.Lock()
			a.held = true
			a.mu.Unlock()
		}

		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if time.Until(a.deadline) < resultReserve {
		return errLeaseShort
	}

	return nil
}

// soften applies smtp.temporary_replies: a permanent reply of the next
// hop that one expression matches over "phase code text" (the text as
// received, so with its enhanced code) is
// retried, with its codes in the temporary class (RFC 5321 §4.2.1,
// RFC 3463 §3.1). A local refusal is never softened.
func soften(rr smtp.RecipientResult, exprs []*regexp.Regexp) smtp.RecipientResult {
	if len(exprs) == 0 || rr.Outcome != smtp.OutcomePermanent || rr.Local || rr.Reply.Code/100 != 5 {
		return rr
	}

	// The lines are as received, an enhanced code prefix included.
	line := rr.Phase.String() + " " + strconv.Itoa(rr.Reply.Code) + " " + strings.Join(rr.Reply.Lines, " ")

	if !slices.ContainsFunc(exprs, func(re *regexp.Regexp) bool { return re.MatchString(line) }) {
		return rr
	}

	rr.Outcome = smtp.OutcomeTemporary
	rr.Reply.Code -= 100

	if !rr.Reply.Enhanced.IsZero() {
		rr.Reply.Enhanced.Class = 4
	}

	return rr
}

// mapResult turns a client result into a report entry. A positive reply
// on a route marked smtp.final_delivery is delivered, else relayed: LMTP
// alone proves no final delivery (ARCHITECTURE "smtp.final_delivery").
func mapResult(index int, rr smtp.RecipientResult, final bool) queuewire.Result {
	out := queuewire.Result{Recipient: index, Code: rr.Reply.Code}
	if !rr.Reply.Enhanced.IsZero() {
		out.Enhanced = rr.Reply.Enhanced.String()
	}

	out.Reason = "smtp." + rr.Phase.String()

	switch {
	case rr.Limited:
		// Left out by the peer's LIMITS: not sent, due again at once
		// (RFC 9422, M3.6 WP-3a).
		out.Reason = reasonLimited
	case rr.Hooked:
		// An outbound Lua plan deferred it (M4.4 WP-3).
		out.Reason = reasonLuaDeferred
	case rr.Local && rr.Phase != smtp.PhaseAuth:
		// A local refusal of the service login keeps smtp.auth.
		out.Reason = localReason(rr.Reply)
	}

	// A code of another class than the reply says nothing (RFC 3463 §3.1): it stays
	// in the evidence only.
	if e := rr.Reply.Enhanced; !e.IsZero() && rr.Reply.Code/100 != e.Class {
		out.Enhanced = ""
	}

	switch rr.Outcome {
	case smtp.OutcomeAccepted:
		out.Outcome = queuewire.OutcomeRelayed
		if final {
			out.Outcome = queuewire.OutcomeDelivered
		}
	case smtp.OutcomePermanent:
		out.Outcome = queuewire.OutcomeFailed
	case smtp.OutcomeUncertain:
		out.Outcome = queuewire.OutcomeUncertain
	default:
		out.Outcome = queuewire.OutcomeDeferred
	}

	return out
}

// localReason is the catalog key (docs/status.md) of a refusal the client decided
// itself.
func localReason(rp smtp.Reply) string {
	if k := localReasons[rp.Enhanced]; k != "" {
		return k
	}

	return "client.local"
}

var localReasons = map[smtp.EnhancedCode]string{
	{Class: 5, Subject: 3, Detail: 4}: "client.too_large", {Class: 5, Subject: 6, Detail: 0}: "client.content", {Class: 5, Subject: 6, Detail: 3}: "client.eight_bit",
	{Class: 5, Subject: 6, Detail: 7}: "client.utf8_address", {Class: 5, Subject: 6, Detail: 9}: "client.utf8_header", {Class: 5, Subject: 1, Detail: 3}: "client.address",
}

// replyFacts are what the stored reply no longer says: a code smtp.temporary_replies
// changed, and enhanced codes that contradict the reply or each other.
func replyFacts(received, stored smtp.RecipientResult) string {
	var out string

	if received.Reply.Code != stored.Reply.Code {
		out = " observed=" + strconv.Itoa(received.Reply.Code)
		if e := received.Reply.Enhanced; !e.IsZero() {
			out += "/" + e.String()
		}
	}

	if received.Reply.EnhancedMismatch {
		out += " enhanced=mismatch"
	}

	return out
}

// onLink notes the connection for the attempt's log.
func (a *run) onLink(lk *link) {
	a.link, a.linkUse = lk.id, "new"
	if lk.sess != nil {
		a.linkUse = "reused"
	}
}

// all gives every recipient of the lease the same outcome.
func (a *run) all(outcome, reason string) []queuewire.Result {
	out := make([]queuewire.Result, len(a.l.Recipients))
	for k, r := range a.l.Recipients {
		out[k] = queuewire.Result{Recipient: r.Index, Outcome: outcome, Reason: reason}
	}

	return out
}

// fill sets the outcome of the recipients that were to be sent.
func (a *run) fill(results []queuewire.Result, idx []int, outcome, reason string) []queuewire.Result {
	for _, k := range idx {
		results[k].Outcome, results[k].Reason = outcome, reason
	}

	return results
}

// dialReason tells an endpoint failure from a failure that says nothing
// about the endpoint: a cancelled attempt or a name that did not resolve
// (ARCHITECTURE "Target outage control": no DNS outage as a dead host).
func dialReason(ctx context.Context, err error) string {
	var dns *net.DNSError

	var bind *bindError

	switch {
	case ctx.Err() != nil:
		return queuewire.ReasonCancelled
	case errors.As(err, &bind):
		return reasonBind
	case errors.Is(err, errOwnEndpoint):
		return reasonOwnEndpoint
	case errors.Is(err, errOutsideNetworks):
		return reasonOutsideNetworks
	case errors.Is(err, errFamilyDisabled):
		return reasonFamilyNoTarget
	case errors.As(err, &dns):
		return queuewire.ReasonResolve
	default:
		return queuewire.ReasonConnect
	}
}

// stopReason names a deferral the sender caused, so that the queue does
// not count it against the endpoint: a hold stopped the attempt before the
// terminator, or the attempt ended while the peer's greeting or EHLO was
// pending and its connection was closed.
func stopReason(ctx context.Context, held bool, r *queuewire.Result) {
	if r.Outcome != queuewire.OutcomeDeferred {
		return
	}

	switch {
	case held:
		r.Reason = queuewire.ReasonHeld
	case ctx.Err() != nil && (r.Reason == queuewire.ReasonGreeting || r.Reason == queuewire.ReasonHello || queuewire.TLSHandshakeReason(r.Reason)):
		r.Reason = queuewire.ReasonCancelled
	}
}

// discarded reports the recipients sent on a discard route delivered
// (M5.3), like Postfix discard: the message goes nowhere.
func discarded(sendIdx []int, results []queuewire.Result) []queuewire.Result {
	for _, k := range sendIdx {
		results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeDelivered, 250, "2.0.0", reasonDiscarded
	}

	return results
}

// viaForwarding settles what the forwarding overlay owns (M6.1): a
// redirect whose relay host lost its srsmail route waits, an srsmail
// route sends its own way, and a discard route sends nothing. done
// reports that nothing else runs.
func (a *run) viaForwarding(ctx context.Context, route Route, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) ([]queuewire.Result, bool) {
	if a.redirectRouteLost(route, sendIdx, results) {
		return results, true
	}

	if route.SRSMail != nil {
		return a.viaSRSMail(ctx, route, env, sendIdx, results), true
	}

	// A discard route (M5.3) sends nothing either.
	if route.Discard {
		return discarded(sendIdx, results), true
	}

	return nil, false
}

// redirectRouteLost holds a redirect still on the relay host it was
// admitted for when that is no srsmail route in redirect mode any more:
// it would leave without SRS (M6.1). RedirectRoute is set only for a
// redirect input (cleanup).
func (a *run) redirectRouteLost(route Route, sendIdx []int, results []queuewire.Result) bool {
	// Likewise an alias forward published on a redirect route, and a
	// bounce published on a return route, whose SRS address would leave
	// as is.
	// The queue may also say so itself, from its own view.
	redirect := a.l.Route == a.l.RedirectRoute || a.l.SRSMode == "redirect"
	if a.l.Unadmitted || (redirect && !route.SRSMail.redirect()) || (a.l.SRSMode == "return" && (route.SRSMail == nil || !route.SRSMail.Return)) {
		a.holdForwarding(sendIdx, results)

		return true
	}

	return false
}

// holdForwarding defers the recipients of a forwarding route that lost
// its srsmail mode since publication.
func (a *run) holdForwarding(sendIdx []int, results []queuewire.Result) {
	a.s.cfg.Log.Warn("forwarding route lost its srsmail mode since admission", "queue_id", a.l.QueueID, "route", a.l.Route)

	for _, k := range sendIdx {
		results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeDeferred, 451, "4.3.5", reasonSRSRouteChanged
	}
}
