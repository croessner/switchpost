package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/timing"
)

// deliver serves one request from a deliver worker.
func (s *Service) deliver(c *ipc.Conn, m ipc.Message) error {
	switch m.Op {
	case queuewire.OpReserve:
		var req queuewire.Reserve
		if len(m.Body) > 0 {
			if err := ipc.DecodeBody(m, &req); err != nil {
				return s.reply(c, "", nil, err)
			}
		}

		l, ok, err := s.reserve()
		if req.Paused {
			l.Paused = s.out.pausedRoutes(s.cfg.Clock.Now())
		}

		if err == nil && !ok {
			return c.WriteMessage(queuewire.OpIdle, queuewire.Idle{RetryAfter: s.cfg.IdleRetry})
		}

		return s.reply(c, queuewire.OpLease, l, err)
	case queuewire.OpFetch:
		var req queuewire.Fetch
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		return s.fetch(c, queue.Token(req.Token))
	case queuewire.OpRenew:
		var req queuewire.Renew
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		ctx, cancel := s.decide()
		defer cancel()

		d, err := s.cfg.Store.Renew(ctx, queue.Token(req.Token))

		return s.reply(c, queuewire.OpRenewed, queuewire.Renewed{Deadline: d}, err)
	case queuewire.OpRisk:
		var req queuewire.Risk
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		ctx, cancel := s.decide()
		defer cancel()

		return s.reply(c, queuewire.OpRiskOK, nil, s.cfg.Store.MarkRisk(ctx, queue.Token(req.Token), req.Recipients))
	case queuewire.OpReport:
		return s.report(c, m)
	default:
		return s.reply(c, "", nil, ipc.ErrMalformed)
	}
}

// report stores a worker's results and tells the role about them.
func (s *Service) report(c *ipc.Conn, m ipc.Message) error {
	var req queuewire.Report
	if err := ipc.DecodeBody(m, &req); err != nil {
		return s.reply(c, "", nil, err)
	}

	ctx, cancel := s.decide()
	defer cancel()

	var out queuewire.Reported

	res, err := results(req.Results)
	if err == nil {
		info, known, ierr := s.cfg.Store.LeaseInfo(ctx, queue.Token(req.Token))

		// The store gets the effective outcome; the outage table and
		// the log see what the peer answered (M3.5 WP-6b).
		stored, soft := s.soften(res)

		var job queue.Job

		if known && ierr == nil && s.advised(stored) {
			// Read before the report: the advice sees the attempt's own
			// counts. Without the job it is left out.
			if j, ok, jerr := s.cfg.Store.Job(ctx, info.QID); ok && jerr == nil {
				job = j
				stored = s.spaced(ctx, job, info.Route, stored, soft)
			}
		}

		// What scanners keep is lost rather than the outcome of the attempt.
		if req.HookData != "" {
			if kerr := s.cfg.Store.KeepHookData(ctx, queue.Token(req.Token), req.HookData); kerr != nil && s.cfg.OnHookData != nil {
				s.cfg.OnHookData(string(info.QID), kerr)
			}
		}

		if err = measured(ctx, "report", func(ctx context.Context) error { return s.cfg.Store.Report(ctx, queue.Token(req.Token), stored) }); err == nil && known && ierr == nil {
			s.judge(info.Route, req, res)
			s.reported(ctx, info, res, soft)
			out.Brakes = s.brakes(ctx, job, info.Route, res)
		}
	}

	return s.reply(c, queuewire.OpReported, out, err)
}

// judge tells the outage control what a report says of the route's next hop:
// nothing where a scanner chose another.
func (s *Service) judge(route string, req queuewire.Report, res []queue.Result) {
	if req.Detached {
		s.out.lost(route, queue.Token(req.Token))

		return
	}

	s.out.report(route, queue.Token(req.Token), res, s.cfg.Clock.Now())
}

// soften stores a permanent failure as a deferral under soft bounce: the
// recipient is retried with the peer's reply as its last reply, so the
// lifetime or the attempt cap ends it with that reply as the diagnostic
// (ARCHITECTURE "SMTP reject footers and soft bounce", docs/status.md
// "Outbound soft bounce"). A success, a discard and a possible handoff
// stay as they are. The result slice of the worker is not changed.
func (s *Service) soften(res []queue.Result) ([]queue.Result, []bool) {
	if !s.live().SoftBounce || !slices.ContainsFunc(res, func(r queue.Result) bool { return r.Outcome == queue.OutcomeFailed }) {
		return res, nil
	}

	out, soft := slices.Clone(res), make([]bool, len(res))

	for i := range out {
		if out[i].Outcome == queue.OutcomeFailed {
			out[i].Outcome, soft[i] = queue.OutcomeDeferred, true
		}
	}

	return out, soft
}

func results(in []queuewire.Result) ([]queue.Result, error) {
	out := make([]queue.Result, len(in))

	for i, r := range in {
		switch r.Outcome {
		case queuewire.OutcomeDelivered, queuewire.OutcomeRelayed, queuewire.OutcomeDeferred,
			queuewire.OutcomeFailed, queuewire.OutcomeUncertain, queuewire.OutcomeDiscarded:
		default:
			return nil, ipc.ErrMalformed
		}

		if (!r.NotBefore.IsZero() || !r.DelayAt.IsZero()) && r.Outcome != queuewire.OutcomeDeferred {
			return nil, ipc.ErrMalformed
		}

		// A route binds a recipient; a change of route is a deferral
		// (M3.4 WP-9a).
		if !field(r.Route, queuewire.MaxRoute, true) || (r.Reason == queue.ReasonRouteSelected && (r.Route == "" || r.Outcome != queuewire.OutcomeDeferred)) {
			return nil, ipc.ErrMalformed
		}

		if _, ok := queuewire.DecodeRouteOverride(r.Override); !ok || r.Override != "" && r.Route == "" || !diagnostics(r) {
			return nil, ipc.ErrMalformed
		}

		out[i] = queue.Result{Recipient: r.Recipient, Outcome: queue.Outcome(r.Outcome), Code: r.Code, Enhanced: r.Enhanced, Reason: r.Reason, Evidence: r.Evidence, NotBefore: r.NotBefore, DelayAt: r.DelayAt, Route: r.Route, Override: r.Override, DSN: r.DSN}
	}

	return out, nil
}

// diagnostics reports reply codes, catalog keys and evidence, never peer
// text.
func diagnostics(r queuewire.Result) bool {
	return (r.Code == 0 || r.Code >= 200 && r.Code <= 599) && enhanced(r.Enhanced) && reasonKey(r.Reason) && queuewire.ValidEvidence(r.Evidence)
}

// enhanced accepts an empty value or class.subject.detail (RFC 3463).
func enhanced(v string) bool {
	if v == "" {
		return true
	}

	parts := strings.Split(v, ".")
	if len(parts) != 3 || (parts[0] != "2" && parts[0] != "4" && parts[0] != "5") {
		return false
	}

	for _, p := range parts[1:] {
		if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}

	return true
}

// reasonKey accepts a catalog key: at most 64 of [a-z0-9_.].
func reasonKey(v string) bool {
	return len(v) <= 64 && strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789_.") == ""
}

// fetch streams the content of a lease's message. The queue verifies
// length and checksum while it reads; on a mismatch it sends an error
// instead of the end frame, so the worker never completes a corrupted
// message.
func (s *Service) fetch(c *ipc.Conn, token queue.Token) error {
	ctx, cancel := s.decide()
	defer cancel()

	rc, length, sum, err := s.cfg.Store.OpenContent(ctx, token)
	if err != nil {
		return s.reply(c, "", nil, err)
	}
	defer rc.Close()

	h := sha256.New()
	buf := make([]byte, ipc.MaxContent)

	var n int64

	for {
		k, rerr := rc.Read(buf)
		if k > 0 {
			n += int64(k)
			_, _ = h.Write(buf[:k])

			s.progress(c)

			if err := c.WriteContent(buf[:k]); err != nil {
				return err
			}
		}

		if errors.Is(rerr, io.EOF) {
			break
		}

		// Blocks are missing: the lease is stale, which Hold finds out, or the
		// store lost them.
		if errors.Is(rerr, io.ErrUnexpectedEOF) {
			break
		}

		if rerr != nil {
			return c.WriteMessage(queuewire.OpError, queuewire.Error{Code: queuewire.CodeInternal})
		}
	}

	if n != length || hex.EncodeToString(h.Sum(nil)) != sum {
		// Retrying cannot repair the stored content: hold the job and
		// tell the operator (queue ID only, never content).
		qid, err := s.cfg.Store.Hold(ctx, token)

		switch {
		case errors.Is(err, queue.ErrStaleToken):
			return s.reply(c, "", nil, err)
		case errors.Is(err, queue.ErrFailed):
			s.failed(err)
		}

		s.cfg.OnError("integrity", fmt.Errorf("queue %s: stored content fails its checksum; job held", qid))

		return c.WriteMessage(queuewire.OpError, queuewire.Error{Code: queuewire.CodeIntegrity})
	}

	return c.WriteMessage(queuewire.OpEnd, queuewire.End{Length: n, SHA256: sum})
}

// reserve leases one bundle of due work within the limits. New work and
// retries alternate 3:1 by the durable cursor; when the preferred class
// has nothing that fits, the other class is used.
//
// Another manager of the queue that leases meanwhile makes the limits' count
// stale: the turn starts again.
func (s *Service) reserve() (queuewire.Lease, bool, error) {
	s.pick.Lock()
	defer s.pick.Unlock()

	for range raceTries {
		l, ok, err := s.reserveOnce()
		if !errors.Is(err, queue.ErrRaced) {
			return l, ok, err
		}
	}

	// Others are busy leasing; this worker asks again after its idle delay.
	return queuewire.Lease{}, false, nil
}

// raceTries bounds the turns one request starts over.
const raceTries = 8

func (s *Service) reserveOnce() (queuewire.Lease, bool, error) {
	if s.draining.Load() {
		return queuewire.Lease{}, false, nil
	}

	st := s.cfg.Store

	// One turn follows one configuration, whatever a reload does meanwhile.
	live := s.live()
	lim := live.Limits

	ctx, cancel := s.decide()
	defer cancel()

	// Read before the leases, so that one granted in between only starts the
	// turn again.
	cursor, err := st.Cursor(ctx)
	if err != nil {
		return queuewire.Lease{}, false, err
	}

	active, err := st.Active(ctx)
	if err != nil {
		return queuewire.Lease{}, false, err
	}

	s.granted.keep(active)

	if lim.MaxActive > 0 && len(active) >= lim.MaxActive {
		return queuewire.Lease{}, false, nil
	}

	perRoute, perDomain := inUse(active)
	fullClass := s.fullClasses(active)

	if err := s.reclaimProbes(ctx); err != nil {
		return queuewire.Lease{}, false, err
	}

	now := s.cfg.Clock.Now()

	// The cursor's class goes first; the other class runs when the first
	// has nothing executable, so neither starves (ARCHITECTURE §5).
	wantRetry := retryTurn(cursor)

	for _, retry := range []bool{wantRetry, !wantRetry} {
		keep := func(c *queue.Candidate) bool {
			// A paused endpoint is skipped here, before Lease, so it costs
			// no attempt and no cursor step.
			c.Judged, c.Spacing = cursor+1, lim.Interval[c.Route]

			if c.Retry != retry || lim.full(c, perRoute, fullClass) || !s.out.allow(c.Route, now) || now.Before(s.startAfter(c.Route, lim.Interval[c.Route])) {
				return false
			}

			s.sameBinding(c, live.Routes.Bindings[c.Route])
			withinDomains(c, perDomain, lim.PerDomain)

			if live.Routes.OneDomain[c.Route] {
				firstDomain(c)
			}

			return true
		}

		if l, ok, err := s.leaseFirst(ctx, live, keep, now); ok || err != nil {
			return l, ok, err
		}
	}

	return queuewire.Lease{}, false, nil
}

// startAfter is when route may start again: interval after its last start, and not
// while another manager has just taken its turn. Before the first lease the last start
// is not known, so the process's counts as one.
func (s *Service) startAfter(route string, interval time.Duration) time.Time {
	next := s.passed[route]
	if interval <= 0 {
		return next
	}

	last, ok := s.started[route]
	if !ok {
		last = s.born
	}

	if t := last.Add(interval); t.After(next) {
		return t
	}

	return next
}

// leaseFirst leases the first selected candidate that is still due.
func (s *Service) leaseFirst(ctx context.Context, live *Live, keep func(*queue.Candidate) bool, now time.Time) (queuewire.Lease, bool, error) {
	st := s.cfg.Store

	cands, err := st.Select(ctx, leaseTries, keep)
	if err != nil {
		return queuewire.Lease{}, false, err
	}

	for _, c := range cands {
		c.Binding = live.Routes.Bindings[c.Route]

		// The lease must fit one control frame; recipients beyond the
		// budget stay due for a later lease.
		j, ok, err := st.Job(ctx, c.QID)
		if err != nil {
			return queuewire.Lease{}, false, err
		}

		if !ok {
			continue
		}

		// Deliver defers such a lease before any handoff, told so
		// explicitly; binding the current identity would strand it once
		// the setting returns.
		unadmitted := !live.Routes.admitted(j.Env, c.Route)
		if unadmitted {
			c.Binding = ""
		}

		sameOverride(j, &c)
		fitFrame(j, &c)

		sign := s.signed(j, c)
		if sign || live.Routes.OneRecipient[c.Route] {
			capRecipients(&c, 1)
		} else if n := live.Routes.RecipientCaps[c.Route]; n > 0 {
			capRecipients(&c, n)
		}

		rev := s.revision(live, j, &c)
		back := s.aliasReturn(live, j, &c)

		l, err := st.Lease(ctx, c)

		switch {
		case errors.Is(err, queue.ErrPaced):
			// Another manager took the route's turn: look past it for a while.
			s.passed[c.Route] = now.Add(min(c.Spacing, time.Second))

			continue
		case errors.Is(err, queue.ErrNotDue):
			continue
		}

		if err != nil {
			return queuewire.Lease{}, false, err
		}

		s.granted.add(l.Attempt)
		s.out.granted(c.Route, queue.Token(l.Token), now)

		// From the grant on: selecting and leasing took time as well. Noted without
		// an interval too, since a reload may set one.
		s.started[c.Route] = s.cfg.Clock.Now()

		// Read again: the lease changed attempts and bindings.
		if j, _, err = st.Job(ctx, c.QID); err != nil {
			return queuewire.Lease{}, false, err
		}

		w := wireLease(j, c, l)
		w.Unadmitted = unadmitted

		s.traceLease(ctx, &w, j, l)
		w.Sign, w.Revise, w.Return = sign, rev, back
		s.history(ctx, j, &w)

		return w, true, nil
	}

	return queuewire.Lease{}, false, nil
}

// measured times a durable step of the store.
func measured(ctx context.Context, name string, f func(context.Context) error) error {
	ctx, op := timing.Start(ctx, timing.Store, name)
	err := f(ctx)

	switch {
	case err == nil:
		op.End("ok")
	case errors.Is(err, queue.ErrUnavailable), errors.Is(err, queue.ErrFailed), errors.Is(err, context.DeadlineExceeded):
		op.End("failed")
	default:
		op.End("refused")
	}

	return err
}

// traceLease numbers the attempt and names a sampled job's trace and the attempts its recipients
// had before (M7.1). Without the history the attempt links to the
// acceptance only.
func (s *Service) traceLease(ctx context.Context, w *queuewire.Lease, j queue.Job, l queue.Lease) {
	w.Attempt = l.Attempt

	if j.Env.Trace == "" || len(l.Rcpts) == 0 {
		return
	}

	w.Trace = j.Env.Trace

	if !slices.ContainsFunc(l.Rcpts, func(i int) bool { return i < len(j.Rcpts) && j.Rcpts[i].Attempts > 1 }) {
		return
	}

	w.Prior = s.lastAttempts(ctx, queue.QueueID(j.QID), l.Rcpts, l.Attempt)
}

// lastAttempts are the numbers of the recipients' last recorded attempts
// before number before (zero: any), sorted; none when the history cannot be
// read.
func (s *Service) lastAttempts(ctx context.Context, qid queue.QueueID, rcpts []int, before int64) []int64 {
	first, last := slices.Min(rcpts), slices.Max(rcpts)

	events, err := s.cfg.Store.Events(ctx, qid, first, last-first+1)
	if err != nil {
		return nil
	}

	wanted := make(map[int]bool, len(rcpts))
	for _, i := range rcpts {
		wanted[i] = true
	}

	// Events come in recorded order: the last one with an attempt stands.
	prior := map[int]int64{}

	for _, e := range events {
		if e.Attempt > 0 && (before == 0 || e.Attempt < before) && wanted[e.Recipient] {
			prior[e.Recipient] = e.Attempt
		}
	}

	return slices.Compact(slices.Sorted(maps.Values(prior)))
}

// signed reports a lease deliver signs: mail an authenticated account
// submitted, never a generated report or alert and never automatic
// copies, which leave with the null reverse-path (M3.5 WP-7c2). A message
// submitted with the null reverse-path has no signing domain but its
// author's, for which only the configured accounts are trusted (M12.5).
func (s *Service) signed(j queue.Job, c queue.Candidate) bool {
	return s.cfg.SignSubmitted && j.Env.Account != "" && j.Env.Report == nil && !c.Hidden &&
		(j.Env.From != "" || slices.Contains(s.cfg.SignNullSender, j.Env.Account))
}

// capRecipients keeps the candidate's first n recipients; the others
// stay due for later leases. A route's smtp.max_recipients sets n (M5);
// a signed copy and per-recipient delivery headers set 1. Each signed copy names only its own recipient
// in rt=, because the envelope cannot prove which recipients are blind
// (draft-ietf-dkim-dkim2-spec-11 §10.6; dkim2d signs one recipient per
// copy for the same reason).
func capRecipients(c *queue.Candidate, n int) {
	if len(c.Rcpts) > n {
		c.Limit(n)
	}
}

// inUse counts the active leases per route and per recipient domain.
func inUse(active []queue.ActiveLease) (perRoute, perDomain map[string]int) {
	perRoute, perDomain = map[string]int{}, map[string]int{}

	for _, a := range active {
		perRoute[a.Route]++

		for _, d := range a.Domains {
			perDomain[d]++
		}
	}

	return perRoute, perDomain
}

// full reports a candidate whose route or delivery class has no room.
func (l Limits) full(c *queue.Candidate, perRoute map[string]int, class map[string]bool) bool {
	n := l.routeLimit(c.Route)

	return n > 0 && perRoute[c.Route] >= n || class[c.Class]
}

// fullClasses names the delivery classes whose configured bound of
// parallel deliveries is reached (M7.1). A class without a bound, also one
// no longer configured, is never full.
func (s *Service) fullClasses(active []queue.ActiveLease) map[string]bool {
	limits := s.live().Classes
	if len(limits) == 0 {
		return nil
	}

	used, full := map[string]int{}, map[string]bool{}

	for _, a := range active {
		used[a.Class]++
	}

	for name, n := range limits {
		full[name] = used[name] >= n
	}

	return full
}

// leaseTries bounds the candidates one reservation tries to lease; the
// selection itself considers all due work.
const leaseTries = 8

// retryTurn reports whether the cursor's position takes a retry:
// positions 0-2 of every four assignments take new work, position 3 a
// retry (ARCHITECTURE §5 "Delivery slots").
func retryTurn(cursor int64) bool {
	return cursor%int64(queue.NewDeliveryWeight+queue.RetryDeliveryWeight) >= int64(queue.NewDeliveryWeight)
}

// withinDomains keeps the recipients whose domain has room; a lease counts
// once per distinct domain.
func withinDomains(c *queue.Candidate, perDomain map[string]int, limit int) {
	if limit <= 0 {
		return
	}

	c.Keep(func(k int) bool { return perDomain[queue.Domain(c.Addrs[k])] < limit })
}

// sameBinding drops the recipients bound to another egress identity
// than their route has now: they wait without a lease, an attempt or a
// cursor step (ARCHITECTURE "Required stable mapping"). Each such job is logged once per process.
func (s *Service) sameBinding(c *queue.Candidate, want string) {
	c.Keep(func(k int) bool {
		if k >= len(c.Bound) || c.Bound[k] == "" || c.Bound[k] == want {
			return true
		}

		if s.firstBindWait(string(c.QID)+"/"+c.Route) && s.cfg.OnBindingWait != nil {
			s.cfg.OnBindingWait(string(c.QID), c.Route, c.Bound[k], want)
		}

		return false
	})
}

// maxBindWarned bounds the remembered binding waits.
const maxBindWarned = 10000

// firstBindWait reports whether key has not been reported yet.
func (s *Service) firstBindWait(key string) bool {
	s.bindMu.Lock()
	defer s.bindMu.Unlock()

	if s.bindWarned[key] {
		return false
	}

	if s.bindWarned == nil || len(s.bindWarned) >= maxBindWarned {
		s.bindWarned = map[string]bool{}
	}

	s.bindWarned[key] = true

	return true
}

// firstDomain keeps the recipients of the candidate's first domain; the
// others stay due for a later lease.
func firstDomain(c *queue.Candidate) {
	if len(c.Rcpts) == 0 {
		return
	}

	d := queue.Domain(c.Addrs[0])

	c.Keep(func(k int) bool { return queue.Domain(c.Addrs[k]) == d })
}

// historyRoom is for the names and the time of one entry, whose evidence is plain
// text, and for the frame around the lease.
const historyRoom = 128

// history adds the last attempt of the lease's recipients, for outbound hooks.
// Only a retry has one; without it, or without room for it in the frame, the
// lease goes on.
func (s *Service) history(ctx context.Context, j queue.Job, w *queuewire.Lease) {
	b, err := json.Marshal(w)
	if err != nil {
		return
	}

	room := ipc.MaxControl - len(b) - historyRoom

	for k := range w.Recipients {
		r := &w.Recipients[k]
		if j.Rcpts[r.Index].Attempts <= 1 {
			continue
		}

		ev, err := s.cfg.Store.Events(ctx, queue.QueueID(j.QID), r.Index, 1)
		if err != nil {
			return
		}

		for _, e := range slices.Backward(ev) {
			if e.Recipient != r.Index || e.Evidence == "" {
				continue
			}

			if room -= len(e.Evidence) + historyRoom; room >= 0 {
				r.LastAt, r.Last = e.At, e.Evidence
			}

			break
		}
	}
}

// sameOverride keeps the recipients bound to the same properties as the first:
// different ones never share a transaction (draft-03 §6.6). The others stay due
// for a later lease.
func sameOverride(j queue.Job, c *queue.Candidate) {
	if len(c.Rcpts) == 0 {
		return
	}

	want := j.Rcpts[c.Rcpts[0]].Override
	n := 0

	for k, i := range c.Rcpts {
		if j.Rcpts[i].Override != want {
			continue
		}

		c.Rcpts[n], c.Addrs[n] = i, c.Addrs[k]
		if k < len(c.Selected) {
			c.Selected[n] = c.Selected[k]
		}

		if k < len(c.Bound) {
			c.Bound[n] = c.Bound[k]
		}

		n++
	}

	c.Rcpts, c.Addrs = c.Rcpts[:n], c.Addrs[:n]
	c.Selected, c.Bound = c.Selected[:min(n, len(c.Selected))], c.Bound[:min(n, len(c.Bound))]
}

func wireLease(j queue.Job, c queue.Candidate, l queue.Lease) queuewire.Lease {
	w := queuewire.Lease{
		Token: l.Token, QueueID: string(c.QID), Route: c.Route, Deadline: l.Deadline, FixedEnd: l.FixedEnd,
		From: j.Env.From, EightBit: j.Env.EightBit, SMTPUTF8: j.Env.SMTPUTF8, UTF8Header: j.Env.UTF8Header, RequireTLS: j.Env.RequireTLS, TLSOptional: j.Env.TLSOptional, RedirectInput: j.Env.RedirectInput, RedirectMarker: j.Env.RedirectMarker, RedirectRoute: j.Env.RedirectRoute, SRSMode: srsMode(j.Env, c.Route), Prepared: j.Env.Prepared, DKIM2: j.Env.DKIM2, Provenance: j.Env.Provenance, Accepted: j.AcceptedAt, HookData: j.Env.HookData, Ret: j.Env.Ret, EnvID: j.Env.EnvID, Length: j.Len, SHA256: j.Sum,
	}

	// An administrative alert is no DSN: it passes the ordinary
	// outbound stages, and no dsn grant can suppress it (ARCHITECTURE "Double bounce").
	if j.Env.Report != nil && !j.Env.Report.Alert {
		w.Report, w.ReportKind, w.ReportReturn = string(j.Env.Report.QueueID), reportKindName(j.Env.Report), j.Env.Report.Return
	}

	if len(c.Rcpts) > 0 && c.Rcpts[0] < len(j.Rcpts) {
		w.Override = j.Rcpts[c.Rcpts[0]].Override
	}

	// Outbound MAIL FROM is the canonical sender; reports still go to From.
	if j.Env.Sender != "" {
		w.From, w.ReceivedFrom = j.Env.Sender, j.Env.From
	}

	// A lease of automatic copies (never mixed with visible recipients)
	// leaves with the null reverse-path, whatever the next hop offers:
	// NOTIFY=NEVER binds only DSN-capable hops, and a later hop could
	// still report a copy to the sender (RFC 3461 §5.2.7.4, blind-copy isolation).
	if c.Hidden {
		w.From, w.ReceivedFrom = "", ""
	}

	splits := splitOrigins(j.Env)

	for _, i := range l.Rcpts {
		r := j.Env.Recipients[i]

		var info queue.RecipientInfo
		if i < len(j.Rcpts) {
			info = j.Rcpts[i]
		}

		lr := queuewire.LeaseRecipient{
			Index: i, Address: r.Effective, Attempts: max(info.Attempts-1, 0),
			Code: info.Code, Enhanced: info.Enhanced, Expires: info.Expires, Hidden: r.Hidden(), Binding: info.Binding,
			Selected: info.Selected, Due: info.Due, DelayAt: info.DelayAt,
		}

		// Alias status is the paths' own, even when the expansion led
		// back to the received address (M6.1).
		if lr.Alias = aliasOnly(r); lr.Alias || r.Original != r.Effective {
			lr.Original = r.Original
		}

		lr.Notify, lr.ORCPT = forwardDSN(j.Env, splits, i)

		w.Recipients = append(w.Recipients, lr)
	}

	return w
}

// admitted reports a route that still matches what the job recorded at
// admission: the relay host of a redirect input with its marker field,
// and the srsmail mode of a recorded return or forward route (M6.1).
func (r *Routes) admitted(e queue.Envelope, route string) bool {
	mode := r.SRSModes[route]
	if e.RedirectRoute == route && (mode != "redirect" || !strings.EqualFold(r.SRSMarkers[route], e.RedirectMarker)) {
		return false
	}

	want := srsMode(e, route)
	if want == "return" && !r.sameProvider(e, route) {
		return false
	}

	return want == "" || want == mode
}

// sameProvider reports a return route whose egress identity is the one
// recorded at publication, or none was: a return address is valid only
// at the provider that issued it.
func (r *Routes) sameProvider(e queue.Envelope, route string) bool {
	for _, b := range e.ReturnBindings {
		if strings.HasPrefix(b, "route="+route+" ") {
			return b == r.Bindings[route]
		}
	}

	return true
}

// srsMode is the srsmail mode route had at publication: "return",
// "redirect" for a route alias forwards took, or empty.
func srsMode(e queue.Envelope, route string) string {
	switch {
	case slices.Contains(e.ReturnRoutes, route):
		return "return"
	case slices.Contains(e.ForwardRoutes, route):
		return "redirect"
	}

	return ""
}

// aliasOnly reports a recipient every path of which is an alias
// expansion, of a received RCPT or of an address an envelope edit added:
// nothing named it directly.
func aliasOnly(r queue.Recipient) bool {
	if len(r.Via) == 0 {
		return false
	}

	for _, v := range r.Via {
		// Expanded marks only "edit" paths (queuewire.ValidVias).
		if v.Rule != "alias" && !v.Expanded {
			return false
		}
	}

	return true
}

// reported tells the role about a durable report.
func (s *Service) reported(ctx context.Context, info queue.ActiveLease, res []queue.Result, soft []bool) {
	j, ok, err := s.cfg.Store.Job(ctx, info.QID)
	if !ok || err != nil {
		return
	}

	r := Reported{QID: info.QID, Route: info.Route, Attempt: info.Attempt, Results: res, Age: s.cfg.Clock.Now().Sub(j.AcceptedAt), Softened: soft}
	for _, x := range res {
		ri := j.Rcpts[x.Recipient]
		ri.Token = "" // never leaves the store

		r.After = append(r.After, ri)
		r.Copies = append(r.Copies, j.Env.Recipients[x.Recipient].Hidden())
	}

	s.cfg.OnReport(r)
	s.reportDone(j, res)
}

// reclaimProbes frees the slot of every probe whose lease ended without a
// report: a crashed worker or an expired lease (ARCHITECTURE "Target
// outage control").
func (s *Service) reclaimProbes(ctx context.Context) error {
	for tok, route := range s.out.probing() {
		_, known, err := s.cfg.Store.LeaseInfo(ctx, tok)
		if err != nil {
			return err
		}

		if !known {
			s.out.lost(route, tok)
		}
	}

	return nil
}

// reportKindName names a generated report for dsn.transmit: a delay notice,
// an expanded report, or the final report of failures and successes.
func reportKindName(r *queue.ReportOf) string {
	switch {
	case r.Delayed:
		return "delay"
	case r.Expanded:
		return "expanded"
	}

	return "final"
}
