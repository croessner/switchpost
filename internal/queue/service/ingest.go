package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/timing"
)

// ingestHandler returns the handler of one cleanup connection. It
// collects recipient batches for Publish on this connection.
func (s *Service) ingestHandler() handler {
	b := &batch{}

	return func(c *ipc.Conn, m ipc.Message) error { return s.ingest(c, m, b) }
}

// batch holds the recipients sent ahead of a Publish on one connection.
type batch struct {
	acc   string
	rcpts []queuewire.Recipient
}

// ingest serves one request from cleanup. A returned error ends the
// connection; refusals are replies.
func (s *Service) ingest(c *ipc.Conn, m ipc.Message, b *batch) error {
	ctx, cancel := s.decide()
	defer cancel()

	switch m.Op {
	case queuewire.OpRecipients:
		return b.add(m)
	case queuewire.OpPrepare:
		var req queuewire.Prepare
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		var (
			qid queue.QueueID
			err error
		)

		switch acc := queue.AcceptanceID(req.Acceptance); {
		case req.Report:
			qid, err = s.cfg.Store.PrepareReport(ctx, acc, req.Deadline)
		case Admission(s.admission.Load()) == AdmissionRefused:
			err = queue.ErrFull
		default:
			qid, err = s.cfg.Store.PrepareAs(ctx, acc, queue.QueueID(req.QueueID), req.Deadline)
		}

		return s.reply(c, queuewire.OpPrepared, queuewire.Prepared{QueueID: string(qid), Throttle: s.throttle()}, err)
	case queuewire.OpContent:
		return s.content(c, m)
	case queuewire.OpPublish:
		return s.publish(c, m, b)
	case queuewire.OpAbort:
		var req queuewire.Abort
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		err := s.cfg.Store.Abort(ctx, queue.AcceptanceID(req.Acceptance), s.cfg.Clock.Now())

		return s.reply(c, queuewire.OpAborted, nil, err)
	case queuewire.OpClarify:
		var req queuewire.Clarify
		if err := ipc.DecodeBody(m, &req); err != nil {
			return s.reply(c, "", nil, err)
		}

		st, qid, err := s.cfg.Store.Clarify(ctx, queue.AcceptanceID(req.Acceptance), req.SHA256)

		return s.reply(c, queuewire.OpState, queuewire.State{State: string(st), QueueID: string(qid)}, err)
	case queuewire.OpSubmission:
		rec, err := s.submission(ctx, m)

		return s.reply(c, queuewire.OpSubmissionRecord, rec, err)
	default:
		return s.reply(c, "", nil, ipc.ErrMalformed)
	}
}

// submission answers for the record of a native submission (M17.1). Automatic
// copies stay hidden, and an answer fits one frame.
func (s *Service) submission(ctx context.Context, m ipc.Message) (queuewire.SubmissionRecord, error) {
	var q queuewire.SubmissionQuery
	if err := ipc.DecodeBody(m, &q); err != nil {
		return queuewire.SubmissionRecord{}, err
	}

	if !q.Valid() {
		return queuewire.SubmissionRecord{}, ipc.ErrMalformed
	}

	r, err := s.cfg.Store.Submission(ctx, q.ID, q.After, queuewire.MaxRecipients)
	if err != nil {
		return queuewire.SubmissionRecord{}, err
	}

	out := queuewire.SubmissionRecord{Binding: r.Binding, QueueID: r.QID, Seq: r.Seq}

	for _, o := range r.Origins {
		if len(o) > 0 {
			out.Deliveries++
		}
	}

	var list []queuewire.SubmissionStatus

	for _, st := range r.Statuses {
		if len(list) == q.Limit {
			break
		}

		if o := r.Origins[st.Recipient]; len(o) > 0 {
			list = append(list, queuewire.SubmissionStatus{Seq: st.Seq, Recipient: st.Recipient, Origins: o, State: string(st.State), Code: st.Code, Enhanced: st.Enhanced, At: st.At})
		}
	}

	if len(list) == 0 {
		return out, nil
	}

	pages, err := ipc.Batch(list, queuewire.MaxSubmissionStatuses)
	if err != nil {
		return out, err
	}

	out.Statuses = pages[0]

	return out, nil
}

// content stores the content of a prepared acceptance. The queue counts
// and hashes the bytes itself and answers with its own values; the end
// frame's values must match them. A content stream that does not end with
// an end frame ends the connection.
func (s *Service) content(c *ipc.Conn, m ipc.Message) error {
	var req queuewire.Content
	if err := ipc.DecodeBody(m, &req); err != nil {
		return err // content frames may follow: resynchronization is impossible
	}

	cr := c.Content(queuewire.OpEnd)

	// The stream has no overall deadline: the connection's per-frame
	// deadline bounds a stalled sender; the store bounds
	// each of its own writes.
	var (
		n   int64
		sum string
	)

	err := measured(context.Background(), "content", func(ctx context.Context) (err error) {
		n, sum, err = s.cfg.Store.WriteContent(ctx, queue.AcceptanceID(req.Acceptance), progressReader{cr, func() { s.progress(c) }})

		return err
	})

	if derr := cr.Drain(); derr != nil {
		return derr
	}

	if err != nil {
		return s.reply(c, "", nil, err)
	}

	last, _ := cr.Last()

	var end queuewire.End
	if err := ipc.DecodeBody(last, &end); err != nil {
		return err
	}

	if end.Length != n || end.SHA256 != sum {
		return s.reply(c, "", nil, queue.ErrConflict)
	}

	return s.reply(c, queuewire.OpStored, queuewire.Stored{Length: n, SHA256: sum}, nil)
}

// srsRoutes names, sorted, the srsmail return routes among the
// recipients' routes and the redirect routes among those of alias
// forwards.
func srsRoutes(e queue.Envelope, modes map[string]string) (ret, fwd []string) {
	for _, r := range e.Recipients {
		switch m := modes[r.Route]; {
		case m == "return" && !slices.Contains(ret, r.Route):
			ret = append(ret, r.Route)
		case m == "redirect" && aliasOnly(r) && !slices.Contains(fwd, r.Route):
			fwd = append(fwd, r.Route)
		}
	}

	slices.Sort(ret)
	slices.Sort(fwd)

	return ret, fwd
}

// returnBindings are the egress identities of the return routes, in
// route order: the one receive validated the addresses under, else the
// queue's current one.
func returnBindings(routes []string, env queuewire.Envelope, bindings map[string]string) []string {
	var out []string

	for _, r := range routes {
		b := bindings[r]
		if i := slices.Index(env.ReturnRoutes, r); i >= 0 && i < len(env.ReturnBindings) {
			b = env.ReturnBindings[i]
		}

		if b != "" {
			out = append(out, b)
		}
	}

	return out
}

// modeConflict names a route in both a return and a forward list.
func modeConflict(ret, fwd []string) (string, bool) {
	for _, r := range ret {
		if slices.Contains(fwd, r) {
			return r, true
		}
	}

	return "", false
}

// union is the sorted union of two route lists.
func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)

	return slices.Compact(out)
}

func envelope(e queuewire.Envelope) queue.Envelope {
	out := queue.Envelope{Trace: e.Trace, Provenance: e.Provenance, HookData: e.HookData, From: e.From, Sender: e.Sender, EightBit: e.EightBit, SMTPUTF8: e.SMTPUTF8, UTF8Header: e.UTF8Header, RequireTLS: e.RequireTLS, TLSOptional: e.TLSOptional && !e.RequireTLS, RedirectInput: e.RedirectInput, RedirectMarker: e.RedirectMarker, RedirectRoute: e.RedirectRoute, Prepared: e.Prepared, DKIM2: e.DKIM2, Ret: e.Ret, EnvID: e.EnvID, Account: e.Account, Client: e.Client, Service: e.Service, ServiceBytes: e.ServiceBytes, Recipients: make([]queue.Recipient, len(e.Recipients))}
	if h := e.Hold; h != nil {
		out.Hold = &queue.AcceptHold{Source: h.Source, Reason: h.Reason}
	}

	if e.Report != nil {
		out.Report = &queue.ReportOf{QueueID: queue.QueueID(e.Report.QueueID), Recipients: slices.Clone(e.Report.Recipients), Delayed: e.Report.Delayed, Expanded: e.Report.Expanded, Alert: e.Report.Alert, Return: e.Report.Return}
	}

	if c := e.Copy; c != nil {
		out.Copy = &queue.Copy{ID: c.ID, Binding: c.Binding, Expires: time.Unix(c.Expires, 0).UTC()}
	}

	if c := e.Submission; c != nil {
		out.Submission = &queue.Submission{ID: c.ID, Binding: c.Binding, FirstDispatch: c.FirstDispatch, Retain: c.Retain, Hold: c.Hold}
	}

	for i, r := range e.Recipients {
		out.Recipients[i] = queue.Recipient{Original: r.Original, Effective: r.Effective, Route: r.Route, Expires: r.Expires}

		if rm := r.Removed; rm != nil {
			out.Recipients[i].Removed = &queue.Removal{Source: rm.Source, Report: rm.Report}
		}

		for _, v := range r.Via {
			out.Recipients[i].Via = append(out.Recipients[i].Via, queue.Via{
				Origin: v.Origin, Address: v.Address, ORCPT: v.ORCPT, Notify: v.Notify,
				Path: slices.Clone(v.Path), Rule: v.Rule, RuleID: v.RuleID, Hidden: v.Hidden, Expanded: v.Expanded,
			})
		}
	}

	return out
}

// validClient accepts an empty client address or one in canonical form:
// it is a quota key (M3.4 WP-8b).
func validClient(c string) bool {
	if c == "" {
		return true
	}

	ip, err := netip.ParseAddr(c)

	return err == nil && ip.String() == c && !ip.Is4In6()
}

// policy is the retry policy of a publication: a generated report or
// alert starts its own clock with queue.dsn_max_age when set (M3.5
// WP-4).
func (s *Service) policy(report bool) queue.RetryPolicy {
	p := s.live().Retry
	if age := s.live().DSNMaxAge; report && age > 0 {
		p.MaxAge = age
	}

	return p
}

// validEnvelope bounds what the queue stores and later sends in a lease:
// every lease of MaxBundle recipients fits one control frame.
func validEnvelope(e queuewire.Envelope) bool {
	if len(e.Recipients) == 0 || len(e.Recipients) > queuewire.MaxRecipients || !validPaths(e) {
		return false
	}

	if e.Account != "" && !queuewire.ValidAccount(e.Account) {
		return false
	}

	if !validClient(e.Client) {
		return false
	}

	if !queuewire.ValidDSN(e.Ret, e.EnvID) {
		return false
	}

	if !validForwarding(e) {
		return false
	}

	if !validReport(e) || !queuewire.ValidRouteList(e.ReturnRoutes) || !queuewire.ValidRouteList(e.ForwardRoutes) || !queuewire.ValidReturnBindings(e.ReturnRoutes, e.ReturnBindings) {
		return false
	}

	removed := make([]*queuewire.Removal, len(e.Recipients))

	for i, r := range e.Recipients {
		if !validRecipient(r) {
			return false
		}

		removed[i] = r.Removed
	}

	return queuewire.ValidRemovals(removed)
}

// validHold: nothing holds what the queue manager wrote itself.
func validHold(e queuewire.Envelope) bool {
	return queuewire.ValidHold(e.Hold) && (e.Hold == nil || e.Report == nil)
}

// validForwarding checks the trace context, the source service, the forwarding marks and a
// prepared copy's grant (M6.1, M7.1).
func validForwarding(e queuewire.Envelope) bool {
	if _, err := queuewire.DecodeHookData(e.HookData); err != nil {
		return false
	}

	if _, ok := queuewire.DecodeProvenance(e.Provenance); !ok || !validHold(e) {
		return false
	}

	return timing.ValidContext(e.Trace) && field(e.Service, 64, true) && e.ServiceBytes >= 0 && (e.ServiceBytes == 0 || e.Service != "") && queuewire.ValidForwarding(e.RedirectInput, e.RedirectMarker, e.RedirectRoute, e.Account, e.Prepared) &&
		queuewire.ValidCopy(e.Copy, e.Prepared, len(e.Recipients)) && queuewire.ValidSubmission(e.Submission, e.Account)
}

// validPaths checks the reverse-path and the canonical sender, which
// replaces a non-null reverse-path only, and admits UTF-8 paths only with
// SMTPUTF8 (RFC 6531 §3.4), as receive does (M3.6 WP-3b).
func validPaths(e queuewire.Envelope) bool {
	if !queuewire.ValidAddress(e.From, queuewire.MaxAddress, true) || (!e.SMTPUTF8 && !queuewire.ASCIIEnvelope(e.From, e.Sender, e.Recipients)) {
		return false
	}

	return e.Sender == "" || (e.From != "" && e.Sender != e.From && queuewire.ValidAddress(e.Sender, queuewire.MaxAddress, false))
}

// validReport: a generated report has the null reverse-path and nothing
// of a session (ARCHITECTURE "Bounces and requested reports"; RFC 3461
// §6.1: no RET or ENVID of its own). An envelope without a report passes.
func validReport(e queuewire.Envelope) bool {
	return e.Report == nil ||
		(queuewire.ValidReportOf(e.Report) && e.From == "" && e.Sender == "" && e.Account == "" && e.Client == "" && e.Service == "" && e.Ret == "" && e.EnvID == "")
}

func validRecipient(r queuewire.Recipient) bool {
	return queuewire.ValidAddress(r.Original, queuewire.MaxAddress, true) && queuewire.ValidAddress(r.Effective, queuewire.MaxAddress, false) && field(r.Route, queuewire.MaxRoute, false) &&
		queuewire.ValidVias(r.Via)
}

// field is ASCII without control characters, within limit, and non-empty
// unless empty is allowed.
func field(v string, limit int, empty bool) bool {
	if len(v) > limit || (v == "" && !empty) {
		return false
	}

	for i := range len(v) {
		if v[i] < 32 || v[i] > 126 {
			return false
		}
	}

	return true
}

// add appends a Recipients batch. A batch has no reply, so a malformed
// one ends the connection.
func (b *batch) add(m ipc.Message) error {
	var req queuewire.Recipients
	if err := ipc.DecodeBody(m, &req); err != nil {
		return err
	}

	if b.acc != req.Acceptance {
		b.acc, b.rcpts = req.Acceptance, nil
	}

	if len(req.Recipients) > queuewire.MaxRecipientsPerFrame || len(b.rcpts)+len(req.Recipients) > queuewire.MaxRecipients {
		return ipc.ErrMalformed
	}

	for _, r := range req.Recipients {
		if !validRecipient(r) {
			return ipc.ErrMalformed
		}
	}

	b.rcpts = append(b.rcpts, req.Recipients...)

	return nil
}

// publish releases an acceptance with the batched recipients followed by
// the Publish message's own.
// reportOrigin is the provenance of a message: a generated one has the session of the
// message it is about.
func (s *Service) reportOrigin(ctx context.Context, env queuewire.Envelope) string {
	if env.Report == nil {
		return env.Provenance
	}

	made := &queuewire.Accepted{Origin: "system", Kind: "report"}
	if env.Report.Alert {
		made.Kind = "alert"
	}

	if j, ok, err := s.cfg.Store.Job(ctx, queue.QueueID(env.Report.QueueID)); err == nil && ok {
		if p, ok := queuewire.DecodeProvenance(j.Env.Provenance); ok && p.Accepted != nil {
			made.Session = p.Accepted.Session
		}
	}

	return queuewire.Provenance{Accepted: made}.Encode()
}

func (s *Service) publish(c *ipc.Conn, m ipc.Message, b *batch) error {
	var req queuewire.Publish
	if err := ipc.DecodeBody(m, &req); err != nil {
		return s.reply(c, "", nil, err)
	}

	env := req.Envelope
	if b.acc == req.Acceptance {
		env.Recipients = append(b.rcpts, env.Recipients...)
	}

	b.acc, b.rcpts = "", nil

	if req.RecipientCount != len(env.Recipients) || !validEnvelope(env) {
		return s.reply(c, "", nil, ipc.ErrMalformed)
	}

	ctx, cancel := s.decide()
	defer cancel()

	qe := envelope(env)
	qe.Provenance = s.reportOrigin(ctx, env)
	// The admitting generation's view and the queue's own: a route
	// either takes as srsmail keeps the requirement (M6.1).
	ret, fwd := srsRoutes(qe, s.routes().SRSModes)
	qe.ReturnRoutes, qe.ForwardRoutes = union(ret, env.ReturnRoutes), union(fwd, env.ForwardRoutes)
	qe.ReturnBindings = returnBindings(qe.ReturnRoutes, env, s.routes().Bindings)

	// A route both views hold in different modes is a reload under way
	// between receive and the queue: neither classification may stand,
	// so the publication waits, with no effect, until they agree (M6.1).
	if r, ok := modeConflict(qe.ReturnRoutes, qe.ForwardRoutes); ok {
		s.cfg.OnError("ingest", fmt.Errorf("srsmail route %s: mode differs between receive and the queue; publication deferred", r))

		return s.reply(c, "", nil, queue.ErrUnavailable)
	}

	if s.cfg.Advice != nil {
		qe.Class = s.cfg.Advice.Classify(ctx, qe, req.Length)
	}

	var qid queue.QueueID

	err := measured(ctx, "publish", func(ctx context.Context) (err error) {
		qid, err = s.cfg.Store.Publish(ctx, queue.AcceptanceID(req.Acceptance), qe, req.Length, req.SHA256, s.policy(env.Report != nil))

		return err
	})
	if err == nil {
		failpoint.Hit(failpoint.QueueAfterPublish)
		s.cfg.OnPublish(Published{Trace: env.Trace, QID: qid, Recipients: len(env.Recipients), Length: req.Length})
	}

	replayed := errors.Is(err, queue.ErrReplayed)
	if replayed {
		// The message is queued since its first submission. The content of
		// this one goes; if the abort is lost, the acceptance expires.
		if aerr := s.cfg.Store.Abort(ctx, queue.AcceptanceID(req.Acceptance), s.cfg.Clock.Now().Add(time.Hour)); aerr != nil {
			s.cfg.OnError("ingest", fmt.Errorf("abort of a repeated submission: %w", aerr))
		}

		s.cfg.OnReplay(qid)

		err = nil
	}

	return s.reply(c, queuewire.OpReleased, queuewire.Released{QueueID: string(qid), Replayed: replayed}, err)
}

// progressReader calls step before each read of content.
type progressReader struct {
	r    io.Reader
	step func()
}

func (p progressReader) Read(b []byte) (int, error) {
	p.step()

	return p.r.Read(b)
}
