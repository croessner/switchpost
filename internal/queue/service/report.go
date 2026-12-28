package service

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
	"github.com/croessner/switchpost/internal/timing"
)

// Reports configures the failure, success and delay reports the queue
// manager generates (M3.5 WP-2, WP-3; ARCHITECTURE "Bounces and requested
// reports"). A report
// goes through cleanup's system path; its publication discharges the
// obligations it covers, so a crash at any point neither loses a report
// nor sends one twice.
type Reports struct {
	// Hostname is the reporting MTA (core.hostname).
	Hostname string
	// Route returns the route of a report's recipient, the original
	// envelope sender; false when no route serves it.
	Route func(addr string) (string, bool)
	// CleanupSocket and CleanupUID locate cleanup's socket and the user
	// that must serve it.
	CleanupSocket string
	CleanupUID    uint32
	// Timeout bounds one submission; zero means 2m.
	Timeout time.Duration
	// DelayAfter is the delay notice interval from acceptance
	// (dsn.delay_notice); zero sends no delay notices (M3.5 WP-3b).
	DelayAfter time.Duration
	// DoubleBounce is the destination of the administrative alert for a
	// generated report that failed (dsn.double_bounce_recipient, else
	// core.postmaster); empty discards such a report with a log (M3.5
	// WP-4).
	DoubleBounce string
	// Postmaster receives the digest of the hold area (M13.1).
	Postmaster string
	// MaxAge bounds how long an obligation that cannot be reported is
	// kept past its job's lifetime: the effective DSN lifetime
	// (queue.dsn_max_age, else queue.max_age). Zero keeps it (M3.5 WP-4).
	MaxAge time.Duration
	// ReturnFull returns the whole original in a failure report without
	// RET (dsn.failure_report.dsn.default_return: full), and MaxFull
	// bounds such a return (dsn.max_full_message_bytes); zero returns
	// headers only (M3.5 WP-5a).
	ReturnFull bool
	MaxFull    int64
	// Template is the instance's dsn.template_ref, or nil for the
	// English defaults (M3.5 WP-5b).
	Template *dsn.Template
	// Sign signs each report before its submission; nil sends reports
	// unsigned (dkim2.sign_reports, M3.5 WP-7c4a).
	Sign *ReportSigning
	// OnDiscard logs the terminal end of a report or alert that is never
	// delivered; it receives no content (M3.5 WP-4).
	OnDiscard func(Discarded)
	// OnReport is called after a report is published, OnError when one
	// cannot be generated now (it is tried again later). Neither receives
	// content.
	OnReport func(GeneratedReport)
	OnError  func(qid queue.QueueID, reason string)
}

// Discarded is the terminal log entry of the object actually discarded
// (ARCHITECTURE "Administrative double-bounce alert").
type Discarded struct {
	// Kind is "report" (a report or its double bounce that is never
	// generated or delivered) or "alert" (a failed administrative alert).
	Kind    string
	QueueID queue.QueueID
	Reason  string
}

// GeneratedReport describes one published report.
type GeneratedReport struct {
	Original   queue.QueueID
	Report     string
	Recipients int
}

// reportBatch bounds the reports one round attempts; a round reads up to
// reportScan pending jobs after a cursor in one store call, and the
// rounds sweep them all, so jobs whose report keeps failing never hide
// others (18 and 19). Variables for the tests.
var (
	reportBatch = 16
	reportScan  = 4096
)

// maxReportRecipients bounds the recipients one report covers, so its
// link fits one control frame in Begin and Publish (ipc.MaxControl);
// the others follow in the next report. A
// variable for the tests.
var maxReportRecipients = 4000

// maxReturnedHeader bounds the header section a report returns; a longer
// one is left out (the report still goes).
const maxReturnedHeader = 256 << 10

// reportBackoff spaces the attempts for a job whose report failed.
const (
	reportBackoffMin = 10 * time.Second
	reportBackoffMax = 10 * time.Minute
)

// reporter remembers jobs whose report failed, to space the attempts,
// and where the sweep over pending jobs stands.
type reporter struct {
	next   map[queue.QueueID]time.Time
	wait   map[queue.QueueID]time.Duration
	cursor queue.QueueID
	// marked is when delay notices were last recorded (delayMarkEvery).
	marked time.Time
	// since is when a job's reports began to fail, kept while the job
	// stays pending whatever its backoff, and seen the jobs listed in
	// the current sweep.
	since map[queue.QueueID]time.Time
	seen  map[queue.QueueID]bool
}

// delayMarkEvery spaces the delay notice scans: a sixtieth of the
// interval, from a second to a minute, is precise enough.
func delayMarkEvery(after time.Duration) time.Duration {
	return min(max(after/60, time.Second), time.Minute)
}

// reportLoop generates the pending reports every tick until ctx ends.
func (s *Service) reportLoop(ctx context.Context) {
	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}

	for {
		t := s.cfg.Clock.NewTimer(s.cfg.Tick)

		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C():
		}

		// Two managers would only discharge an obligation once, but both
		// write the report (M15.2).
		if s.Leading() {
			s.reportRound(ctx, rp)
		}
	}
}

// reportRound attempts up to reportBatch reports, continuing the sweep
// where the last round stopped.
func (s *Service) reportRound(ctx context.Context, rp *reporter) {
	now := s.cfg.Clock.Now()
	tried := 0

	// Delay notices fall due by age; recording one is the durable
	// generation marker, so neither a restart nor a retry records it
	// again (ARCHITECTURE "Delay notices"; M3.5 WP-3b).
	if after := s.reports().DelayAfter; after > 0 && !now.Before(rp.marked.Add(delayMarkEvery(after))) {
		rp.marked = now
		sctx, cancel := s.decide()
		n, err := s.cfg.Store.MarkDelayed(sctx, now.Add(-after), now, reportScan)

		cancel()

		// A full batch leaves more due: the next round continues.
		if n >= reportScan {
			rp.marked = time.Time{}
		}

		// A store failure stops the role like any maintenance failure.
		if err != nil {
			s.failed(err)
		}
	}

	if rp.since == nil {
		rp.since, rp.seen = map[queue.QueueID]time.Time{}, map[queue.QueueID]bool{}
	}

	sctx, cancel := s.decide()
	qids, err := s.cfg.Store.PendingReports(sctx, rp.cursor, reportScan)

	cancel()

	if err != nil {
		return
	}

	for _, qid := range qids {
		if ctx.Err() != nil || tried == reportBatch || !s.Leading() {
			return
		}

		rp.cursor = qid
		rp.seen[qid] = true

		if now.Before(rp.next[qid]) {
			continue
		}

		tried++

		s.attemptReport(ctx, rp, qid, now)
	}

	if len(qids) < reportScan {
		rp.sweepDone(now)
	}
}

// sweepDone starts the sweep again from the first job and forgets
// backoffs long past, of jobs that owe nothing now; a failure history
// lasts while its job is pending.
func (rp *reporter) sweepDone(now time.Time) {
	rp.cursor = ""

	for qid, next := range rp.next {
		if now.After(next.Add(reportBackoffMax)) {
			delete(rp.wait, qid)
			delete(rp.next, qid)
		}
	}

	for qid := range rp.since {
		if !rp.seen[qid] {
			delete(rp.since, qid)
		}
	}

	clear(rp.seen)
}

// attemptReport generates one job's report and records a failure's
// backoff.
func (s *Service) attemptReport(ctx context.Context, rp *reporter, qid queue.QueueID, now time.Time) {
	// A job whose reports have failed for at least the longest backoff
	// may take the terminal path; a first or transient failure never
	// does.
	// Fresh clock readings: earlier submissions of the round may have
	// taken minutes.
	since, failed := rp.since[qid]
	if failed {
		ctx = context.WithValue(ctx, waitedKey{}, s.cfg.Clock.Now().Sub(since))
	}

	if reason := s.generateReport(ctx, qid, failed && s.cfg.Clock.Now().Sub(since) >= reportBackoffMax); reason != "" {
		if !failed {
			rp.since[qid] = s.cfg.Clock.Now()
		}

		w := min(max(rp.wait[qid]*2, reportBackoffMin), reportBackoffMax)
		rp.wait[qid], rp.next[qid] = w, now.Add(w)

		if cb := s.reports().OnError; cb != nil {
			cb(qid, reason)
		}

		return
	}

	delete(rp.wait, qid)
	delete(rp.next, qid)
	delete(rp.since, qid)
}

// reportAction is the RFC 3464 action a recipient's final state reports:
// a success report for a delivery or a relay (M3.5 WP-3), else a failure.
func reportAction(st queue.State) dsn.Action {
	switch st {
	case queue.StateDelivered:
		return dsn.ActionDelivered
	case queue.StateRelayed:
		return dsn.ActionRelayed
	default:
		return dsn.ActionFailed
	}
}

// reportKind is what one report covers: final obligations, the
// expanded report of split origins (M3.5 WP-3c) or a delay notice (M3.5
// WP-3b), each a report of its own, in that order.
type reportKind int

const (
	kindFinal reportKind = iota
	kindExpanded
	kindDelayed
)

// String is the kind's name in Lua and in a lease (reportKindName).
func (k reportKind) String() string {
	switch k {
	case kindExpanded:
		return "expanded"
	case kindDelayed:
		return "delay"
	default:
		return "final"
	}
}

// kindOf picks the kind of a job's next report.
func kindOf(j queue.Job) reportKind {
	switch {
	case slices.ContainsFunc(j.Rcpts, func(i queue.RecipientInfo) bool { return i.ReportPending }):
		return kindFinal
	case slices.ContainsFunc(j.Rcpts, func(i queue.RecipientInfo) bool { return i.ExpandPending }):
		return kindExpanded
	default:
		return kindDelayed
	}
}

// reportRecipients fills r with the recipients one report of kind k
// covers and returns their indexes. A recipient whose lifetime has ended
// gets no delay notice; it waits for expiry and its failure report
// instead.
func reportRecipients(j queue.Job, r *dsn.Report, now time.Time, k reportKind, said map[int]peerReply) []int {
	split := j.Env.SplitOrigins()

	var expand map[int][]queue.Via
	if k == kindExpanded {
		expand = j.Env.ExpandedOrigins()
	}

	var idx []int

	for i, info := range j.Rcpts {
		owed := owes(info, k, now)

		// The bound holds for the link's indexes and for the rows: a
		// carrier of several split origins adds one row each.
		if !owed || len(idx) == maxReportRecipients || len(r.Recipients)+rowsOf(k, expand[i]) > maxReportRecipients {
			continue
		}

		idx = append(idx, i)

		if k == kindExpanded {
			// One row per split origin, under the address the sender
			// gave; the targets stay undisclosed (ARCHITECTURE "SMTP
			// reject footers and soft bounce").
			for _, v := range expand[i] {
				r.Recipients = append(r.Recipients, dsn.Recipient{Final: v.Address, ORCPT: v.ORCPT, Action: dsn.ActionExpanded})
			}

			continue
		}

		row := reportRow(j.Env.Recipients[i], info, k, split)
		row.Local = !strings.HasPrefix(info.Reason, "smtp.") && !said[i].peer

		// A sender who does not know where an alias leads does not learn the host.
		if strings.EqualFold(row.Final, j.Env.Recipients[i].Effective) && !row.Local {
			row.RemoteMTA = said[i].host
		}

		// Members of one fan-out share the received address: one row for
		// the same outcome, not indistinguishable copies.
		if !slices.ContainsFunc(r.Recipients, func(o dsn.Recipient) bool { return sameRow(o, row) }) {
			r.Recipients = append(r.Recipients, row)
		}
	}

	return idx
}

// peerReply says who gave the reply a recipient keeps.
type peerReply struct {
	peer bool   // the next hop, no local decision
	host string // its name
}

// peerReplies reads from the history who said what the recipients' stored replies are;
// a recipient missing here had none, or the history cannot be read.
func (s *Service) peerReplies(ctx context.Context, qid queue.QueueID, n int) map[int]peerReply {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	events, err := s.cfg.Store.Events(ctx, qid, 0, n)
	if err != nil {
		return nil
	}

	out := map[int]peerReply{}

	for _, e := range events {
		// What needed no attempt only keeps the reply of an earlier one.
		if e.Attempt == 0 || e.Code == 0 || queue.NoAttempt(e.Reason) {
			continue
		}

		p := peerReply{peer: strings.HasPrefix(e.Reason, "smtp.")}

		for kv := range strings.FieldsSeq(e.Evidence) {
			if h, ok := strings.CutPrefix(kv, "host="); ok && p.peer {
				p.host = h
			}
		}

		out[e.Recipient] = p
	}

	return out
}

// owes reports whether a recipient owes a report of kind k now.
func owes(info queue.RecipientInfo, k reportKind, now time.Time) bool {
	switch k {
	case kindFinal:
		return info.ReportPending
	case kindExpanded:
		return info.ExpandPending
	case kindDelayed:
		return info.DelayPending && !info.State.Final() && (info.Expires.IsZero() || now.Before(info.Expires))
	}

	return false
}

// reportRow is the row of a final or delay report for one recipient.
func reportRow(rc queue.Recipient, info queue.RecipientInfo, k reportKind, split map[int]bool) dsn.Recipient {
	a := reportAction(info.State)
	if k == kindDelayed {
		a = dsn.ActionDelayed
	}

	final, orcpt := receivedPath(rc, a, split)

	return dsn.Recipient{
		Final: final, ORCPT: orcpt, Action: a,
		Code: info.Code, Enhanced: info.Enhanced, Reason: info.Reason, RetryUntil: info.Expires, Unconfirmed: info.Doubt,
	}
}

// sameRow reports whether two rows say the same about one received
// address.
func sameRow(a, b dsn.Recipient) bool {
	return strings.EqualFold(a.Final, b.Final) && a.ORCPT == b.ORCPT && a.Action == b.Action &&
		a.Code == b.Code && a.Enhanced == b.Enhanced && a.Reason == b.Reason && a.Unconfirmed == b.Unconfirmed && a.RemoteMTA == b.RemoteMTA && a.Local == b.Local
}

// rowsOf is the number of report rows one covered recipient adds.
func rowsOf(k reportKind, expand []queue.Via) int {
	if k == kindExpanded {
		return len(expand)
	}

	return 1
}

// generateReport generates and submits the report of one job; it
// returns a fixed reason when it could not, "" on success or when
// nothing is owed any more.
func (s *Service) generateReport(ctx context.Context, qid queue.QueueID, failing bool) string {
	// One report sees one generation's settings, so a reload never mixes
	// the template, route and return policy of two.
	cfg := s.reports()
	ctx = context.WithValue(ctx, reportsKey{}, cfg)

	sctx, cancel := s.decide()
	j, ok, err := s.cfg.Store.Job(sctx, qid)

	cancel()

	if err != nil {
		return "store"
	}

	if !ok {
		return ""
	}

	reason := s.reportJob(ctx, qid, j)
	if end, ok := obligationEnd(j); reason != "" && reason != reasonAdvised && !signWaits(reason) && failing && cfg.MaxAge > 0 && ok && s.cfg.Clock.Now().After(end.Add(cfg.MaxAge)) {
		// The terminal path: an obligation past its recipients'
		// lifetimes and the DSN lifetime is dropped with a log (M3.5
		// WP-4, AR2, AR6).
		return s.dropAll(qid, j, "report", reason)
	}

	return reason
}

// obligationEnd is the latest lifetime end of the recipients that carry
// an obligation, each with the time a hold added; false
// while one of them is held, because a hold pauses its clock.
func obligationEnd(j queue.Job) (time.Time, bool) {
	end := j.Expires

	for _, r := range j.Rcpts {
		if !r.ReportPending && !r.ExpandPending && !r.DelayPending {
			continue
		}

		if r.Held() {
			return time.Time{}, false
		}

		if r.Expires.After(end) {
			end = r.Expires
		}
	}

	return end, true
}

// returnMode names what a report returns of the original.
func returnMode(hdr, orig []byte) string {
	switch {
	case orig != nil:
		return "full"
	case hdr != nil:
		return "headers"
	}

	return "none"
}

// reportJob generates the next report a job owes: a DSN to the sender,
// or for a generated report (null reverse-path) the double-bounce alert
// or the discard of a failed alert.
func (s *Service) reportJob(ctx context.Context, qid queue.QueueID, j queue.Job) string {
	cfg := s.reportsOf(ctx)

	if j.Env.From == "" {
		if j.Env.Report == nil {
			return ""
		}

		return s.doubleBounce(ctx, qid, j)
	}

	to := reportAddress(j.Env.From)
	r := dsn.Report{Hostname: cfg.Hostname, To: to, QueueID: string(qid), Arrival: j.AcceptedAt, EnvID: j.Env.EnvID, Now: s.cfg.Clock.Now(), Template: cfg.Template}

	if j.Env.Submission != nil {
		r.Hold = j.Env.Submission.Hold
	}

	k := kindOf(j)

	idx := reportRecipients(j, &r, r.Now, k, s.peerReplies(ctx, qid, len(j.Rcpts)))
	if len(idx) == 0 {
		return ""
	}

	route, ok := cfg.Route(to)
	if !ok {
		return "report.no_route"
	}

	hdr, orig, reason := s.returned(cfg, qid, wantsFull(cfg, j, r))
	if reason != "" {
		return reason
	}

	if s.reportHeld(ctx, qid, j, k, idx, returnMode(hdr, orig)) {
		return reasonAdvised
	}

	r.Headers, r.Original = hdr, orig
	if orig != nil {
		r.OriginalHeader = headerSection(orig)
	}

	built, err := dsn.Build(r)
	if err != nil {
		return "report.invalid"
	}

	if reason := s.signReport(ctx, signKey{qid, k}, &built, to, hdr != nil || orig != nil); reason != "" {
		return reason
	}

	// A report on a REQUIRETLS message is protected like it (RFC 8689 §5).
	ctx, span := s.reportTrace(ctx, qid, j, idx, k.String())

	rel, reason := s.submitReport(ctx, to, route, &queuewire.ReportOf{QueueID: string(qid), Recipients: idx, Delayed: k == kindDelayed, Expanded: k == kindExpanded, Return: returnMode(hdr, orig)}, built, j.Env.RequireTLS)

	span.End(reason != "")

	if reason != "" {
		return reason
	}

	if cfg.OnReport != nil {
		cfg.OnReport(GeneratedReport{Original: qid, Report: rel, Recipients: len(r.Recipients)})
	}

	return ""
}

// reportTrace starts the trace of a report on a sampled job, linked to its
// acceptance and the attempts that decided it.
func (s *Service) reportTrace(ctx context.Context, qid queue.QueueID, j queue.Job, idx []int, kind string) (context.Context, *timing.Span) {
	accepted := timing.ParseContext(j.Env.Trace)
	if !accepted.Valid() {
		return ctx, nil
	}

	links := []timing.SpanContext{accepted}
	for _, n := range s.lastAttempts(ctx, qid, idx, 0) {
		links = append(links, timing.AttemptContext(accepted, string(qid), n))
	}

	return timing.Attempt(ctx, timing.NewContext(), "report", links, timing.Attr{Key: "switchpost.queue_id", Value: string(qid)}, timing.Attr{Key: "switchpost.report_kind", Value: kind})
}

// reportAddress is the report's recipient: the original sender, with
// an internationalized domain as its A-label when the local part is
// ASCII, so the report stays an ASCII message that a hop without SMTPUTF8
// takes (RFC 6531 §3.2). A UTF-8 local part is kept
// and makes the report an SMTPUTF8 message.
func reportAddress(from string) string {
	at := strings.LastIndexByte(from, '@')
	if at < 0 || !queuewire.ASCII(from[:at]) || queuewire.ASCII(from[at+1:]) {
		return from
	}

	// An A-label path beyond the SMTP path limit keeps its UTF-8 form
	// (RFC 5321 §4.5.3.1.3).
	if a := from[:at+1] + config.DomainKey(from[at+1:]); len(a) <= queuewire.MaxAddress {
		return a
	}

	return from
}

// receivedPath is the Final-Recipient and ORCPT of a report row, both
// from one path that asked for the report: the first
// such path with an ORCPT (RFC 3461 §4.2), else the
// first such path, else the received address. Final-Recipient is the
// address SwitchPost accepted, not the target of its own alias expansion
// or canonical rewrite (RFC 3464 §2.3.2: "exactly the address received
// in the envelope"; RFC 3461 §6.3 (e)). That keeps a forward target out
// of the sender's report and lets dkim2d link the report to the reported
// signature's rt= (WP-7c5c, finding F3).
func receivedPath(r queue.Recipient, a dsn.Action, split map[int]bool) (final, orcpt string) {
	var first *queue.Via

	for i := range r.Via {
		v := &r.Via[i]
		if !asksReport(*v, a, split) {
			continue
		}

		if v.ORCPT != "" {
			return cmp.Or(v.Address, r.Original, r.Effective), v.ORCPT
		}

		if first == nil {
			first = v
		}
	}

	if first != nil && first.Address != "" {
		return first.Address, ""
	}

	return cmp.Or(r.Original, r.Effective), ""
}

// asksReport reports whether path v asks for a report of action a.
func asksReport(v queue.Via, a dsn.Action, split map[int]bool) bool {
	one := queue.Recipient{Via: []queue.Via{v}}

	switch a {
	case dsn.ActionFailed:
		return v.WantsFailureReport()
	case dsn.ActionDelayed:
		return one.WantsDelayReport()
	default:
		return one.WantsSuccessReport(split)
	}
}

// wantsFull reports whether a report returns the whole original (RFC
// 3461 §4.3, §6.2; ARCHITECTURE "Returning the original message in
// locally generated failure reports"): only a report with a final
// failure, never for REQUIRETLS (RFC 8689 §5), with RET=FULL or, without
// RET, the configured default; RET=HDRS returns headers only.
func wantsFull(cfg *Reports, j queue.Job, r dsn.Report) bool {
	// Only a failure row returns more than headers; success, delay and
	// expanded rows never do.
	if j.Env.RequireTLS ||
		!slices.ContainsFunc(r.Recipients, func(rc dsn.Recipient) bool { return rc.Action == dsn.ActionFailed }) {
		return false
	}

	switch {
	case strings.EqualFold(j.Env.Ret, "FULL"):
		return true
	case strings.EqualFold(j.Env.Ret, "HDRS"):
		return false
	}

	return cfg.ReturnFull
}

// maxTrace bounds cleanup's trace field ahead of the original.
const maxTrace = 8 << 10

// returned reads what a report returns of the original: with full, the
// whole message without cleanup's trace field when it is at most
// Reports.MaxFull octets (no truncated body), else the header section:
// nil when it is longer than maxReturnedHeader or not terminated. The
// read stops at the larger bound it needs; the trace allowance only
// bounds memory (an equivalent mutant, as more read changes nothing).
func (s *Service) returned(cfg *Reports, qid queue.QueueID, full bool) (hdr, orig []byte, reason string) {
	ctx, cancel := s.decide()
	defer cancel()

	rc, size, _, err := s.cfg.Store.ReportContent(ctx, qid)
	if errors.Is(err, queue.ErrNoReport) {
		return nil, nil, "report.content_gone"
	}

	if err != nil {
		return nil, nil, "store"
	}

	defer rc.Close()

	limit := int64(maxReturnedHeader + 4)
	if full && size <= cfg.MaxFull+maxTrace {
		limit = max(limit, size)
	}

	b, err := io.ReadAll(io.LimitReader(rc, limit))
	if err != nil {
		return nil, nil, "store"
	}

	t := traceEnd(b)
	if full && int64(len(b)) == size && int64(len(b)-t) <= cfg.MaxFull {
		return nil, b[t:], ""
	}

	// Both returns omit cleanup's trace field.
	if h := headerSection(b); h != nil {
		return h[t:], nil, ""
	}

	return nil, nil, ""
}

// headerSection returns the header section of b with cleanup's
// boundary: it ends before the first empty line or before the first line
// that is neither a field nor a continuation; nil when no boundary lies
// within maxReturnedHeader. The empty line is not
// part of the header section (RFC 5322 §2.1, RFC 6522 §4): a
// text/rfc822-headers part that carries it has a body separator, and
// dkim2d verifies only header-only framing (WP-7c5b finding F2).
//
// The content starts with the trace field cleanup prepended; the scan
// treats it as a field of its own, so a continuation line right after it
// belongs to the message, which cleanup scanned without it.
func headerSection(b []byte) []byte {
	started := false
	off := traceEnd(b)

	for off < len(b) && off < maxReturnedHeader {
		end := bytes.Index(b[off:], []byte("\r\n"))
		if end < 0 {
			return nil
		}

		line := b[off : off+end]
		next := off + end + 2

		switch {
		case len(line) == 0:
			if next > maxReturnedHeader {
				return nil
			}

			return b[:off]
		case (line[0] == ' ' || line[0] == '\t') && started:
		case fieldLine(line):
			started = true
		default:
			return b[:off]
		}

		off = next
	}

	return nil
}

// traceEnd is the offset after cleanup's trace field, which ends with
// the date line after the clause that closes with ';' (cleanup's
// received.go); 0 when the content does not start with one.
func traceEnd(b []byte) int {
	if !bytes.HasPrefix(b, []byte("Received:")) {
		return 0
	}

	off := 0

	for range 4 {
		end := bytes.Index(b[off:], []byte("\r\n"))
		if end < 0 {
			return 0
		}

		line := b[off : off+end]
		off += end + 2

		if bytes.HasSuffix(line, []byte(";")) {
			if date := bytes.Index(b[off:], []byte("\r\n")); date >= 0 && off < len(b) && b[off] == '\t' {
				return off + date + 2
			}

			return 0
		}
	}

	return 0
}

// fieldLine reports a line that starts a header field: a name of
// printable ASCII without colon, then a colon.
func fieldLine(line []byte) bool {
	i := bytes.IndexByte(line, ':')
	if i < 1 {
		return false
	}

	for _, c := range line[:i] {
		if c < 33 || c > 126 {
			return false
		}
	}

	return true
}

// HoldDigest sends the postmaster the digest of the hold area (M13.1) and
// returns a fixed reason when it did not. The digest has the null reverse-path
// and belongs to no job, so its own failure causes neither a report nor
// another digest.
func (s *Service) HoldDigest(ctx context.Context, n dsn.HoldNotice) string {
	cfg := s.reportsOf(ctx)
	if cfg == nil || cfg.Postmaster == "" {
		return "digest.no_destination"
	}

	n.Hostname, n.To = cfg.Hostname, cfg.Postmaster

	b, err := dsn.BuildHoldNotice(n)
	if err != nil {
		return "digest.invalid_destination"
	}

	route, ok := cfg.Route(cfg.Postmaster)
	if !ok {
		return "digest.no_route"
	}

	_, reason := s.submitReport(ctx, cfg.Postmaster, route, nil, b, false)

	return reason
}

// keptWith is what scanners kept with the message a report is about: the dsn
// stage sees it again (draft-03 §5.8, M14).
func (s *Service) keptWith(ctx context.Context, link *queuewire.ReportOf) string {
	if link == nil {
		return ""
	}

	j, _, err := s.cfg.Store.Job(ctx, queue.QueueID(link.QueueID))
	if err != nil {
		return ""
	}

	return j.Env.HookData
}

// submitReport hands the report to cleanup's system path and returns the
// report's queue ID, or a fixed reason when it was not published.
func (s *Service) submitReport(ctx context.Context, to, route string, link *queuewire.ReportOf, b dsn.Built, requireTLS bool) (string, string) {
	cfg := s.reportsOf(ctx)
	timeout := cfg.Timeout

	if timeout == 0 {
		timeout = 2 * time.Minute
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	c, err := ipc.Dial(ctx, cfg.CleanupSocket, timeout, cfg.CleanupUID)
	if err != nil {
		return "", "report.cleanup_unavailable"
	}
	defer c.Close()

	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)

	if _, err := ipc.ClientHandshake(c, time.Now(), timeout, ipc.Hello{Role: cleanupwire.RoleQueue, Instance: s.cfg.Instance, Generation: s.cfg.Generation}); err != nil {
		return "", "report.cleanup_refused"
	}

	begin := cleanupwire.Begin{
		HookData:   s.keptWith(ctx, link),
		Trace:      timing.FromContext(ctx).String(),
		Recipients: []cleanupwire.Recipient{{Original: to, Effective: to, Route: route}},
		// A report to a UTF-8 sender is an SMTPUTF8 message (RFC 6533;
		// M3.6 WP-3c).
		EightBit: b.EightBit, SMTPUTF8: b.UTF8, RequireTLS: requireTLS, Report: link, Notice: link == nil, Deadline: deadline,
	}

	if err := writeFlush(c, cleanupwire.OpBegin, begin); err != nil {
		return "", "report.cleanup_lost"
	}

	if m, err := c.ReadMessage(); err != nil || m.Op != cleanupwire.OpReady {
		return "", "report.cleanup_refused"
	}

	sum := sha256.Sum256(b.Content)

	if err := c.WriteContent(b.Content); err != nil {
		return "", "report.cleanup_lost"
	}

	if err := writeFlush(c, cleanupwire.OpEnd, cleanupwire.End{Length: int64(len(b.Content)), SHA256: hex.EncodeToString(sum[:])}); err != nil {
		return "", "report.cleanup_lost"
	}

	m, err := c.ReadMessage()
	if err != nil {
		return "", "report.cleanup_lost"
	}

	var rel cleanupwire.Released
	if m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		return "", fmt.Sprintf("report.cleanup_%s", replyName(m.Op))
	}

	return rel.QueueID, ""
}

// replyName is a fixed name of a cleanup reply for a reason key.
func replyName(op string) string {
	if op == cleanupwire.OpAborted || op == cleanupwire.OpError {
		return op
	}

	return "unexpected"
}

func writeFlush(c *ipc.Conn, op string, body any) error {
	if err := c.WriteMessage(op, body); err != nil {
		return err
	}

	return c.Flush()
}

// doubleBounce answers a generated report that failed: an administrative
// alert to the configured destination, or the discard log when there is
// none or when the failed object is itself an alert, which never causes
// another alert (ARCHITECTURE "Administrative double-bounce alert").
func (s *Service) doubleBounce(ctx context.Context, qid queue.QueueID, j queue.Job) string {
	cfg := s.reportsOf(ctx)
	a := dsn.Alert{Hostname: cfg.Hostname, To: cfg.DoubleBounce, QueueID: string(qid), Original: string(j.Env.Report.QueueID), Now: s.cfg.Clock.Now()}

	var idx []int

	for i, info := range j.Rcpts {
		if info.ReportPending && len(idx) < maxReportRecipients {
			idx = append(idx, i)
			a.Recipients = append(a.Recipients, dsn.Recipient{Final: j.Env.Recipients[i].Effective, Code: info.Code, Enhanced: info.Enhanced, Reason: info.Reason})
		}
	}

	if len(idx) == 0 {
		return ""
	}

	if j.Env.Report.Alert {
		return s.dropAll(qid, j, "alert", a.Recipients[0].Reason)
	}

	// Only an undeliverable bounce (a final report) is alerted; an
	// undeliverable delay notice or expanded report is routine and only
	// logged.
	if j.Env.Report.Delayed || j.Env.Report.Expanded {
		return s.dropAll(qid, j, "report", "notice_undeliverable")
	}

	if cfg.DoubleBounce == "" {
		return s.dropAll(qid, j, "report", "no_destination")
	}

	// A destination the alert cannot carry never will: discard at once,
	// whatever its route.
	built, err := dsn.BuildAlert(a)
	if errors.Is(err, dsn.ErrInvalid) {
		return s.dropAll(qid, j, "report", "invalid_destination")
	}

	if err != nil {
		return "report.invalid"
	}

	route, ok := cfg.Route(cfg.DoubleBounce)
	if !ok {
		return "report.no_route"
	}

	rel, reason := s.submitReport(ctx, cfg.DoubleBounce, route, &queuewire.ReportOf{QueueID: string(qid), Recipients: idx, Alert: true}, built, false)
	if reason != "" {
		return reason
	}

	if cfg.OnReport != nil {
		cfg.OnReport(GeneratedReport{Original: qid, Report: rel, Recipients: len(idx)})
	}

	return ""
}

// dropAll ends every report obligation of a job without a publication
// and logs the discard once; it returns a fixed reason when the store
// refused, so the attempt is repeated.
func (s *Service) dropAll(qid queue.QueueID, j queue.Job, kind, reason string) string {
	for _, k := range []reportKind{kindFinal, kindExpanded, kindDelayed} {
		for {
			// The zero time takes open recipients past their lifetime
			// too.
			var r dsn.Report

			idx := reportRecipients(j, &r, time.Time{}, k, nil)
			if len(idx) == 0 {
				break
			}

			ctx, cancel := s.decide()
			err := s.cfg.Store.DropReports(ctx, queue.ReportOf{QueueID: qid, Recipients: idx, Delayed: k == kindDelayed, Expanded: k == kindExpanded})

			cancel()

			if err != nil {
				if errors.Is(err, queue.ErrFailed) {
					s.failed(err)
				}

				return "store"
			}

			// Only the kind dropped: a recipient may carry several.
			for _, i := range idx {
				switch k {
				case kindFinal:
					j.Rcpts[i].ReportPending = false
				case kindExpanded:
					j.Rcpts[i].ExpandPending = false
				case kindDelayed:
					j.Rcpts[i].DelayPending = false
				}
			}
		}
	}

	if cb := s.reports().OnDiscard; cb != nil {
		cb(Discarded{Kind: kind, QueueID: qid, Reason: reason})
	}

	return ""
}

// reportsKey carries the report settings one report generation pinned.
type reportsKey struct{}

// reportsOf is the report settings ctx pinned, else the current ones.
func (s *Service) reportsOf(ctx context.Context) *Reports {
	if r, ok := ctx.Value(reportsKey{}).(*Reports); ok {
		return r
	}

	return s.reports()
}
