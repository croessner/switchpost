package service

import (
	"context"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// Advisor runs the queue role's Lua rows (M7.1, ARCHITECTURE "Reports and
// additional advisory functions"). An answer is already checked against
// the binding's grants and the configured classes, profiles and bounds;
// no answer, a failure included, keeps the queue manager's own decision.
type Advisor interface {
	// Classify suggests the delivery class of a job before its first
	// commit; empty for none.
	Classify(ctx context.Context, env queue.Envelope, length int64) string
	// Retry suggests a wider spacing for a known temporary failure.
	Retry(ctx context.Context, f Failure) *queue.RetryProfile
	// Pace suggests a temporary reduction of the local rate to a failing
	// recipient domain.
	Pace(ctx context.Context, f Failure) *queuewire.Brake
	// DeferReport reports whether one report's production waits.
	DeferReport(ctx context.Context, r ReportFacts) bool
	// ReportResult observes a recorded report outcome.
	ReportResult(r ReportFacts)
	// Has reports whether a row has a binding, so what only the advice
	// needs is read or counted only then.
	Has(stage string) bool
}

// Failure is a recorded or reported temporary failure of one recipient.
type Failure struct {
	QID    queue.QueueID
	Route  string
	Bound  bool
	Domain string
	Result queue.Result
	// Attempts and Consecutive count this failure too; Remaining is the
	// lifetime left.
	Attempts, Consecutive int64
	Remaining             time.Duration
	// Recent counts the failures at the route and domain within
	// recentWindow, this one included.
	Recent int64
}

// ReportFacts describes one generated report.
type ReportFacts struct {
	Kind     string
	Original queue.QueueID
	Return   string
	Bytes    int64
	Results  []ReportResult
}

// ReportResult is one recipient's part of a report.
type ReportResult struct {
	Recipient int
	Class     string
	Final     bool
	Code      int
	Enhanced  string
}

// maxAdvice bounds the calls one attempt's report makes per row: distinct
// failures beyond it keep the normal decision.
const maxAdvice = 16

// adviceTime bounds the calls of one row for one attempt's report: the
// worker's lease must outlast them.
const adviceTime = 2 * time.Second

// recentWindow is the span of Failure.Recent; maxRecent bounds the
// counted failures of one destination and maxDestinations the table,
// which starts empty after a restart.
const (
	recentWindow    = 10 * time.Minute
	maxRecent       = 1000
	maxDestinations = 10000
)

// destination is a route and recipient domain.
type destination struct{ route, domain string }

// recentFailures counts the failures per destination; the caller holds
// Service.recentMu.
type recentFailures map[destination][]time.Time

// add records a failure and returns the count within the window.
func (r recentFailures) add(d destination, now time.Time) int64 {
	if len(r) >= maxDestinations && r[d] == nil {
		for k, ts := range r {
			if !ts[len(ts)-1].After(now.Add(-recentWindow)) {
				delete(r, k)
			}
		}

		if len(r) >= maxDestinations {
			return 1
		}
	}

	ts := r[d]
	if i := slices.IndexFunc(ts, func(t time.Time) bool { return t.After(now.Add(-recentWindow)) }); i >= 0 {
		ts = ts[i:]
	} else {
		ts = nil
	}

	if len(ts) == maxRecent {
		ts = ts[1:]
	}

	r[d] = append(slices.Clip(ts), now)

	return int64(len(r[d]))
}

// temporary reports a result that is a known temporary failure at the
// destination: an attempt was made and no handoff is in doubt.
func temporary(r queue.Result) bool {
	return r.Outcome == queue.OutcomeDeferred && !queue.NoAttempt(r.Reason) && r.Reason != queue.ReasonHeld
}

// advised reports results the retry or pace row would see.
func (s *Service) advised(res []queue.Result) bool {
	return s.cfg.Advice != nil && slices.ContainsFunc(res, temporary) && (s.cfg.Advice.Has("queue.retry") || s.cfg.Advice.Has("queue.pace"))
}

// failures describes the temporary failures among res, one per distinct
// diagnostic, domain and count, with the results each stands for; skip
// leaves one out.
func (s *Service) failures(j queue.Job, route string, res []queue.Result, skip func(int) bool) ([]Failure, [][]int) {
	type key struct {
		domain, enhanced, reason string
		code                     int
		attempts, consecutive    int64
		bound                    bool
	}

	var (
		out  []Failure
		used [][]int
		seen = map[key]int{}
		now  = s.cfg.Clock.Now()
	)

	for i, r := range res {
		if !temporary(r) || skip(i) || r.Recipient < 0 || r.Recipient >= len(j.Rcpts) {
			continue
		}

		info := j.Rcpts[r.Recipient]
		k := key{queue.Domain(j.Env.Recipients[r.Recipient].Effective), r.Enhanced, r.Reason, r.Code, info.Attempts, info.Failures + 1, info.Binding != ""}

		if n, ok := seen[k]; ok {
			used[n] = append(used[n], i)

			continue
		}

		if len(out) == maxAdvice {
			continue
		}

		f := Failure{QID: queue.QueueID(j.QID), Route: route, Bound: k.bound, Domain: k.domain, Result: r, Attempts: k.attempts, Consecutive: k.consecutive}
		if !info.Expires.IsZero() {
			f.Remaining = max(info.Expires.Sub(now), 0)
		}

		seen[k] = len(out)
		out, used = append(out, f), append(used, []int{i})
	}

	return out, used
}

// spaced returns res with the retry profiles the advice named. A failure
// soft bounce made temporary is the queue's own decision and takes none.
func (s *Service) spaced(ctx context.Context, j queue.Job, route string, res []queue.Result, soft []bool) []queue.Result {
	if s.cfg.Advice == nil || !s.cfg.Advice.Has("queue.retry") {
		return res
	}

	ctx, cancel := context.WithTimeout(ctx, adviceTime)
	defer cancel()

	// A known next time stands as it is.
	facts, used := s.failures(j, route, res, func(i int) bool { return i < len(soft) && soft[i] || !res[i].NotBefore.IsZero() })

	var out []queue.Result

	for n, f := range facts {
		p := s.cfg.Advice.Retry(ctx, f)
		if p == nil {
			continue
		}

		if out == nil {
			out = slices.Clone(res)
		}

		for _, i := range used[n] {
			out[i].Profile = p
		}
	}

	if out == nil {
		return res
	}

	return out
}

// brakes asks for a rate reduction once per failing domain, after the
// failure is recorded.
func (s *Service) brakes(ctx context.Context, j queue.Job, route string, res []queue.Result) []queuewire.Brake {
	if s.cfg.Advice == nil || !s.cfg.Advice.Has("queue.pace") {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, adviceTime)
	defer cancel()

	facts, _ := s.failures(j, route, res, func(int) bool { return false })
	now := s.cfg.Clock.Now()
	asked := map[string]bool{}

	var out []queuewire.Brake

	for _, f := range facts {
		if asked[f.Domain] {
			continue
		}

		asked[f.Domain] = true

		s.recentMu.Lock()
		if s.recent == nil {
			s.recent = recentFailures{}
		}

		f.Recent = s.recent.add(destination{route, f.Domain}, now)
		s.recentMu.Unlock()

		if b := s.cfg.Advice.Pace(ctx, f); b != nil {
			out = append(out, *b)
		}
	}

	return out
}

// reasonAdvised is a report whose production dsn.prepare deferred.
const reasonAdvised = "report.lua_deferred"

// maxReportAdvice bounds how long dsn.prepare may defer one report from
// its first failure: after it the report is produced without the row, so
// a script never suppresses a mandatory one.
const maxReportAdvice = time.Hour

// reportHeld asks dsn.prepare before a report is rendered.
func (s *Service) reportHeld(ctx context.Context, qid queue.QueueID, j queue.Job, k reportKind, idx []int, ret string) bool {
	if s.cfg.Advice == nil {
		return false
	}

	if waited, _ := ctx.Value(waitedKey{}).(time.Duration); waited >= maxReportAdvice {
		return false
	}

	f := ReportFacts{Kind: k.String(), Original: qid, Return: ret, Bytes: j.Len}

	for _, i := range idx {
		r := j.Rcpts[i]
		f.Results = append(f.Results, ReportResult{Recipient: i, Class: string(r.State), Final: r.State.Final(), Code: r.Code, Enhanced: r.Enhanced})
	}

	return s.cfg.Advice.DeferReport(ctx, f)
}

// waitedKey carries how long a report's production has failed.
type waitedKey struct{}

// reportDone tells dsn.result about the recorded outcome of a generated
// report's delivery; an administrative alert is no report.
func (s *Service) reportDone(j queue.Job, res []queue.Result) {
	of := j.Env.Report
	if s.cfg.Advice == nil || of == nil || of.Alert {
		return
	}

	f := ReportFacts{Kind: reportKindName(of), Original: of.QueueID, Return: of.Return, Bytes: j.Len}

	for _, r := range res {
		if r.Recipient >= 0 && r.Recipient < len(j.Rcpts) {
			f.Results = append(f.Results, ReportResult{Recipient: r.Recipient, Class: string(r.Outcome), Final: j.Rcpts[r.Recipient].State.Final(), Code: r.Code, Enhanced: r.Enhanced})
		}
	}

	s.cfg.Advice.ReportResult(f)
}
