package service

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

// ReportSigner signs a generated report: the DKIM2 daemon's SwitchPost
// DSN route (*dkim2.Client).
type ReportSigner interface {
	SignReport(ctx context.Context, msg []byte, rcpt, tenant string) (dkim2.Result, error)
}

// ReportSigning has the report generator sign every failure, success,
// delay and expansion report before it submits it (dkim2.sign_reports,
// M3.5 WP-7c4a). Only the queue manager holds the DSN capability: the
// generator, not a delivery worker, attests its own output (ARCHITECTURE
// "DKIM2 and the DSN return path").
type ReportSigning struct {
	Signer ReportSigner
	Tenant string
	// MessageBytes is the largest report signed; 0 means 32 MiB. Budget
	// bounds what signing holds; nil is unbounded (tests).
	MessageBytes int64
	Budget       *dkim2.Budget
	// OnUnsigned logs a report that leaves unsigned, with the reason;
	// fault marks a signing failure rather than the daemon's decision. It
	// receives no content.
	OnUnsigned func(qid queue.QueueID, reason string, fault bool)

	mu sync.Mutex
	// failed is when signing a job's report first failed; down is when
	// the daemon may be asked again after an outage (BS2).
	failed map[signKey]time.Time
	pruned time.Time
	down   time.Time
}

// signKey names one pending report: a job's obligation of one kind, so
// a delay notice's failures never count for the failure report that
// follows it.
type signKey struct {
	qid  queue.QueueID
	kind reportKind
}

// signPause is how long the generator leaves the daemon alone after an
// outage, so a hung daemon costs one timeout, not one per report.
// A variable for the tests.
var signPause = 30 * time.Second

// signFailing is how long signing a job's report may fail before the
// report leaves unsigned: the generator's longest backoff. A variable
// for the tests.
var signFailing = reportBackoffMax

// failing records a signing failure of qid's report and reports whether
// signing has failed for signFailing; done forgets the job.
func (g *ReportSigning) failing(key signKey, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.failed == nil {
		g.failed = map[signKey]time.Time{}
	}

	since, ok := g.failed[key]
	if !ok {
		g.failed[key], since = now, now
	}

	// Reports whose obligation ended while failing are forgotten after a
	// day, in a scan at most once an hour.
	if now.Sub(g.pruned) >= time.Hour {
		g.pruned = now

		for k, t := range g.failed {
			if now.Sub(t) > 24*time.Hour {
				delete(g.failed, k)
			}
		}
	}

	return now.Sub(since) >= signFailing
}

func (g *ReportSigning) done(key signKey) {
	g.mu.Lock()
	defer g.mu.Unlock()

	delete(g.failed, key)
}

// paused reports whether the daemon is left alone after an outage; pause
// starts that time.
func (g *ReportSigning) paused(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	return now.Before(g.down)
}

func (g *ReportSigning) pause(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.down = now.Add(signPause)
}

// reportCharge is what signing holds per report octet while the daemon
// works: the report, its base64 JSON request and the answer.
const reportCharge = 4

// reportSignWait bounds the wait for room in the working set. A
// variable for the tests.
var reportSignWait = 30 * time.Second

// defaultReportBytes is the daemon's default server.message_bytes.
const defaultReportBytes = 32 << 20

// Reasons a report is not signed now: the generator tries again later.
const (
	reasonSignUnavailable = "dkim2.unavailable"
	reasonSignRejected    = "dkim2.rejected"
	reasonSignBusy        = "dkim2.busy"
)

// signReport puts the daemon's fields on top of a built report, or
// leaves it unsigned. It returns a reason when the report waits for a
// later attempt.
//
//   - The daemon's 204 and a final refusal (reject or permerror) send the
//     report unsigned, as a classic RFC 3464 notification: the daemon's
//     default refuses every report on an original without a DKIM2
//     signature, and dropping the report would be worse than the bounce
//     without DKIM2.
//   - A report without the original or its headers, and one over the
//     daemon's limit, leave unsigned without a call.
//   - tempfail, an outage, a refused request and a busy working set
//     wait; once signing this job's report has failed for signFailing,
//     the report leaves unsigned rather than being dropped, logged as a
//     fault. After an outage the daemon is left alone for signPause.
func (s *Service) signReport(ctx context.Context, key signKey, b *dsn.Built, to string, returned bool) string {
	g := s.reportsOf(ctx).Sign
	if g == nil || g.Signer == nil {
		return ""
	}

	qid := key.qid

	unsigned := func(reason string, fault bool) string {
		g.done(key)

		if g.OnUnsigned != nil {
			g.OnUnsigned(qid, reason, fault)
		}

		return ""
	}

	wait := func(reason string) string {
		if g.failing(key, s.cfg.Clock.Now()) {
			return unsigned(reason, true)
		}

		return reason
	}

	n := int64(len(b.Content))

	switch {
	case !returned:
		// The daemon requires three parts (draft -11 §16).
		return unsigned("report.no_original", false)
	case n > cmp.Or(g.MessageBytes, defaultReportBytes):
		return unsigned(reasonDKIM2TooLarge, false)
	case g.paused(s.cfg.Clock.Now()):
		return wait(reasonSignUnavailable)
	}

	if g.Budget != nil {
		wctx, cancel := context.WithTimeout(ctx, reportSignWait)
		err := g.Budget.Acquire(wctx, reportCharge*n)

		cancel()

		if err != nil {
			return wait(reasonSignBusy)
		}

		defer g.Budget.Release(reportCharge * n)
	}

	res, err := g.Signer.SignReport(ctx, b.Content, to, g.Tenant)
	// Only unavailability pauses the daemon for every report; an invalid
	// answer concerns this report.
	if errors.Is(err, dkim2.ErrTemporary) {
		g.pause(s.cfg.Clock.Now())
	}

	fields, later, final := reportFields(res, err)

	switch {
	case later != "":
		return wait(later)
	case final != "":
		return unsigned(final, false)
	}

	g.done(key)

	b.Content = append(fields, b.Content...)

	return ""
}

// reportFields maps the daemon's answer to the fields to prepend, a
// reason to try again later, or the reason the report leaves unsigned.
func reportFields(res dkim2.Result, err error) (fields []byte, later, unsigned string) {
	switch {
	case errors.Is(err, dkim2.ErrTooLarge):
		return nil, "", reasonDKIM2TooLarge
	case errors.Is(err, dkim2.ErrRefused):
		return nil, reasonSignRejected, ""
	case err != nil:
		return nil, reasonSignUnavailable, ""
	case res.Unsigned != "":
		return nil, "", res.Unsigned
	case res.Disposition == "tempfail":
		return nil, reasonSignUnavailable, ""
	case !res.Accepted():
		// The daemon's verdict names a format fault apart from an
		// unsigned original.
		return nil, "", "dkim2.refused:" + res.Result + "/" + res.Disposition
	}

	fields, err = dkim2.Fields(res.Actions)
	if err != nil {
		return nil, reasonSignUnavailable, ""
	}

	return fields, "", ""
}

// signWaits reports a reason signReport returned to try again: the
// report's own grace runs, so the terminal path waits for its unsigned
// fallback.
func signWaits(reason string) bool {
	return reason == reasonSignUnavailable || reason == reasonSignRejected || reason == reasonSignBusy
}

// reasonDKIM2TooLarge is a report over the daemon's limit.
const reasonDKIM2TooLarge = "dkim2.too_large"
