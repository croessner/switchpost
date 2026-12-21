package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

// fakeReportSigner answers the DSN route from res and err and records
// each call.
type fakeReportSigner struct {
	res dkim2.Result
	err error

	mu    sync.Mutex
	calls []reportCall
}

type reportCall struct{ msg, rcpt, tenant string }

func (s *fakeReportSigner) SignReport(_ context.Context, msg []byte, rcpt, tenant string) (dkim2.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = append(s.calls, reportCall{string(msg), rcpt, tenant})

	return s.res, s.err
}

func (s *fakeReportSigner) seen() []reportCall {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]reportCall(nil), s.calls...)
}

var signedReport = dkim2.Result{Signed: true, Result: "pass", Disposition: "accept", Actions: []dkim2.Action{
	{Name: "Message-Instance", Value: "v=1; i=2"},
	{Name: "DKIM2-Signature", Value: "i=2; d=x.test;\tb=sig"},
}}

const signedReportFields = "Message-Instance: v=1; i=2\r\nDKIM2-Signature: i=2; d=x.test;\r\n\tb=sig\r\n"

// signedReportRound generates the failure report of a refused message
// with signer s and returns the logs and the unsigned reasons.
func signedReportRound(t *testing.T, s *fakeReportSigner, failing bool) (*fixture, *reportLog, []string) {
	t.Helper()

	return signedReportOf(t, s, failing, "Subject: synthetic\r\nX-Test: 1\r\n\r\nbody\r\n")
}

// signedReportOf is signedReportRound for the original content.
func signedReportOf(t *testing.T, s *fakeReportSigner, failing bool, content string) (*fixture, *reportLog, []string) {
	t.Helper()

	var (
		mu       sync.Mutex
		unsigned []string
	)

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.Sign = &ReportSigning{Signer: s, Tenant: "main", OnUnsigned: func(_ queue.QueueID, reason string, _ bool) {
			mu.Lock()
			defer mu.Unlock()

			unsigned = append(unsigned, reason)
		}}
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	if failing {
		defer func(d time.Duration) { signFailing = d }(signFailing)

		signFailing = 0
	}

	_, orig := in.accept(content, "b@remote.test", "c@remote.test")
	failAll(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	_ = f.svc.reportJob(context.Background(), queue.QueueID(orig), j)

	mu.Lock()
	defer mu.Unlock()

	return f, rl, append([]string(nil), unsigned...)
}

// TestReportSigned: the generator signs the built report through the
// DSN route, once, with the one recipient, and submits it with the
// daemon's fields on top of the exact bytes it signed (M3.5 WP-7c4a).
func TestReportSigned(t *testing.T) {
	s := &fakeReportSigner{res: signedReport}
	f, rl, unsigned := signedReportRound(t, s, false)

	if len(rl.reports()) != 1 || len(unsigned) != 0 {
		t.Fatalf("reports %+v, unsigned %v, errors %v", rl.reports(), unsigned, rl.errors())
	}

	calls := s.seen()
	if len(calls) != 1 || calls[0].rcpt != "a@x.test" || calls[0].tenant != "main" || !strings.Contains(calls[0].msg, "multipart/report") {
		t.Fatalf("calls %+v", calls)
	}

	// Cleanup's trace field goes above the signature, like any later
	// hop's.
	content := reportContent(t, f, rl.reports()[0].Report)

	trace, rest, ok := strings.Cut(content, "\r\n"+signedReportFields)
	if !ok || !strings.HasPrefix(trace, "Received: ") || rest != calls[0].msg {
		t.Fatalf("stored report is not the signed one:\n%q", content[:min(len(content), 300)])
	}

	checkReportContent(t, trace+"\r\n"+rest)
}

// TestReportSigningOutcomes: a 204 or a final refusal sends the report
// unsigned; tempfail and daemon failures wait, until the job's reports
// have failed long enough.
func TestReportSigningOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		res      dkim2.Result
		err      error
		failing  bool
		sent     bool
		unsigned string
	}{
		{"204", dkim2.Result{Unsigned: "unsigned_original"}, nil, false, true, "unsigned_original"},
		{"reject", dkim2.Result{Signed: true, Result: "permerror", Disposition: "reject"}, nil, false, true, "dkim2.refused:permerror/reject"},
		{"tempfail", dkim2.Result{Signed: true, Result: "temperror", Disposition: "tempfail"}, nil, false, false, ""},
		{"outage", dkim2.Result{}, errors.New("down"), false, false, ""},
		{"refused request", dkim2.Result{}, dkim2.ErrRefused, false, false, ""},
		{"too large", dkim2.Result{}, dkim2.ErrTooLarge, false, true, reasonDKIM2TooLarge},
		{"outage failing", dkim2.Result{}, errors.New("down"), true, true, reasonSignUnavailable},
		{"tempfail failing", dkim2.Result{Signed: true, Result: "temperror", Disposition: "tempfail"}, nil, true, true, reasonSignUnavailable},
		{"bad fields", dkim2.Result{Signed: true, Result: "pass", Disposition: "accept", Actions: []dkim2.Action{{Name: "DKIM2-Signature"}}}, nil, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &fakeReportSigner{res: tc.res, err: tc.err}
			f, rl, unsigned := signedReportRound(t, s, tc.failing)

			if got := len(rl.reports()) == 1; got != tc.sent {
				t.Fatalf("sent %v, reports %+v", got, rl.reports())
			}

			if tc.unsigned == "" && len(unsigned) != 0 || tc.unsigned != "" && (len(unsigned) != 1 || unsigned[0] != tc.unsigned) {
				t.Fatalf("unsigned %v", unsigned)
			}

			if tc.sent {
				if content := reportContent(t, f, rl.reports()[0].Report); strings.Contains(content, "Message-Instance:") {
					t.Fatalf("unsigned report carries fields")
				}
			}
		})
	}
}

// TestSignReportLimits: a report without the original or its headers
// and one over the limit leave unsigned without a call; a busy working
// set waits; the budget is returned after the call.
func TestSignReportLimits(t *testing.T) {
	s := &fakeReportSigner{res: signedReport}
	b := dkim2.NewBudget(1 << 20)
	svc := &Service{cfg: Config{Clock: clock.System{}, Reports: &Reports{Sign: &ReportSigning{Signer: s, MessageBytes: 100, Budget: b}}}}
	small := func() *dsn.Built { return &dsn.Built{Content: []byte(strings.Repeat("x", 50))} }

	if r := svc.signReport(context.Background(), signKey{qid: "Q"}, small(), "a@x.test", false); r != "" || len(s.seen()) != 0 {
		t.Fatalf("no original: %q, %d calls", r, len(s.seen()))
	}

	if r := svc.signReport(context.Background(), signKey{qid: "Q"}, &dsn.Built{Content: make([]byte, 101)}, "a@x.test", true); r != "" || len(s.seen()) != 0 {
		t.Fatalf("too large: %q, %d calls", r, len(s.seen()))
	}

	got := small()
	if r := svc.signReport(context.Background(), signKey{qid: "Q"}, got, "a@x.test", true); r != "" || !strings.HasPrefix(string(got.Content), signedReportFields) || b.Free() != 1<<20 {
		t.Fatalf("signed: %q, %q, free %d", r, got.Content, b.Free())
	}

	defer func(w time.Duration) { reportSignWait = w }(reportSignWait)

	reportSignWait = 10 * time.Millisecond

	if err := b.Acquire(context.Background(), 1<<20); err != nil {
		t.Fatal(err)
	}

	if r := svc.signReport(context.Background(), signKey{qid: "Q"}, small(), "a@x.test", true); r != reasonSignBusy {
		t.Fatalf("busy: %q", r)
	}
}

// TestReportNothingReturned: a report that returns neither the original
// nor its headers (an unterminated header section) has two parts, which
// the daemon refuses: it leaves unsigned without a call.
func TestReportNothingReturned(t *testing.T) {
	s := &fakeReportSigner{res: signedReport}

	_, rl, unsigned := signedReportOf(t, s, false, "Subject: synthetic\r\n")
	if len(rl.reports()) != 1 || len(s.seen()) != 0 || len(unsigned) != 1 || unsigned[0] != "report.no_original" {
		t.Fatalf("reports %+v, calls %d, unsigned %v", rl.reports(), len(s.seen()), unsigned)
	}
}

// TestSignFailingOwn: only signing failures count towards sending a
// report unsigned, and a success forgets them; after an outage the
// daemon is left alone for signPause (BS2).
func TestSignFailingOwn(t *testing.T) {
	fc := &stepClock{now: time.Unix(1000, 0)}
	s := &fakeReportSigner{err: dkim2.ErrTemporary}

	var faults []string

	g := &ReportSigning{Signer: s, OnUnsigned: func(_ queue.QueueID, reason string, fault bool) {
		if fault {
			faults = append(faults, reason)
		}
	}}
	svc := &Service{cfg: Config{Clock: fc, Reports: &Reports{Sign: g}}}
	sign := func() string {
		return svc.signReport(context.Background(), signKey{qid: "Q"}, &dsn.Built{Content: []byte("r")}, "a@x.test", true)
	}

	if r := sign(); r != reasonSignUnavailable || len(s.seen()) != 1 {
		t.Fatalf("first outage: %q, %d calls", r, len(s.seen()))
	}

	// Within the pause the daemon is not asked.
	fc.now = fc.now.Add(signPause / 2)

	if r := sign(); r != reasonSignUnavailable || len(s.seen()) != 1 {
		t.Fatalf("paused: %q, %d calls", r, len(s.seen()))
	}

	// A success forgets the failure.
	fc.now = fc.now.Add(signPause)
	s.err, s.res = nil, signedReport

	if r := sign(); r != "" || len(s.seen()) != 2 {
		t.Fatalf("recovered: %q, %d calls", r, len(s.seen()))
	}

	s.err = dkim2.ErrTemporary
	fc.now = fc.now.Add(signFailing)

	if r := sign(); r != reasonSignUnavailable || len(faults) != 0 {
		t.Fatalf("fresh failure after a success: %q, faults %v", r, faults)
	}

	fc.now = fc.now.Add(signFailing)

	if r := sign(); r != "" || len(faults) != 1 {
		t.Fatalf("long failure: %q, faults %v", r, faults)
	}
}

// stepClock is a clock the test moves; its timers never fire.
type stepClock struct {
	clock.System

	now time.Time
}

func (c *stepClock) Now() time.Time { return c.now }

// TestSignGraceBeforeCutoff: a report past the DSN lifetime whose
// signing just failed is not discarded; its own grace runs, then it
// leaves unsigned.
func TestSignGraceBeforeCutoff(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	s := &fakeReportSigner{err: dkim2.ErrTemporary}
	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
		r.Sign = &ReportSigning{Signer: s}
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || discarded.Load() != nil || len(rl.reports()) != 0 {
		t.Fatalf("discarded during the signing grace: %+v, %+v", j.Rcpts[0], discarded.Load())
	}

	f.clk.Advance(signFailing + signPause)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if len(rl.reports()) != 1 || discarded.Load() != nil {
		t.Fatalf("after the grace: reports %+v, discarded %+v, errors %v", rl.reports(), discarded.Load(), rl.errors())
	}
}

// TestSignHistoryPerReport: failures of a job's delay notice do not
// count for its failure report, and an invalid answer does not pause
// the daemon for other reports.
func TestSignHistoryPerReport(t *testing.T) {
	fc := &stepClock{now: time.Unix(1000, 0)}
	s := &fakeReportSigner{err: dkim2.ErrContract}
	g := &ReportSigning{Signer: s}
	svc := &Service{cfg: Config{Clock: fc, Reports: &Reports{Sign: g}}}
	sign := func(k reportKind) string {
		return svc.signReport(context.Background(), signKey{"Q", k}, &dsn.Built{Content: []byte("r")}, "a@x.test", true)
	}

	if r := sign(kindDelayed); r != reasonSignUnavailable {
		t.Fatalf("delay notice: %q", r)
	}

	fc.now = fc.now.Add(signFailing)

	if r := sign(kindFinal); r != reasonSignUnavailable || len(s.seen()) != 2 {
		t.Fatalf("failure report: %q, %d calls", r, len(s.seen()))
	}

	// No pause after an invalid answer: the daemon is asked again.
	if r := sign(kindFinal); r != reasonSignUnavailable || len(s.seen()) != 3 {
		t.Fatalf("after an invalid answer: %q, %d calls", r, len(s.seen()))
	}
}
