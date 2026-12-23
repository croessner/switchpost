package service

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/cleanup"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

// reportLog records the reports and errors of a report fixture.
type reportLog struct {
	mu   sync.Mutex
	got  []GeneratedReport
	errs []string
}

func (l *reportLog) reports() []GeneratedReport {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.got)
}

func (l *reportLog) errors() []string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.errs)
}

// reportFixture adds a real cleanup in front of the fixture's ingest
// socket and restarts the service with the reports enabled, so the
// report loop runs too. route nil routes senders at
// x.test.
func reportFixture(t *testing.T, route func(string) (string, bool)) (*fixture, *reportLog) {
	t.Helper()

	return reportFixtureWith(t, route, nil)
}

// reportFixtureWith is reportFixture with an edit of the report
// configuration before the service starts.
func reportFixtureWith(t *testing.T, route func(string) (string, bool), edit func(*Reports)) (*fixture, *reportLog) {
	t.Helper()

	f := newFixture(t, Limits{})
	sock := filepath.Join(f.run, "cl.sock")

	svc, err := cleanup.New(cleanup.Config{
		Instance: "mx1", Hostname: "mx.example.test", QueueSocket: f.ingestP, QueueUID: ipc.ServerUID(-1),
		Parallel: 2, Waiting: 2, Wait: time.Second, MaxConcurrent: 2, MaxRecipients: 10, HandoffTimeout: 5 * time.Second,
		OnError: func(string, error) {},
	})
	if err != nil {
		t.Fatal(err)
	}

	l, err := ipc.Listen(ipc.ListenConfig{Path: sock})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = svc.Run(ctx, l)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	if route == nil {
		route = func(addr string) (string, bool) { return "relay", strings.HasSuffix(addr, "@x.test") }
	}

	rl := &reportLog{}
	f.wrap = func(st queue.Store) queue.Store { return cleanupTime{st, f} }

	f.stop()
	f.reports = &Reports{
		Hostname: "mx.example.test", CleanupSocket: sock, CleanupUID: ipc.ServerUID(-1), Timeout: 10 * time.Second, Route: route,
		OnReport: func(r GeneratedReport) {
			rl.mu.Lock()
			defer rl.mu.Unlock()

			rl.got = append(rl.got, r)
		},
		OnError: func(_ queue.QueueID, reason string) {
			rl.mu.Lock()
			defer rl.mu.Unlock()

			rl.errs = append(rl.errs, reason)
		},
	}

	if edit != nil {
		edit(f.reports)
	}

	f.start()

	return f, rl
}

// failAll fails the first two recipients of qid with 550 5.1.1 and
// delivers the others.
func failAll(t *testing.T, f *fixture, qid string) {
	t.Helper()

	for _, c := range f.store.Candidates(10) {
		if string(c.QID) != qid {
			continue
		}

		l, err := f.store.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		var res []queue.Result

		for _, r := range l.Rcpts {
			// The recipient past the second is delivered.
			if r > 1 {
				res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeDelivered, Code: 250})

				continue
			}

			res = append(res, queue.Result{Recipient: r, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"})
		}

		if err := f.store.Report(queue.Token(l.Token), res); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFailureReport (M3.5 WP-2): the queue manager reports a final
// failure to the envelope sender through cleanup's system path, with the
// null reverse-path; the publication discharges the obligation, so a
// second round sends nothing.
func TestFailureReport(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\nX-Test: 1\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test", "d@remote.test")
	failAll(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || len(rl.errors()) != 0 || rl.reports()[0].Original != queue.QueueID(orig) || rl.reports()[0].Recipients != 2 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	j, _ := f.store.Job(queue.QueueID(orig))
	if j.Rcpts[0].ReportPending || j.Rcpts[1].ReportPending || !j.ContentReleased {
		t.Fatalf("original after the report: %+v released %v", j.Rcpts, j.ContentReleased)
	}

	rj, ok := f.store.Job(queue.QueueID(rl.reports()[0].Report))
	if !ok || rj.Env.From != "" || len(rj.Env.Recipients) != 1 || rj.Env.Recipients[0].Effective != "a@x.test" || rj.Env.Recipients[0].Route != "relay" || !headersReturned(rj.Env.Report) {
		t.Fatalf("report job %+v", rj.Env)
	}

	checkReportContent(t, reportContent(t, f, rl.reports()[0].Report))

	checkMade(t, rj.Env.Provenance)

	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatalf("second round reported again: %+v", rl.reports())
	}
}

// checkMade: a report is recorded as one.
func checkMade(t *testing.T, provenance string) {
	t.Helper()

	if p, ok := queuewire.DecodeProvenance(provenance); !ok || p.Accepted == nil || p.Accepted.Origin != "system" || p.Accepted.Kind != "report" {
		t.Errorf("provenance of the report %q", provenance)
	}
}

// TestFailureReportUTF8 (RFC 6533, M3.6 WP-3c): a failure of an
// SMTPUTF8 message to a UTF-8 sender is reported as an SMTPUTF8 message:
// cleanup's system path takes the UTF-8 recipient, the report job keeps
// the parameter and the UTF-8 header mark, and the UTF-8 recipient is
// named with the utf-8 type.
func TestFailureReportUTF8(t *testing.T) {
	f, rl := reportFixture(t, func(string) (string, bool) { return "relay", true })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	e := wireEnv("\u00f6@remote.test", "c@remote.test")
	e.From, e.SMTPUTF8 = "j\u00f6rg@x.test", true
	e.Recipients[0].Original, e.Recipients[0].Effective = "\u00f6@remote.test", "\u00f6@remote.test"

	_, orig := in.acceptEnv("Subject: Gr\u00fc\u00dfe\r\n\r\nbody\r\n", e)
	failAll(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || len(rl.errors()) != 0 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	rj, ok := f.store.Job(queue.QueueID(rl.reports()[0].Report))
	if !ok || !rj.Env.SMTPUTF8 || !rj.Env.UTF8Header || rj.Env.Recipients[0].Effective != "j\u00f6rg@x.test" {
		t.Fatalf("report job %+v", rj.Env)
	}

	got := reportContent(t, f, rl.reports()[0].Report)
	for _, want := range []string{"To: <j\u00f6rg@x.test>\r\n", "Final-Recipient: utf-8; \\x{F6}@remote.test\r\n", "Content-Type: message/global-headers\r\nContent-Transfer-Encoding: 8bit\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

// TestFailureReportIDNSender (RFC 6531 §3.2): a
// sender with an ASCII local part at a U-label domain gets an ASCII
// report addressed to the A-label, so a hop without SMTPUTF8 takes it.
func TestFailureReportIDNSender(t *testing.T) {
	f, rl := reportFixture(t, func(string) (string, bool) { return "relay", true })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	e := wireEnv("b@remote.test")
	e.From, e.SMTPUTF8 = "user@b\u00fccher.test", true

	_, orig := in.acceptEnv("Subject: plain\r\n\r\nbody\r\n", e)
	failAll(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || len(rl.errors()) != 0 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	rj, ok := f.store.Job(queue.QueueID(rl.reports()[0].Report))
	if !ok || rj.Env.SMTPUTF8 || rj.Env.UTF8Header || rj.Env.Recipients[0].Effective != "user@xn--bcher-kva.test" {
		t.Fatalf("report job %+v", rj.Env)
	}

	if got := reportContent(t, f, rl.reports()[0].Report); !strings.Contains(got, "To: <user@xn--bcher-kva.test>\r\n") {
		t.Fatalf("report %q", got)
	}
}

// TestReturnOriginalGlobal (RFC 6533 §4.2): a full
// return is message/global only when the header section, found with
// cleanup's field rules, has non-ASCII octets; a first line without a
// colon starts the body.
func TestReturnOriginalGlobal(t *testing.T) {
	for _, tc := range []struct {
		content, want string
	}{
		{"Subject: a\r\nGr\u00fc\u00dfe no colon\r\n", "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n"},
		{"Subject: Gr\u00fc\u00dfe\r\n\r\nbody\r\n", "Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n"},
	} {
		f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.ReturnFull, r.MaxFull = true, 1<<20 })
		in := f.dial(f.ingestP, queuewire.RoleCleanup)

		_, orig := in.accept(tc.content, "b@remote.test")
		failAll(t, f, orig)

		rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
		f.svc.reportRound(context.Background(), rp)

		if len(rl.reports()) != 1 {
			t.Fatalf("%q: reports %+v, errors %v", tc.content, rl.reports(), rl.errors())
		}

		if got := reportContent(t, f, rl.reports()[0].Report); !strings.Contains(got, tc.want) {
			t.Fatalf("%q: report %q", tc.content, got)
		}
	}
}

// TestSuccessReport (M3.5 WP-3, RFC 3461 §6.2): with NOTIFY=SUCCESS a
// delivery and a relay to a hop without DSN are reported, failures with
// them in one report; a relay to a DSN-capable hop is not.
func TestSuccessReport(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	wireNotify = "SUCCESS,FAILURE"

	t.Cleanup(func() { wireNotify = "" })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test", "d@remote.test")

	for _, c := range f.store.Candidates(10) {
		l, err := f.store.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		res := []queue.Result{
			{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250},
			{Recipient: 1, Outcome: queue.OutcomeRelayed, Code: 250},
			{Recipient: 2, Outcome: queue.OutcomeRelayed, Code: 250, DSN: true},
		}

		if err := f.store.Report(queue.Token(l.Token), res); err != nil {
			t.Fatal(err)
		}
	}

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || rl.reports()[0].Recipients != 2 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)

	for _, want := range []string{
		"Subject: Delivery Status Notification", "Final-Recipient: rfc822; b@remote.test", "Action: delivered",
		"Final-Recipient: rfc822; c@remote.test", "Action: relayed", "Status: 2.0.0", "Original-Recipient: rfc822;b@remote.test",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("report lacks %q:\n%s", want, content)
		}
	}

	if strings.Contains(content, "d@remote.test") {
		t.Error("the report names a recipient whose next hop reports")
	}

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.ContentReleased {
		t.Error("content kept after the success report")
	}
}

// checkReportContent checks the report of TestFailureReport.
func checkReportContent(t *testing.T, content string) {
	t.Helper()

	for _, want := range []string{
		"Received: by mx.example.test id ", "To: <a@x.test>", "report-type=delivery-status",
		"Final-Recipient: rfc822; b@remote.test", "Final-Recipient: rfc822; c@remote.test", "Status: 5.1.1",
		"Diagnostic-Code: smtp; 550 5.1.1", "X-Test: 1",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("report lacks %q:\n%s", want, content)
		}
	}

	if strings.Contains(content, "d@remote.test") {
		t.Error("the report names a delivered recipient")
	}

	// Header-only framing: no empty line before the delimiter's CRLF
	// (RFC 6522 §4; WP-7c5b finding F2).
	if !strings.Contains(content, "X-Test: 1\r\n\r\n--") || strings.Contains(content, "X-Test: 1\r\n\r\n\r\n") {
		t.Error("the returned header section is not header-only framed")
	}

	if strings.Contains(content, "body\r\n") {
		t.Error("the report returned the body")
	}
}

// TestFailureReportNoRoute: without a route to the sender the obligation
// stays and the reason is reported; nothing is published.
func TestFailureReportNoRoute(t *testing.T) {
	f, rl := reportFixture(t, func(string) (string, bool) { return "", false })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failAll(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if j, _ := f.store.Job(queue.QueueID(orig)); len(rl.reports()) != 0 || len(rl.errors()) != 1 || rl.errors()[0] != "report.no_route" || !j.Rcpts[0].ReportPending {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	// The next round within the backoff does not try again.
	f.svc.reportRound(context.Background(), rp)

	if len(rl.errors()) != 1 {
		t.Fatalf("retried within the backoff: %v", rl.errors())
	}
}

// reportContent reads a job's content under a lease.
func reportContent(t *testing.T, f *fixture, qid string) string {
	t.Helper()

	content, _ := leaseContent(t, f, qid)

	return content
}

// leaseContent is reportContent that also returns the lease it took.
func leaseContent(t *testing.T, f *fixture, qid string) (string, queue.Token) {
	t.Helper()

	for _, c := range f.store.Candidates(10) {
		if string(c.QID) != qid {
			continue
		}

		l, err := f.store.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		rc, _, _, err := f.store.OpenContent(queue.Token(l.Token))
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()

		b, _ := io.ReadAll(rc)

		return string(b), queue.Token(l.Token)
	}

	t.Fatalf("no candidate for %s", qid)

	return "", ""
}

// TestReportScanSkipsBackedOff: jobs whose report
// keeps failing do not hide a newer job that owes one.
func TestReportScanSkipsBackedOff(t *testing.T) {
	var calls atomic.Int32

	f, rl := reportFixture(t, func(string) (string, bool) {
		return "relay", calls.Add(1) > int32(reportBatch)
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	var last string

	for range reportBatch + 1 {
		_, qid := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
		last = max(last, qid) // the sweep runs in queue ID order
		failAll(t, f, qid)
		f.clk.Advance(time.Second)
	}

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 0 || len(rl.errors()) != reportBatch {
		t.Fatalf("first round: reports %+v errors %d", rl.reports(), len(rl.errors()))
	}

	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || rl.reports()[0].Original != queue.QueueID(last) {
		t.Fatalf("second round: reports %+v errors %d", rl.reports(), len(rl.errors()))
	}
}

// TestReportSplit: a job owing more reports than
// one report may cover gets them in consecutive reports.
func TestReportSplit(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	old := maxReportRecipients
	maxReportRecipients = 1

	t.Cleanup(func() { maxReportRecipients = old })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test")
	failAll(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)
	f.svc.reportRound(context.Background(), rp)
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 2 || rl.reports()[0].Recipients != 1 || rl.reports()[1].Recipients != 1 {
		t.Fatalf("reports %+v", rl.reports())
	}

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.ContentReleased {
		t.Fatal("content kept after the last report")
	}
}

// TestHeaderSection: the returned header section
// ends where cleanup's does, without the empty line (WP-7c5b F2).
func TestHeaderSection(t *testing.T) {
	long := "X-Long: " + strings.Repeat("a", maxReturnedHeader) + "\r\n\r\n"

	for in, want := range map[string]string{
		"Subject: a\r\n\tcont\r\n\r\nbody\r\n":          "Subject: a\r\n\tcont\r\n",
		"Subject: test\r\nprivate body\r\n\r\nmore\r\n": "Subject: test\r\n",
		"Subject: a\r\n body\r\n":                       "",
		" leading\r\nSubject: a\r\n\r\n":                "",
		"Bad Name: a\r\n\r\n":                           "",
		long:                                            "",
	} {
		if got := string(headerSection([]byte(in))); got != want {
			t.Errorf("%.40q: %q", in, got)
		}
	}

	// The sealed content starts with cleanup's trace field; a message
	// whose first line is a continuation has no header section of its
	// own.
	trace := "Received: from c by mx.example.test with ESMTP id Q1;\r\n\tSun, 20 Dec 2026 09:00:00 +0000\r\n"

	for in, want := range map[string]string{
		trace + " private body\r\n\r\n":      trace,
		trace + "Subject: a\r\n\r\nbody\r\n": trace + "Subject: a\r\n",
	} {
		if got := string(headerSection([]byte(in))); got != want {
			t.Errorf("sealed %.60q: %q", in, got)
		}
	}
}

// TestReportSweep: consecutive rounds continue after
// the jobs the last one looked at, so failing jobs never hide others,
// however many there are.
func TestReportSweep(t *testing.T) {
	var calls atomic.Int32

	f, rl := reportFixture(t, func(string) (string, bool) { return "relay", calls.Add(1) > 4 })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	old := reportScan
	reportScan = 2

	t.Cleanup(func() { reportScan = old })

	for range 5 {
		_, qid := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
		failAll(t, f, qid)
	}

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}

	for range 3 {
		f.svc.reportRound(context.Background(), rp)
	}

	if got := rl.reports(); len(got) != 1 || len(rl.errors()) != 4 {
		t.Fatalf("reports %+v errors %v", got, rl.errors())
	}
}

// TestReceivedORCPT: the report names the ORCPT of
// a path that asked for it, and Final-Recipient from the same path.
func TestReceivedORCPT(t *testing.T) {
	r := queue.Recipient{Via: []queue.Via{
		{Origin: 0, ORCPT: "rfc822;never@x.test", Notify: "NEVER"},
		{Origin: 1, ORCPT: "rfc822;copy@x.test", Hidden: true},
		{Origin: 4, Address: "plain@x.test"},
		{Origin: 2, Address: "asked@x.test", ORCPT: "rfc822;asked@x.test", Notify: "SUCCESS,FAILURE"},
	}}

	if final, got := receivedPath(r, dsn.ActionFailed, nil); got != "rfc822;asked@x.test" || final != "asked@x.test" {
		t.Fatalf("ORCPT %q, final %q", got, final)
	}

	// Without any ORCPT, the first asking path names the row.
	plain := queue.Recipient{Original: "orig@x.test", Via: []queue.Via{{Origin: 0, Address: "never@x.test", Notify: "NEVER"}, {Origin: 1, Address: "first@x.test"}, {Origin: 2, Address: "second@x.test"}}}
	if final, got := receivedPath(plain, dsn.ActionFailed, nil); got != "" || final != "first@x.test" {
		t.Fatalf("ORCPT %q, final %q", got, final)
	}

	if final, _ := receivedPath(queue.Recipient{Original: "orig@x.test", Effective: "eff@x.test"}, dsn.ActionFailed, nil); final != "orig@x.test" {
		t.Fatalf("job without paths: final %q", final)
	}

	// A success report names the path that asked for SUCCESS, unless
	// that path's alias was split (M3.5 WP-3).
	r.Via = append([]queue.Via{{Origin: 3, ORCPT: "rfc822;success@x.test", Notify: "SUCCESS"}}, r.Via...)

	if _, got := receivedPath(r, dsn.ActionDelivered, nil); got != "rfc822;success@x.test" {
		t.Fatalf("success ORCPT %q", got)
	}

	if _, got := receivedPath(r, dsn.ActionRelayed, map[int]bool{3: true}); got != "rfc822;asked@x.test" {
		t.Fatalf("split success ORCPT %q", got)
	}
}

// TestReportLoop: the service's own loop generates a
// pending report on its tick.
func TestReportLoop(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failAll(t, f, orig)

	deadline := time.Now().Add(10 * time.Second)

	for len(rl.reports()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no report from the loop; errors %v", rl.errors())
		}

		f.clk.Advance(time.Hour)
		time.Sleep(20 * time.Millisecond)
	}

	if got := rl.reports(); len(got) != 1 || got[0].Original != queue.QueueID(orig) {
		t.Fatalf("reports %+v", got)
	}
}

// TestDelayNotice (M3.5 WP-3b, ARCHITECTURE "Delay notices"): a recipient
// still pending after the interval gets one delay notice of its own,
// Will-Retry-Until its lifetime; a restart and later rounds send no
// second one, and a recipient without DELAY gets none.
func TestDelayNotice(t *testing.T) {
	f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.DelayAfter = 4 * time.Hour })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	wireNotify = "FAILURE,DELAY"

	t.Cleanup(func() { wireNotify = "" })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")

	wireNotify = "FAILURE"
	_, quiet := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "q@remote.test")

	// The service's own loop marks and reports; the manual clock drives
	// it.
	f.clk.Advance(time.Hour)
	time.Sleep(200 * time.Millisecond)

	if len(rl.reports()) != 0 {
		t.Fatalf("notice before the interval: %+v", rl.reports())
	}

	f.clk.Advance(3*time.Hour + time.Minute)
	waitReports(t, f, rl, 1)

	if rl.reports()[0].Original != queue.QueueID(orig) || len(rl.errors()) != 0 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)

	for _, want := range []string{"Subject: Delayed Mail (still being retried)", "Action: delayed", "Status: 4.0.0", "Will-Retry-Until: ", "Final-Recipient: rfc822; b@remote.test"} {
		if !strings.Contains(content, want) {
			t.Errorf("notice lacks %q:\n%s", want, content)
		}
	}

	if rj, _ := f.store.Job(queue.QueueID(rl.reports()[0].Report)); rj.Env.Report == nil || !rj.Env.Report.Delayed || reportKindName(rj.Env.Report) != "delay" {
		t.Fatalf("notice link %+v", rj.Env.Report)
	}

	if j, _ := f.store.Job(queue.QueueID(quiet)); j.Rcpts[0].DelayDone {
		t.Error("a recipient without DELAY was marked")
	}

	f.stop()
	f.start()

	for range 3 {
		f.clk.Advance(2 * time.Minute)
		time.Sleep(100 * time.Millisecond)
	}

	if len(rl.reports()) != 1 {
		t.Fatalf("second notice: %+v", rl.reports())
	}
}

// waitReports waits until n reports were published, advancing the
// manual clock so the service's loop runs.
func waitReports(t *testing.T, f *fixture, rl *reportLog, n int) {
	t.Helper()

	for deadline := time.Now().Add(10 * time.Second); len(rl.reports()) < n; {
		if time.Now().After(deadline) {
			t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
		}

		f.clk.Advance(time.Second)
		time.Sleep(20 * time.Millisecond)
	}
}

// failingMark fails every MarkDelayed as a failed store would.
type failingMark struct{ queue.Store }

func (failingMark) MarkDelayed(context.Context, time.Time, time.Time, int) (int, error) {
	return 0, queue.ErrFailed
}

// TestDelayMarkFailure: a failed delay notice mark
// stops the role like any store failure.
func TestDelayMarkFailure(t *testing.T) {
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store { return failingMark{s} })
	f.stop()
	f.reports = &Reports{DelayAfter: time.Hour}
	f.start()

	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	select {
	case err := <-f.failed:
		if !errors.Is(err, queue.ErrFailed) {
			t.Fatalf("failure %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a failed mark did not stop the role")
	}
}

// TestDelayAfterLifetime: a recipient whose lifetime
// ended is left to expiry and its failure report, never given a notice
// that promises retries; a held one (no lifetime) and a live one are
// covered.
func TestDelayAfterLifetime(t *testing.T) {
	now := start.Add(10 * time.Hour)
	j := queue.Job{Env: queue.Envelope{From: "a@x.test", Recipients: []queue.Recipient{{Effective: "b@x.test"}, {Effective: "c@x.test"}, {Effective: "d@x.test"}}},
		Rcpts: []queue.RecipientInfo{
			{State: queue.StateDeferred, DelayPending: true, Expires: now.Add(-time.Second)},
			{State: queue.StateDeferred, DelayPending: true},
			{State: queue.StateDeferred, DelayPending: true, Expires: now.Add(time.Hour)},
		}}

	var r dsn.Report

	if k := kindOf(j); k != kindDelayed {
		t.Fatalf("kind %v", k)
	}

	if idx := reportRecipients(j, &r, now, kindDelayed, nil); !slices.Equal(idx, []int{1, 2}) {
		t.Fatalf("covered %v", idx)
	}
}

// countingMark counts MarkDelayed calls.
type countingMark struct {
	queue.Store
	n atomic.Int32
}

func (c *countingMark) MarkDelayed(ctx context.Context, before, now time.Time, limit int) (int, error) {
	c.n.Add(1)

	return c.Store.MarkDelayed(ctx, before, now, limit)
}

// TestDelayMarkCadence: the delay notice scan runs
// at most once per delayMarkEvery, a sixtieth of dsn.after from a second
// to a minute, not every report round.
func TestDelayMarkCadence(t *testing.T) {
	c := &countingMark{}
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store { c.Store = s; return c })

	f.stop()
	f.reports = &Reports{DelayAfter: time.Hour}
	f.start()

	// The service's own loop waits a whole tick; the rounds run here.
	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}

	for _, step := range []time.Duration{0, time.Second, time.Minute - 2*time.Second, time.Second} {
		f.clk.Advance(step)
		f.svc.reportRound(context.Background(), rp)
	}

	if n := c.n.Load(); n != 2 {
		t.Fatalf("scans %d, want 2", n)
	}

	if delayMarkEvery(2*time.Second) != time.Second || delayMarkEvery(30*time.Minute) != 30*time.Second || delayMarkEvery(4*time.Hour) != time.Minute {
		t.Fatal("scan interval does not follow dsn.after")
	}
}

// fullMark reports a full batch on every MarkDelayed.
type fullMark struct {
	queue.Store
	n atomic.Int32
}

func (c *fullMark) MarkDelayed(_ context.Context, _, _ time.Time, limit int) (int, error) {
	c.n.Add(1)

	return limit, nil
}

// TestDelayMarkBacklog: a full batch leaves more due,
// so the next round scans again without waiting for the interval.
func TestDelayMarkBacklog(t *testing.T) {
	c := &fullMark{}
	f := newWrappedFixture(t, Limits{}, func(s queue.Store) queue.Store { c.Store = s; return c })

	f.stop()
	f.reports = &Reports{DelayAfter: time.Hour}
	f.start()

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	for range 3 {
		f.svc.reportRound(context.Background(), rp)
	}

	if n := c.n.Load(); n != 3 {
		t.Fatalf("scans %d, want 3", n)
	}
}

// TestExpandedReport (M3.5 WP-3c): an alias split over two targets with
// NOTIFY=SUCCESS gets one expanded report at once, under the alias
// address and without naming the targets; the targets' own results owe
// no success report.
func TestExpandedReport(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	team := queuewire.Via{Origin: 0, Address: "Team@x.test", Notify: "SUCCESS,FAILURE", ORCPT: "rfc822;Team@x.test", Rule: "alias"}
	crew := queuewire.Via{Origin: 1, Address: "crew@x.test", Notify: "SUCCESS", Rule: "alias"}
	wireVias = [][]queuewire.Via{{team, crew}, {team}, {crew}}

	t.Cleanup(func() { wireVias = nil })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test", "d@remote.test")

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || rl.reports()[0].Original != queue.QueueID(orig) || rl.reports()[0].Recipients != 2 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)

	for _, want := range []string{"Subject: Delivery Status Notification", "Final-Recipient: rfc822; Team@x.test", "Action: expanded", "Status: 2.0.0", "Original-Recipient: rfc822;Team@x.test", "Final-Recipient: rfc822; crew@x.test"} {
		if !strings.Contains(content, want) {
			t.Errorf("report lacks %q:\n%s", want, content)
		}
	}

	if strings.Contains(content, "remote.test") {
		t.Errorf("the report names an alias target:\n%s", content)
	}

	if rj, _ := f.store.Job(queue.QueueID(rl.reports()[0].Report)); rj.Env.Report == nil || !rj.Env.Report.Expanded || reportKindName(rj.Env.Report) != "expanded" {
		t.Fatalf("report link %+v", rj.Env.Report)
	}

	for _, c := range f.store.Candidates(10) {
		l, err := f.store.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		if err := f.store.Report(queue.Token(l.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250}, {Recipient: 1, Outcome: queue.OutcomeDelivered, Code: 250}, {Recipient: 2, Outcome: queue.OutcomeDelivered, Code: 250}}); err != nil {
			t.Fatal(err)
		}
	}

	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatalf("a target owes a success report: %+v", rl.reports())
	}

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.ContentReleased {
		t.Error("content kept after the last result")
	}
}

// TestExpandedRows: a carrier of several split origins
// adds one row each, and the report bound counts rows, not carriers.
func TestExpandedRows(t *testing.T) {
	a := queue.Via{Origin: 0, Address: "a@x.test", Notify: "SUCCESS"}
	b := queue.Via{Origin: 1, Address: "b@x.test", Notify: "SUCCESS"}
	c := queue.Via{Origin: 2, Address: "c@x.test", Notify: "SUCCESS"}
	j := queue.Job{Env: queue.Envelope{From: "s@x.test", Recipients: []queue.Recipient{
		{Via: []queue.Via{a, b}}, {Via: []queue.Via{a}}, {Via: []queue.Via{b}}, {Via: []queue.Via{c}}, {Via: []queue.Via{c}},
	}}, Rcpts: make([]queue.RecipientInfo, 5)}
	j.Rcpts[0].ExpandPending, j.Rcpts[3].ExpandPending = true, true

	old := maxReportRecipients

	t.Cleanup(func() { maxReportRecipients = old })

	for limit, want := range map[int][]int{1: {3}, 2: {0}, 3: {0, 3}} {
		maxReportRecipients = limit

		var r dsn.Report

		if idx := reportRecipients(j, &r, start, kindExpanded, nil); !slices.Equal(idx, want) || len(r.Recipients) > limit {
			t.Errorf("limit %d: carriers %v rows %d", limit, idx, len(r.Recipients))
		}
	}
}

// failOne fails recipient 0 of qid with 550 5.1.1.
func failOne(t *testing.T, f *fixture, qid string) {
	t.Helper()

	reportResults(t, f, qid, queue.Result{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"})
}

// reportResults leases qid and reports res.
func reportResults(t *testing.T, f *fixture, qid string, res ...queue.Result) {
	t.Helper()

	for _, c := range f.store.Candidates(10) {
		if string(c.QID) != qid {
			continue
		}

		l, err := f.store.Lease(c)
		if err != nil {
			t.Fatal(err)
		}

		if err := f.store.Report(queue.Token(l.Token), res); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDoubleBounce (M3.5 WP-4): a failure report that fails produces one
// administrative alert to the configured destination, without the
// original message; a failed alert is discarded with a log and causes no
// further alert.
func TestDoubleBounce(t *testing.T) {
	var (
		mu        sync.Mutex
		discarded []Discarded
	)

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.DoubleBounce = "ops@x.test"
		r.OnDiscard = func(d Discarded) {
			mu.Lock()
			defer mu.Unlock()

			discarded = append(discarded, d)
		}
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nsecret body line\r\n", "b@remote.test")
	failOne(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	bounce := rl.reports()[0].Report
	failOne(t, f, bounce)
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 2 || rl.reports()[1].Original != queue.QueueID(bounce) {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	alert := rl.reports()[1].Report

	token := checkAlert(t, f, alert, bounce, orig)

	if bj, _ := f.store.Job(queue.QueueID(bounce)); bj.Rcpts[0].ReportPending || !bj.ContentReleased {
		t.Fatalf("report job after the alert: %+v", bj.Rcpts[0])
	}

	if err := f.store.Report(token, []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}}); err != nil {
		t.Fatal(err)
	}

	f.svc.reportRound(context.Background(), rp)
	f.svc.reportRound(context.Background(), rp)

	mu.Lock()
	got := slices.Clone(discarded)
	mu.Unlock()

	if len(rl.reports()) != 2 || len(got) != 1 || got[0].Kind != "alert" || got[0].QueueID != queue.QueueID(alert) || got[0].Reason != "smtp.rcpt" {
		t.Fatalf("reports %+v discarded %+v", rl.reports(), got)
	}

	if aj, _ := f.store.Job(queue.QueueID(alert)); aj.Rcpts[0].ReportPending || !aj.ContentReleased {
		t.Fatalf("alert after the discard: %+v", aj.Rcpts[0])
	}
}

// TestDoubleBounceNoDestination (M3.5 WP-4): without a destination the
// failed report is discarded with a log.
func TestDoubleBounceNoDestination(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	bounce := rl.reports()[0].Report
	failOne(t, f, bounce)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); len(rl.reports()) != 1 || d == nil || d.Kind != "report" || d.QueueID != queue.QueueID(bounce) || d.Reason != "no_destination" {
		t.Fatalf("reports %+v discarded %+v", rl.reports(), d)
	}
}

// TestReportCutoff (M3.5 WP-4): a report that cannot be generated is
// retried, and dropped with a log once its job's lifetime and the DSN
// lifetime have passed.
func TestReportCutoff(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, func(string) (string, bool) { return "", false }, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || discarded.Load() != nil || len(rl.errors()) != 1 {
		t.Fatalf("before the cutoff: %+v errors %v", j.Rcpts[0], rl.errors())
	}

	// Past the job's lifetime, within the DSN lifetime: still kept.
	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 30*time.Minute)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || discarded.Load() != nil {
		t.Fatalf("within the DSN lifetime: %+v", j.Rcpts[0])
	}

	f.clk.Advance(30*time.Minute + time.Second)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if d := discarded.Load(); d == nil || d.Kind != "report" || d.QueueID != queue.QueueID(orig) || d.Reason != "report.no_route" {
		t.Fatalf("discarded %+v", d)
	}

	if j, _ := f.store.Job(queue.QueueID(orig)); j.Rcpts[0].ReportPending || !j.ContentReleased {
		t.Fatalf("after the cutoff: %+v released %v", j.Rcpts[0], j.ContentReleased)
	}
}

// checkAlert checks an administrative alert job and its content, and
// returns the lease reading it took.
func checkAlert(t *testing.T, f *fixture, alert, bounce, orig string) queue.Token {
	t.Helper()

	aj, _ := f.store.Job(queue.QueueID(alert))
	if aj.Env.From != "" || len(aj.Env.Recipients) != 1 || aj.Env.Recipients[0].Effective != "ops@x.test" || aj.Env.Report == nil || !aj.Env.Report.Alert {
		t.Fatalf("alert job %+v", aj.Env)
	}

	content, token := leaseContent(t, f, alert)
	for _, want := range []string{"Subject: Undeliverable delivery status notification", "Report queue ID: " + bounce, "Original queue ID: " + orig, "Report recipient: <a@x.test>", "(5.1.1)"} {
		if !strings.Contains(content, want) {
			t.Errorf("alert lacks %q:\n%s", want, content)
		}
	}

	if strings.Contains(content, "secret body line") || strings.Contains(content, "multipart/report") {
		t.Errorf("the alert carries the original or is a DSN:\n%s", content)
	}

	return token
}

// TestDSNMaxAge (M3.5 WP-4, ARCHITECTURE "Configuration changes"): a
// generated report starts its own clock at its publication with
// queue.dsn_max_age; other mail keeps queue.max_age.
func TestDSNMaxAge(t *testing.T) {
	f, rl := reportFixture(t, nil)

	f.stop()
	f.dsnMaxAge = 72 * time.Hour
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	f.clk.Advance(time.Hour)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	oj, _ := f.store.Job(queue.QueueID(orig))
	rj, _ := f.store.Job(queue.QueueID(rl.reports()[0].Report))

	if got := oj.Expires.Sub(oj.AcceptedAt); got != policy.MaxAge {
		t.Errorf("original lifetime %s", got)
	}

	if got := rj.Expires.Sub(f.clk.Now()); got != 72*time.Hour {
		t.Errorf("report lifetime %s", got)
	}
}

// TestReportKeptWithoutCutoff (M3.5 WP-4): without a DSN lifetime an
// obligation that cannot be reported is kept.
func TestReportKeptWithoutCutoff(t *testing.T) {
	f, _ := reportFixture(t, func(string) (string, bool) { return "", false })
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	f.clk.Advance(30 * 24 * time.Hour)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending {
		t.Fatalf("dropped without a DSN lifetime: %+v", j.Rcpts[0])
	}
}

// TestReportCutoffAllKinds (M3.5 WP-4): the terminal path ends every
// obligation of the job, a delay notice of a recipient past its lifetime
// included, and releases the content.
func TestReportCutoffAllKinds(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, _ := reportFixtureWith(t, func(string) (string, bool) { return "", false }, func(r *Reports) {
		r.MaxAge, r.DelayAfter = time.Hour, time.Minute
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
		queue.Result{Recipient: 1, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt"})

	f.clk.Advance(2 * time.Minute)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || !j.Rcpts[1].DelayPending {
		t.Fatalf("before the cutoff: %+v", j.Rcpts)
	}

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + time.Hour + time.Second)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); j.Rcpts[0].ReportPending || j.Rcpts[1].DelayPending || discarded.Load() == nil {
		t.Fatalf("after the cutoff: %+v discarded %+v", j.Rcpts, discarded.Load())
	}
}

// TestReportLateSuccess (M3.5 WP-4): a report generated past the cutoff
// is published, not dropped.
func TestReportLateSuccess(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 || len(rl.errors()) != 0 || discarded.Load() != nil {
		t.Fatalf("reports %+v errors %v discarded %+v", rl.reports(), rl.errors(), discarded.Load())
	}
}

// TestReportCutoffOverlap: the terminal path drops
// every kind a recipient carries, an expanded and a final obligation on
// the same carrier, with one discard log, and releases the content.
func TestReportCutoffOverlap(t *testing.T) {
	var discards atomic.Int32

	f, _ := reportFixtureWith(t, func(string) (string, bool) { return "", false }, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(Discarded) { discards.Add(1) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	team := queuewire.Via{Origin: 0, Address: "team@x.test", Notify: "SUCCESS,FAILURE", Rule: "alias"}
	wireVias = [][]queuewire.Via{{team}, {team}}

	t.Cleanup(func() { wireVias = nil })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
		queue.Result{Recipient: 1, Outcome: queue.OutcomeDelivered, Code: 250})

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || !j.Rcpts[0].ExpandPending {
		t.Fatalf("obligations %+v", j.Rcpts[0])
	}

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + time.Hour + time.Second)

	for range 2 {
		f.svc.reportRound(context.Background(), failingReporter(orig))
	}

	// The job may be gone already: nothing kept it.
	if j, ok := f.store.Job(queue.QueueID(orig)); ok && (j.Rcpts[0].ReportPending || j.Rcpts[0].ExpandPending || !j.ContentReleased) || discards.Load() != 1 {
		t.Fatalf("after the cutoff: %+v discards %d", j, discards.Load())
	}
}

// TestObligationEnd: the cutoff counts from the latest
// lifetime of the recipients with an obligation, a hold-extended one
// included, and never runs while one of them is held.
func TestObligationEnd(t *testing.T) {
	j := queue.Job{Expires: start, Rcpts: []queue.RecipientInfo{
		{State: queue.StateFailed, ReportPending: true, Expires: start.Add(time.Hour)},
		{State: queue.StateFailed, Expires: start.Add(5 * time.Hour)},
		{State: queue.StateFailed, ReportPending: true},
	}}

	if end, ok := obligationEnd(j); !ok || !end.Equal(start.Add(time.Hour)) {
		t.Fatalf("end %v %v", end, ok)
	}

	j.Rcpts = append(j.Rcpts, queue.RecipientInfo{State: queue.StateDeferred, DelayPending: true, Locks: []string{"admin"}})
	if _, ok := obligationEnd(j); ok {
		t.Fatal("cutoff while held")
	}
}

// failingReporter is a reporter whose attempts for qid have reached the
// longest backoff, so the terminal path applies.
func failingReporter(qid string) *reporter {
	return &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{},
		since: map[queue.QueueID]time.Time{queue.QueueID(qid): {}}, seen: map[queue.QueueID]bool{}}
}

// TestReportCutoffTransient: past the cutoff, a first
// failure keeps the obligation and the next round reports it.
func TestReportCutoffTransient(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	var down atomic.Bool

	down.Store(true)

	f, rl := reportFixtureWith(t, func(addr string) (string, bool) {
		return "relay", !down.Load() && strings.HasSuffix(addr, "@x.test")
	}, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].ReportPending || discarded.Load() != nil {
		t.Fatalf("dropped on the first failure: %+v", j.Rcpts[0])
	}

	down.Store(false)
	f.clk.Advance(reportBackoffMax)
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 || discarded.Load() != nil || len(rp.since) != 0 {
		t.Fatalf("reports %+v discarded %+v history %v", rl.reports(), discarded.Load(), rp.since)
	}
}

// TestReportCutoffHeld: past the cutoff, an obligation
// of a held recipient is kept, because the hold pauses its lifetime.
func TestReportCutoffHeld(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, _ := reportFixtureWith(t, func(string) (string, bool) { return "", false }, func(r *Reports) {
		r.MaxAge, r.DelayAfter = time.Hour, time.Minute
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt"})

	f.clk.Advance(2 * time.Minute)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if _, err := f.store.HoldRecipients(queue.QueueID(orig), []int{0}, "admin"); err != nil {
		t.Fatal(err)
	}

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].DelayPending || !j.Rcpts[0].Held() {
		t.Fatalf("before: %+v", j.Rcpts[0])
	}

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)
	f.svc.reportRound(context.Background(), failingReporter(orig))

	if j, _ := f.store.Job(queue.QueueID(orig)); !j.Rcpts[0].DelayPending || discarded.Load() != nil {
		t.Fatalf("dropped while held: %+v discarded %+v", j.Rcpts[0], discarded.Load())
	}
}

// TestUndeliverableNotice: an undeliverable delay
// notice is only logged as discarded; it raises no alert.
func TestUndeliverableNotice(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.DoubleBounce, r.DelayAfter = "ops@x.test", time.Minute
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt"})

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}

	f.clk.Advance(2 * time.Minute)
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	notice := rl.reports()[0].Report
	failOne(t, f, notice)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); len(rl.reports()) != 1 || d == nil || d.Kind != "report" || d.QueueID != queue.QueueID(notice) || d.Reason != "notice_undeliverable" {
		t.Fatalf("reports %+v discarded %+v", rl.reports(), d)
	}
}

// TestDoubleBounceInvalidDestination: a destination
// the alert cannot carry discards the failed report at once.
func TestDoubleBounceInvalidDestination(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.DoubleBounce = `"mail ops"@ops.invalid`
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	bounce := rl.reports()[0].Report
	failOne(t, f, bounce)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); len(rl.reports()) != 1 || d == nil || d.QueueID != queue.QueueID(bounce) || d.Reason != "invalid_destination" {
		t.Fatalf("reports %+v discarded %+v errors %v", rl.reports(), d, rl.errors())
	}
}

// TestUndeliverableExpanded: an undeliverable
// expanded report is only logged as discarded as well.
func TestUndeliverableExpanded(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.DoubleBounce = "ops@x.test"
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	team := queuewire.Via{Origin: 0, Address: "team@x.test", Notify: "SUCCESS", Rule: "alias"}
	wireVias = [][]queuewire.Via{{team}, {team}}

	t.Cleanup(func() { wireVias = nil })

	in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test")

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	expanded := rl.reports()[0].Report
	failOne(t, f, expanded)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); len(rl.reports()) != 1 || d == nil || d.QueueID != queue.QueueID(expanded) || d.Reason != "notice_undeliverable" {
		t.Fatalf("reports %+v discarded %+v", rl.reports(), d)
	}
}

// quiet restarts f with a tick no clock advance of a test reaches, so
// only the test's own report rounds run.
func quiet(f *fixture) {
	f.stop()
	f.tick = 1 << 20 * time.Hour
	f.start()
}

// TestReportCutoffHistory: the failure history counts
// from the first failure, whatever the backoff it reached, and a later
// round past the cutoff drops the obligation.
func TestReportCutoffHistory(t *testing.T) {
	var discarded atomic.Pointer[Discarded]

	f, _ := reportFixtureWith(t, func(string) (string, bool) { return "", false }, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)

	if discarded.Load() != nil || rp.since[queue.QueueID(orig)].IsZero() {
		t.Fatalf("first round: discarded %+v since %v", discarded.Load(), rp.since)
	}

	// Failing for less than the longest backoff: kept.
	f.clk.Advance(reportBackoffMax - time.Second)
	f.svc.reportRound(context.Background(), rp)

	if discarded.Load() != nil {
		t.Fatalf("dropped early: %+v", discarded.Load())
	}

	f.clk.Advance(time.Hour)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); d == nil || d.QueueID != queue.QueueID(orig) {
		t.Fatalf("not dropped: %+v", d)
	}
}

// TestReportCutoffSlowRound: a first failure is
// timestamped when it happens, not at the start of a slow round, so a
// second failure right after it never takes the terminal path.
func TestReportCutoffSlowRound(t *testing.T) {
	var (
		discarded atomic.Pointer[Discarded]
		f         *fixture
	)

	f, _ = reportFixtureWith(t, func(string) (string, bool) {
		f.clk.Advance(reportBackoffMax + time.Minute) // a slow attempt
		return "", false
	}, func(r *Reports) {
		r.MaxAge = time.Hour
		r.OnDiscard = func(d Discarded) { discarded.Store(&d) }
	})
	quiet(f)

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	f.clk.Advance(j.Expires.Sub(f.clk.Now()) + 2*time.Hour)

	rp := &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}}
	f.svc.reportRound(context.Background(), rp)
	f.svc.reportRound(context.Background(), rp)

	if d := discarded.Load(); d != nil {
		t.Fatalf("dropped after two quick failures: %+v", d)
	}
}

// reportPrepares counts Prepare and PrepareReport calls.
type reportPrepares struct {
	queue.Store
	plain, report atomic.Int32
}

func (r *reportPrepares) PrepareAs(ctx context.Context, acc queue.AcceptanceID, qid queue.QueueID, deadline time.Time) (queue.QueueID, error) {
	r.plain.Add(1)

	return r.Store.PrepareAs(ctx, acc, qid, deadline)
}

func (r *reportPrepares) PrepareReport(ctx context.Context, acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	r.report.Add(1)

	return r.Store.PrepareReport(ctx, acc, deadline)
}

// TestReportPrepare (M3.5 WP-4b): a generated report reaches the store
// as PrepareReport, which may use the report headroom; ordinary mail
// through cleanup does not.
func TestReportPrepare(t *testing.T) {
	f, rl := reportFixture(t, nil)
	rp := &reportPrepares{}

	f.stop()
	f.wrap = func(s queue.Store) queue.Store { rp.Store = s; return rp }
	f.start()

	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")
	failOne(t, f, orig)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 || rp.report.Load() != 1 || rp.plain.Load() != 1 {
		t.Fatalf("reports %+v errors %v, prepares plain %d report %d", rl.reports(), rl.errors(), rp.plain.Load(), rp.report.Load())
	}
}

// TestReturnOriginal (M3.5 WP-5a; RFC 3461 §4.3, §6.2; RFC 8689 §5): a
// failure report returns the whole original with RET=FULL or, without
// RET, the configured default full, up to and including the size limit,
// and only the header section otherwise; REQUIRETLS returns headers and
// carries REQUIRETLS on the report.
func TestReturnOriginal(t *testing.T) {
	const content = "Subject: synthetic\r\n\r\nbody line\r\n"

	// trace stands for the field cleanup prepends; the return omits it.
	const trace = "Received: by mx.example.test id 1;\r\n\tSun, 20 Dec 2026 10:00:00 +0000\r\n"

	size := int64(len(content))
	large := strings.Repeat("body line\r\n", 30000) // above maxReturnedHeader

	for _, tc := range []struct {
		name       string
		ret        string
		requireTLS bool
		full       bool
		max        int64
		want       bool
		trace      bool
		large      bool
	}{
		{name: "no RET, default headers", max: size},
		{name: "no RET, default full", full: true, max: size, want: true},
		{name: "HDRS overrides full", ret: "HDRS", full: true, max: size},
		{name: "FULL overrides headers", ret: "FULL", max: size, want: true},
		{name: "one below the limit", ret: "FULL", max: size + 1, want: true},
		{name: "above the limit", ret: "FULL", max: size - 1},
		{name: "REQUIRETLS with FULL", ret: "FULL", requireTLS: true, max: size},
		// The limit counts the original without the trace field.
		{name: "without the trace field", ret: "FULL", trace: true, max: size, want: true},
		{name: "headers without the trace field", ret: "HDRS", trace: true, max: size},
		// A message far above a limit beyond the header bound returns its
		// headers, never a truncated body.
		{name: "large above the limit", ret: "FULL", large: true, max: maxReturnedHeader + 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wireRet, wireRequireTLS = tc.ret, tc.requireTLS

			t.Cleanup(func() { wireRet, wireRequireTLS = "", false })

			f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.ReturnFull, r.MaxFull = tc.full, tc.max })
			in := f.dial(f.ingestP, queuewire.RoleCleanup)

			msg := content
			if tc.large {
				msg += large
			}

			if tc.trace {
				msg = trace + msg
			}

			_, orig := in.accept(msg, "b@remote.test")
			failOne(t, f, orig)
			f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

			if len(rl.reports()) != 1 {
				t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
			}

			got := reportContent(t, f, rl.reports()[0].Report)
			if full := strings.Contains(got, "Content-Type: message/rfc822") && strings.Contains(got, "body line"); full != tc.want {
				t.Fatalf("full return %v, want %v:\n%s", full, tc.want, got)
			}

			checkReturned(t, got, content, tc.want)

			if rj, _ := f.store.Job(queue.QueueID(rl.reports()[0].Report)); rj.Env.RequireTLS != tc.requireTLS || rj.Env.Ret != "" {
				t.Fatalf("report envelope REQUIRETLS %v RET %q", rj.Env.RequireTLS, rj.Env.Ret)
			}
		})
	}
}

// TestReturnOriginalNotices (M3.5 WP-5a): a delay notice returns at most
// the header section, even with RET=FULL.
func TestReturnOriginalNotices(t *testing.T) {
	wireRet = "FULL"

	t.Cleanup(func() { wireRet = "" })

	f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.ReturnFull, r.MaxFull, r.DelayAfter = true, 1<<20, time.Minute })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody line\r\n", "b@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt"})

	f.clk.Advance(2 * time.Minute)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	if got := reportContent(t, f, rl.reports()[0].Report); strings.Contains(got, "body line") || !strings.Contains(got, "text/rfc822-headers") {
		t.Fatalf("delay notice returns the body:\n%s", got)
	}
}

// TestReturnOriginalSuccess (M3.5 WP-5a): a success report returns only
// the header section, even with RET=FULL and the default full.
func TestReturnOriginalSuccess(t *testing.T) {
	wireRet, wireNotify = "FULL", "SUCCESS"

	t.Cleanup(func() { wireRet, wireNotify = "", "" })

	f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.ReturnFull, r.MaxFull = true, 1<<20 })
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody line\r\n", "b@remote.test")
	reportResults(t, f, orig, queue.Result{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250})
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	if got := reportContent(t, f, rl.reports()[0].Report); strings.Contains(got, "body line") || !strings.Contains(got, "text/rfc822-headers") {
		t.Fatalf("success report returns the body:\n%s", got)
	}
}

// checkReturned checks the returned part: the whole original without
// cleanup's trace field (want) or its header section only, never the
// trace field.
func checkReturned(t *testing.T, got, content string, want bool) {
	t.Helper()

	if strings.Contains(got, "mx.example.test id 1;") {
		t.Fatalf("the trace field is returned:\n%s", got)
	}

	if _, part, _ := strings.Cut(got, "Content-Type: message/rfc822\r\n\r\n"); want && !strings.HasPrefix(part, content) {
		t.Fatalf("returned original:\n%s", got)
	}

	if !want && (!strings.Contains(got, "Content-Type: text/rfc822-headers") || strings.Contains(got, "body line")) {
		t.Fatalf("headers return:\n%s", got)
	}
}

// TestReportTemplate (M3.5 WP-5b): the instance's template shapes the
// generated failure report.
func TestReportTemplate(t *testing.T) {
	f, rl := reportFixtureWith(t, nil, func(r *Reports) {
		r.Template = &dsn.Template{Failure: dsn.Text{Subject: "Bounce {queue_id}", Body: "Failed: {recipient} ({status_code})"}}
	})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody line\r\n", "b@remote.test")
	failOne(t, f, orig)
	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v errors %v", rl.reports(), rl.errors())
	}

	got := reportContent(t, f, rl.reports()[0].Report)
	if !strings.Contains(got, "Subject: Bounce "+orig+"\r\n") || !strings.Contains(got, "Failed: b@remote.test (5.1.1)") {
		t.Fatalf("report text:\n%s", got)
	}
}

// TestUnconfirmedReport (WP-7c5a finding F1): a recipient refused after
// a possible handoff of an earlier attempt is reported as unconfirmed,
// with the refusal's reply.
func TestUnconfirmedReport(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test")

	for _, res := range []queue.Result{
		{Recipient: 0, Outcome: queue.OutcomeUncertain, Reason: "handoff_unconfirmed"},
		{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.7.1", Reason: "smtp.data"},
	} {
		f.clk.Advance(12 * time.Hour)

		leased := false

		for _, c := range f.store.Candidates(10) {
			if string(c.QID) != orig {
				continue
			}

			l, err := f.store.Lease(c)
			if err != nil {
				t.Fatal(err)
			}

			if err := f.store.Report(queue.Token(l.Token), []queue.Result{res}); err != nil {
				t.Fatal(err)
			}

			leased = true
		}

		if !leased {
			t.Fatalf("%s: not due", res.Outcome)
		}
	}

	f.svc.reportRound(context.Background(), &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)
	if !strings.Contains(content, "Subject: Delivery Not Confirmed") || !strings.Contains(content, "Status: 5.7.1") || strings.Contains(content, "could not be delivered.") {
		t.Fatalf("report:\n%s", content)
	}
}

// TestForwardFinalRecipient (WP-7c5c, finding F3): a failure report on a
// target of SwitchPost's own alias expansion names the address it
// received as Final-Recipient (RFC 3464 §2.3.2), never the target, for
// a one-to-one forward and a fan-out member alike (failAll delivers the
// last recipient).
func TestForwardFinalRecipient(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	fwd := queuewire.Via{Origin: 0, Address: "Fwd@x.test", Rule: "alias"}
	fan := queuewire.Via{Origin: 1, Address: "fan@x.test", Rule: "alias"}
	wireVias = [][]queuewire.Via{{fwd}, {fan}, {fan}}

	t.Cleanup(func() { wireVias = nil })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test", "d@remote.test")
	failAll(t, f, orig)

	j, _ := f.store.Job(queue.QueueID(orig))
	_ = f.svc.reportJob(context.Background(), queue.QueueID(orig), j)

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)

	if !strings.Contains(content, "Final-Recipient: rfc822; Fwd@x.test") || strings.Count(content, "Final-Recipient: rfc822; fan@x.test") != 1 {
		t.Errorf("report lacks the received addresses:\n%s", content)
	}

	if strings.Contains(content, "Final-Recipient: rfc822; b@remote.test") || strings.Contains(content, "Original-Recipient:") {
		t.Errorf("the report names a forward target or invents an Original-Recipient:\n%s", content)
	}
}

// TestFanOutOneRow: two members of one fan-out that fail
// alike give one row under the alias, not two identical ones.
func TestFanOutOneRow(t *testing.T) {
	f, rl := reportFixture(t, nil)
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	fan := queuewire.Via{Origin: 0, Address: "fan@x.test", Rule: "alias"}
	other := queuewire.Via{Origin: 1, Address: "other@x.test"}
	wireVias = [][]queuewire.Via{{fan}, {fan}, {other}}

	t.Cleanup(func() { wireVias = nil })

	_, orig := in.accept("Subject: synthetic\r\n\r\nbody\r\n", "b@remote.test", "c@remote.test", "d@remote.test")
	fail := func(i int) queue.Result {
		return queue.Result{Recipient: i, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"}
	}
	reportResults(t, f, orig, fail(0), fail(1), fail(2))

	j, _ := f.store.Job(queue.QueueID(orig))
	_ = f.svc.reportJob(context.Background(), queue.QueueID(orig), j)

	if len(rl.reports()) != 1 {
		t.Fatalf("reports %+v, errors %v", rl.reports(), rl.errors())
	}

	content := reportContent(t, f, rl.reports()[0].Report)
	if !strings.Contains(content, "Final-Recipient: rfc822; other@x.test") {
		t.Errorf("the other recipient lacks its row:\n%s", content)
	}

	if n := strings.Count(content, "Final-Recipient: rfc822; fan@x.test"); n != 1 {
		t.Errorf("%d rows for the fan-out:\n%s", n, content)
	}
}

// TestReportAddress: an ASCII
// local part at a U-label domain takes the A-label, unless the path then
// exceeds the SMTP path limit; a UTF-8 local part stays.
func TestReportAddress(t *testing.T) {
	// Mixed scripts make each A-label about a fifth longer than its UTF-8.
	long := "user@" + strings.Repeat("a\u4e2db\u65e5c\u672cd\u6708e\u706bf\u6c34g\u6728h\u91d1i\u571fj.", 6) + "test"
	if a := "user@" + config.DomainKey(long[5:]); len(long) > queuewire.MaxAddress || len(a) <= queuewire.MaxAddress {
		t.Fatalf("fixture %d octets, A-label %d", len(long), len(a))
	}

	for in, want := range map[string]string{
		"user@b\u00fccher.test":      "user@xn--bcher-kva.test",
		"j\u00f6rg@b\u00fccher.test": "j\u00f6rg@b\u00fccher.test",
		"user@example.test":          "user@example.test",
		long:                         long,
	} {
		if got := reportAddress(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// headersReturned: a report link that records a headers-only return
// (M4.4 WP-3c).
func headersReturned(r *queue.ReportOf) bool { return r != nil && r.Return == "headers" }

// TestReturnMode (M4.4 WP-3c): the report link names what the report
// returns of the original, and a final report is named final.
func TestReturnMode(t *testing.T) {
	if returnMode(nil, []byte("m")) != "full" || returnMode([]byte("h"), nil) != "headers" || returnMode(nil, nil) != "none" {
		t.Fatal("return modes")
	}

	if reportKindName(&queue.ReportOf{}) != "final" {
		t.Fatal("final kind")
	}
}

// TestWireLeaseReportKind (M4.4 WP-3c): a report's lease carries its kind
// and return mode for dsn.transmit; an alert's carries no report link.
func TestWireLeaseReportKind(t *testing.T) {
	for _, tc := range []struct {
		r            queue.ReportOf
		kind, report string
	}{
		{queue.ReportOf{QueueID: "q1", Return: "full"}, "final", "q1"},
		{queue.ReportOf{QueueID: "q1", Delayed: true, Return: "headers"}, "delay", "q1"},
		{queue.ReportOf{QueueID: "q1", Alert: true}, "", ""},
	} {
		r := tc.r
		w := wireLease(queue.Job{Env: queue.Envelope{Report: &r}}, queue.Candidate{QID: "q2"}, queue.Lease{})

		if w.Report != tc.report || w.ReportKind != tc.kind || (tc.report != "" && w.ReportReturn != r.Return) {
			t.Errorf("%+v: %+v", tc.r, w)
		}
	}
}

// TestHoldDigest (M13.1): the digest goes through cleanup like a report, with
// the null reverse-path and no hold, and its own failure owes nobody anything.
func TestHoldDigest(t *testing.T) {
	f, rl := reportFixtureWith(t, nil, func(r *Reports) { r.Postmaster = "ops@x.test" })
	ctx := context.Background()

	if reason := f.svc.HoldDigest(ctx, dsn.HoldNotice{Instance: "mx", Messages: 3, Now: time.Now()}); reason != "" {
		t.Fatal(reason)
	}

	ids, err := f.store.Contract().Jobs(ctx, "", 10)
	if err != nil || len(ids) != 1 {
		t.Fatalf("jobs %v %v", ids, err)
	}

	j, _ := f.store.Job(ids[0])
	if j.Env.From != "" || j.Env.Report != nil || j.Env.Hold != nil || len(j.Env.Recipients) != 1 || j.Env.Recipients[0].Effective != "ops@x.test" {
		t.Fatalf("digest %+v", j.Env)
	}

	failOne(t, f, string(ids[0]))
	f.svc.reportRound(ctx, &reporter{next: map[queue.QueueID]time.Time{}, wait: map[queue.QueueID]time.Duration{}})

	if left, err := f.store.Contract().Jobs(ctx, "", 10); err != nil || len(left) > 1 || len(rl.reports()) != 0 {
		t.Errorf("after its failure: jobs %v, reports %+v, %v", left, rl.reports(), err)
	}
}

// cleanupTime brings a deadline of the cleanup service, which runs on the system's
// clock, into the time of the store's manual one.
type cleanupTime struct {
	queue.Store

	f *fixture
}

func (c cleanupTime) PrepareReport(ctx context.Context, acc queue.AcceptanceID, d time.Time) (queue.QueueID, error) {
	return c.Store.PrepareReport(ctx, acc, c.f.clk.Now().Add(time.Until(d)))
}

// TestReportWhoSaid: only what the next hop answered is a diagnostic, under its name,
// and the sender learns no host an alias leads to.
func TestReportWhoSaid(t *testing.T) {
	said := map[int]peerReply{0: {peer: true, host: "mx.remote.test"}, 1: {}, 2: {peer: true, host: "mx.hidden.test"}}
	job := queue.Job{Env: queue.Envelope{From: "a@x.test", Recipients: []queue.Recipient{
		{Original: "b@remote.test", Effective: "b@remote.test"}, {Original: "c@remote.test", Effective: "c@remote.test"},
		{Original: "alias@x.test", Effective: "d@hidden.test", Via: []queue.Via{{Address: "alias@x.test", Path: []string{"alias@x.test"}}}},
	}}, Rcpts: []queue.RecipientInfo{
		{State: queue.StateFailed, ReportPending: true, Code: 451, Enhanced: "4.2.1", Reason: queue.ReasonExpired},
		{State: queue.StateFailed, ReportPending: true, Code: 550, Enhanced: "5.1.2", Reason: "dns.no_domain"},
		{State: queue.StateFailed, ReportPending: true, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
	}}

	r := dsn.Report{Hostname: "mx.example.test", To: "a@x.test", QueueID: "Q", Now: start, Arrival: start}
	if n := len(reportRecipients(job, &r, start, kindFinal, said)); n != 3 || len(r.Recipients) != 3 {
		t.Fatalf("%d rows for %d", len(r.Recipients), n)
	}

	b, err := dsn.Build(r)
	if err != nil {
		t.Fatal(err)
	}

	got := string(b.Content)
	if strings.Count(got, "Diagnostic-Code:") != 2 || strings.Count(got, "Remote-MTA:") != 1 || !strings.Contains(got, "Remote-MTA: dns; mx.remote.test\r\nDiagnostic-Code: smtp; 451 4.2.1") || strings.Contains(got, "hidden.test") {
		t.Errorf("report:\n%s", got)
	}
}

// TestReplyKept: a deferral without an attempt keeps the peer's last reply, and the
// history still tells whose it was.
func TestReplyKept(t *testing.T) {
	f := newFixture(t, Limits{})
	in := f.dial(f.ingestP, queuewire.RoleCleanup)
	_, id := in.accept("Subject: t\r\n\r\nbody\r\n", "b@remote.test")
	st := f.store.Contract()

	for _, r := range []queue.Result{
		{Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.2.1", Reason: "smtp.rcpt", Evidence: "host=mx.remote.test"},
		{Outcome: queue.OutcomeDeferred, Reason: "budget.wait"},
	} {
		f.clk.Advance(5 * time.Hour)

		j, _ := f.store.Job(queue.QueueID(id))

		l, err := st.Lease(t.Context(), queue.Candidate{QID: queue.QueueID(id), Route: j.Env.Recipients[0].Route, Rcpts: []int{0}})
		if err != nil {
			t.Fatal(err)
		}

		if err := st.Report(t.Context(), queue.Token(l.Token), []queue.Result{r}); err != nil {
			t.Fatal(err)
		}
	}

	if j, _ := f.store.Job(queue.QueueID(id)); j.Rcpts[0].Code != 451 {
		t.Fatalf("the reply is gone: %+v", j.Rcpts[0])
	}

	if got := f.svc.peerReplies(t.Context(), queue.QueueID(id), 1)[0]; !got.peer || got.host != "mx.remote.test" {
		t.Errorf("said by %+v", got)
	}
}
