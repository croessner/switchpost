package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

var day0 = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

var sts = tlsrpt.Policy{Type: tlsrpt.PolicySTS, Domain: "example.net", Strings: []string{"version: STSv1", "mode: enforce", "mx: *.example.net", "max_age: 86400"}, MXHost: []string{"*.example.net"}}

func batch(source string, seq uint64, success int64, details ...tlsrpt.FailureDetail) tlsrpt.Batch {
	var failure int64
	for _, d := range details {
		failure += d.Count
	}

	return tlsrpt.Batch{
		ID: source + "/run1/" + itoa(seq), Organization: "example", Source: source, Run: "run1", Seq: seq, Day: "2026-12-18",
		Policies: []tlsrpt.PolicyCount{{Policy: sts, Success: success, Failure: failure, Details: details}},
	}
}

func itoa(n uint64) string {
	b, _ := json.Marshal(n)

	return string(b)
}

// TestJournal: a batch is stored before Accept returns; the same ID with
// the same content is a duplicate and with other content a conflict,
// also after a reopen; a second owner is refused; days beyond the
// retention are dropped at open; a torn last line is ignored.
func TestJournal(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: day0.Add(time.Hour)}

	j, err := OpenJournal(dir, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	b := batch("mx1", 1, 3)
	for _, want := range []string{Accepted, Duplicate} {
		if res, _, err := j.Accept(t.Context(), b); err != nil || res != want {
			t.Fatalf("accept: %s %v, want %s", res, err, want)
		}
	}

	if _, err := OpenJournal(dir, 7*24*time.Hour, clk.now); err == nil {
		t.Fatal("second owner admitted")
	}

	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	// A crash in the middle of a write leaves a torn line.
	f, _ := os.OpenFile(filepath.Join(dir, journalName), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"t":"batch","id":"mx1/run1/2"`)
	_ = f.Close()

	j, err = OpenJournal(dir, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	other := b
	other.Policies = []tlsrpt.PolicyCount{{Policy: sts, Success: 4}}

	if res, _, _ := j.Accept(t.Context(), other); res != Conflict {
		t.Fatalf("other content under the same ID: %s", res)
	}

	if d, ok := j.Get("2026-12-18", "example.net"); !ok || len(d.Policies) != 1 || j.Torn != 1 {
		t.Fatalf("day after reopen: %+v %v", d, ok)
	}

	_ = j.Close()

	checkJournalRetention(t, dir, clk)
}

func checkJournalRetention(t *testing.T, dir string, clk *clock) {
	t.Helper()

	clk.set(day0.Add(9 * 24 * time.Hour))

	j, err := OpenJournal(dir, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	// Not reported yet: the day outlives the retention.
	if _, ok := j.Get("2026-12-18", "example.net"); !ok {
		t.Fatal("an unreported day dropped")
	}

	finish(t, j, clk)

	_ = j.Close()

	j, err = OpenJournal(dir, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = j.Close() }()

	if _, ok := j.Get("2026-12-18", "example.net"); ok {
		t.Fatal("day beyond the retention kept")
	}
}

// finish reports every day that has ended.
func finish(t *testing.T, s Store, clk *clock) {
	t.Helper()

	if err := s.Fix(t.Context(), time.Hour, func(day, domain string) string { return day + domain }); err != nil {
		t.Fatal(err)
	}

	for {
		d, ok, err := s.Next(t.Context(), clk.now())
		if err != nil {
			t.Fatal(err)
		}

		if !ok {
			return
		}

		if err := s.Record(t.Context(), d, StatusDelivered, time.Time{}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

type fakeTXT map[string][]string

func (f fakeTXT) TXT(_ context.Context, name string) (dnsres.TXT, error) {
	r, ok := f[name]
	if !ok {
		return dnsres.TXT{}, errors.New("servfail")
	}

	return dnsres.TXT{Records: r}, nil
}

type fakeAddrs map[string]string

func (f fakeAddrs) Addrs(_ context.Context, host string) (dnsres.Addrs, error) {
	a, ok := f[host]
	if !ok {
		return dnsres.Addrs{}, errors.New("nxdomain")
	}

	return dnsres.Addrs{IPs: []netip.Addr{netip.MustParseAddr(a)}}, nil
}

type fixture struct {
	t        *testing.T
	clk      *clock
	svc      *Service
	ca       *testpki.CA
	srv      *httptest.Server
	mu       sync.Mutex
	reports  []tlsrpt.Report
	ctypes   []string
	status   int
	failPath string // with status: only this path fails; empty: all
	paths    []string
	reporter *httptest.Server
	txt      fakeTXT
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	f := &fixture{t: t, clk: &clock{t: day0.Add(time.Hour)}, ca: testpki.NewCA(t, "tlsrpt CA"), status: http.StatusOK}

	j, err := OpenJournal(t.TempDir(), 7*24*time.Hour, f.clk.now)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = j.Close() })

	// The domain's report endpoint.
	f.reporter = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		raw, _ := io.ReadAll(zr)

		var rep tlsrpt.Report

		_ = json.Unmarshal(raw, &rep)

		f.mu.Lock()
		f.reports, f.ctypes, f.paths = append(f.reports, rep), append(f.ctypes, r.Header.Get("Content-Type")), append(f.paths, r.URL.Path)

		status := f.status
		if f.failPath != "" && r.URL.Path != f.failPath {
			status = http.StatusOK
		}
		f.mu.Unlock()

		w.WriteHeader(status)
	}))
	f.reporter.TLS = &tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "reports.example.net").Cert}, MinVersion: tls.VersionTLS12}
	f.reporter.StartTLS()
	t.Cleanup(f.reporter.Close)

	port := f.reporter.URL[strings.LastIndex(f.reporter.URL, ":")+1:]
	txt := fakeTXT{
		"_smtp._tls.example.net": {"v=spf1 -all", "v=TLSRPTv1; rua=mailto:r@example.net, https://reports.example.net:" + port + "/v1/tlsrpt, https://reports.example.net:" + port + "/v2/tlsrpt"},
		"_smtp._tls.mailto.test": {"v=TLSRPTv1;rua=mailto:r@mailto.test"},
		"_smtp._tls.none.test":   {},
	}
	allow := func(netip.Addr) bool { return true }
	f.txt = txt

	f.svc = &Service{
		Orgs: map[string]*Organization{"example": {
			Name: "example", Contact: "reports@sender.example.org", Sources: []string{"mx1", "mx2"}, RetryWindow: 24 * time.Hour, Journal: j,
		}},
		Resolver: txt, Client: NewReportClient(fakeAddrs{"reports.example.net": "127.0.0.1", "slow.example.net": "127.0.0.1"}, allow, f.ca.Pool()),
		FollowUp: time.Hour, Log: slog.New(slog.DiscardHandler), Now: f.clk.now,
		AllowPort: func(string) bool { return true },
		// The service has run since the batches' day began.
		started: f.clk.now(),
	}

	f.srv = httptest.NewUnstartedServer(f.svc)
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "localhost").Cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.ca.Pool(), MinVersion: tls.VersionTLS12}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)

	return f
}

func (f *fixture) post(cert string, b tlsrpt.Batch, key string) int {
	f.t.Helper()

	leaf := f.ca.Client(f.t, cert)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.ca.Pool(), Certificates: []tls.Certificate{leaf.Cert}, ServerName: "localhost", MinVersion: tls.VersionTLS12}}}

	raw, _ := json.Marshal(b)

	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+BatchPath, bytes.NewReader(raw))
	req.Header.Set("Idempotency-Key", key)

	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}

	_ = resp.Body.Close()

	return resp.StatusCode
}

// TestAcceptBatches (ARCHITECTURE "Process asynchronously"): only a
// member source whose certificate names it may report; the same batch
// twice is acknowledged once stored; other content under its ID is a
// conflict; a malformed batch is refused.
func TestAcceptBatches(t *testing.T) {
	f := newFixture(t)
	reg := metrics.New(0)
	f.svc.Telemetry = NewTelemetry(reg)
	b := batch("mx1", 1, 2)

	for _, tc := range []struct {
		name, cert, key string
		b               tlsrpt.Batch
		want            int
	}{
		{"accepted", "mx1", b.ID, b, http.StatusCreated},
		{"duplicate", "mx1", b.ID, b, http.StatusOK},
		{"another source's certificate", "mx2", b.ID, b, http.StatusForbidden},
		{"not a member", "mx9", "mx9/run1/1", batch("mx9", 1, 1), http.StatusForbidden},
		{"key mismatch", "mx1", "mx1/run1/7", batch("mx1", 2, 1), http.StatusBadRequest},
		{"conflict", "mx1", b.ID, batch("mx1", 1, 5), http.StatusConflict},
	} {
		if got := f.post(tc.cert, tc.b, tc.key); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}

	// M4.5 WP-4b: stored batches count by result; refused requests do
	// not reach the journal.
	var out bytes.Buffer
	if err := reg.WriteText(&out); err != nil {
		t.Fatal(err)
	}

	for _, l := range []string{
		`switchpost_tlsrpt_batches_total{organization="example",result="accepted"} 1`,
		`switchpost_tlsrpt_batches_total{organization="example",result="duplicate"} 1`,
		`switchpost_tlsrpt_batches_total{organization="example",result="conflict"} 1`,
	} {
		if !strings.Contains(out.String(), l+"\n") {
			t.Errorf("missing %s", l)
		}
	}
}

// TestSendReports (RFC 8460 §§3-5): after the follow-up the day is fixed
// and its report, merged from two sources, is posted gzip-compressed to
// the domain's https target with a stable ID; a later batch of that day
// counts as late; a domain without a record and one with mailto targets
// only are recorded as such; a failing target is retried until the
// retry window ends.
func TestSendReports(t *testing.T) {
	f := newFixture(t)
	reg := metrics.New(0)
	f.svc.Telemetry = NewTelemetry(reg)
	fail := tlsrpt.FailureDetail{Result: tlsrpt.CertificateExpired, ReceivingMX: "MX1.example.net", ReceivingIP: "198.51.100.25", Count: 2}

	f.post("mx1", batch("mx1", 1, 3, fail), "mx1/run1/1")
	f.post("mx2", batch("mx2", 1, 4, fail), "mx2/run1/1")

	for _, dom := range []string{"none.test", "mailto.test"} {
		b := batch("mx1", map[string]uint64{"none.test": 2, "mailto.test": 3}[dom], 1)
		b.Policies[0].Policy = tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: dom}
		f.post("mx1", b, b.ID)
	}

	ctx := context.Background()

	f.clk.set(day0.Add(24*time.Hour + 30*time.Minute)) // inside the follow-up
	f.svc.Step(ctx)

	if len(f.reports) != 0 {
		t.Fatal("report sent before the follow-up ended")
	}

	f.clk.set(day0.Add(25*time.Hour + time.Minute))
	f.svc.Step(ctx)

	if f.post("mx1", batch("mx1", 9, 1), "mx1/run1/9") != http.StatusCreated {
		t.Fatal("late batch refused")
	}

	if late, _ := f.svc.Orgs["example"].Journal.(*Journal).Counters(); late != 1 {
		t.Fatalf("late sessions %d", late)
	}

	checkReport(t, f)

	j := f.svc.Orgs["example"].Journal.(*Journal)
	for dom, want := range map[string]string{"example.net": StatusDelivered, "none.test": StatusNoRecord, "mailto.test": StatusNoHTTPS} {
		if d, _ := j.Get("2026-12-18", dom); d.Status != want {
			t.Errorf("%s: %s, want %s", dom, d.Status, want)
		}
	}

	var out bytes.Buffer
	if err := reg.WriteText(&out); err != nil {
		t.Fatal(err)
	}

	for _, st := range []string{StatusDelivered, StatusNoRecord, StatusNoHTTPS} {
		if l := `switchpost_tlsrpt_report_attempts_total{organization="example",status="` + st + `"} 1`; !strings.Contains(out.String(), l+"\n") {
			t.Errorf("missing %s", l)
		}
	}
}

func checkReport(t *testing.T, f *fixture) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.reports) != 2 || f.ctypes[0] != "application/tlsrpt+gzip" || f.paths[0] == f.paths[1] {
		t.Fatalf("reports %d, content types %v", len(f.reports), f.ctypes)
	}

	r := f.reports[0]
	if r.ReportID != "20261218.example.net.example@sender.example.org" || r.DateRange.Start != "2026-12-18T00:00:00Z" || r.DateRange.End != "2026-12-18T23:59:59Z" || r.ContactInfo != "reports@sender.example.org" {
		t.Fatalf("report header: %+v", r)
	}

	if len(r.Policies) != 1 {
		t.Fatalf("policies: %+v", r.Policies)
	}

	p := r.Policies[0]
	mx, _ := p.Policy.MXHost.([]any)

	if p.Summary.Success != 7 || p.Summary.Failure != 4 || len(p.FailureDetails) != 1 || p.FailureDetails[0].Count != 4 || len(mx) != 1 || p.FailureDetails[0].ReceivingMX != "mx1.example.net" {
		t.Fatalf("merged policy: %+v", p)
	}
}

// TestRetryWindow (RFC 8460 §5.5): a refused report is retried with
// growing intervals and given up when the window from the first attempt
// ends.
func TestRetryWindow(t *testing.T) {
	f := newFixture(t)
	f.status = http.StatusServiceUnavailable
	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")

	j := f.svc.Orgs["example"].Journal.(*Journal)
	at := day0.Add(25*time.Hour + time.Minute)

	for range 40 {
		f.clk.set(at)
		f.svc.Step(context.Background())

		d, _ := j.Get("2026-12-18", "example.net")
		if d.Status != StatusPending {
			break
		}

		at = d.Next
	}

	d, _ := j.Get("2026-12-18", "example.net")
	if d.Status != StatusFailed || d.Attempts < 4 || at.After(day0.Add(25*time.Hour+time.Minute).Add(24*time.Hour)) {
		t.Fatalf("after retries: %+v, last attempt %v", d, at)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// A refusal is about one URL: both are tried at every attempt.
	if len(f.reports) != 2*d.Attempts {
		t.Fatalf("posts %d, attempts %d", len(f.reports), d.Attempts)
	}

	if f.reports[0].ReportID != f.reports[len(f.reports)-1].ReportID {
		t.Fatal("report ID changed between retries")
	}
}

// TestJournalCompact: a running journal drops expired days once per UTC
// day and keeps its counters; a record repeated in the file (a retry
// after a failed sync that had in fact persisted) is applied once.
func TestJournalCompact(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: day0.Add(time.Hour)}

	j, err := OpenJournal(dir, 2*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	b := batch("mx1", 1, 3)
	b.Lost = 2

	if _, _, err := j.Accept(t.Context(), b); err != nil {
		t.Fatal(err)
	}

	_ = j.Close()

	raw, _ := os.ReadFile(filepath.Join(dir, journalName))
	_ = os.WriteFile(filepath.Join(dir, journalName), append(raw, raw...), 0o600)

	j, err = OpenJournal(dir, 2*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = j.Close() }()

	if d, _ := j.Get("2026-12-18", "example.net"); len(d.Policies) != 1 || successes(d) != 3 {
		t.Fatalf("repeated record applied twice: %+v", d.Policies)
	}

	clk.set(day0.Add(4 * 24 * time.Hour))
	finish(t, j, clk)

	if err := j.Compact(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, ok := j.Get("2026-12-18", "example.net"); ok {
		t.Fatal("expired day kept after compaction")
	}

	if _, lost := j.Counters(); lost != 2 {
		t.Fatalf("lost counter %d after compaction", lost)
	}

	if res, _, _ := j.Accept(t.Context(), batch("mx1", 2, 1)); res != Conflict {
		t.Fatalf("batch older than the retention: %s", res)
	}
}

func successes(d Day) int64 {
	var n int64
	for _, p := range d.Policies {
		n += p.Success
	}

	return n
}

// TestPartialDelivery: with two https targets, a retry goes only to the
// one that has not accepted the report.
func TestPartialDelivery(t *testing.T) {
	// Whichever URL of the host refuses, the other one gets the report.
	partialDelivery(t, "/v2/tlsrpt", "/v1/tlsrpt /v2/tlsrpt /v2/tlsrpt")
	partialDelivery(t, "/v1/tlsrpt", "/v1/tlsrpt /v2/tlsrpt /v1/tlsrpt")
}

func partialDelivery(t *testing.T, fail, posts string) {
	t.Helper()

	f := newFixture(t)
	f.status, f.failPath = http.StatusServiceUnavailable, fail
	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")

	j := f.svc.Orgs["example"].Journal.(*Journal)

	f.clk.set(day0.Add(25*time.Hour + time.Minute))
	f.svc.Step(context.Background())

	d, _ := j.Get("2026-12-18", "example.net")
	if d.Status != StatusPending || len(d.Delivered) != 1 {
		t.Fatalf("after a partial delivery: %+v", d)
	}

	f.mu.Lock()
	f.failPath = ""
	f.status = http.StatusOK
	f.mu.Unlock()

	f.clk.set(d.Next)
	f.svc.Step(context.Background())

	if d, _ = j.Get("2026-12-18", "example.net"); d.Status != StatusDelivered {
		t.Fatalf("after the retry: %+v", d)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if strings.Join(f.paths, " ") != posts {
		t.Fatalf("posts: %v, want %s", f.paths, posts)
	}
}

// loseReply passes requests on and drops the first lose answers, as a
// connection does that breaks after the server acted.
type loseReply struct {
	next   http.RoundTripper
	lose   int
	status int // of the last dropped answer
}

func (l *loseReply) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err != nil || l.lose == 0 {
		return resp, err
	}

	l.lose--
	l.status = resp.StatusCode
	_ = resp.Body.Close()

	return nil, io.ErrUnexpectedEOF
}

// TestSinkToService: the deliver side's sink and queue hand a batch to
// the service; a resend after a lost acknowledgment is acknowledged
// again without counting twice.
func TestSinkToService(t *testing.T) {
	f := newFixture(t)
	leaf := f.ca.Client(t, "mx1")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.ca.Pool(), Certificates: []tls.Certificate{leaf.Cert}, ServerName: "localhost", MinVersion: tls.VersionTLS12}}}
	sink := tlsrpt.HTTPSink{URL: f.srv.URL + BatchPath, Client: client}

	var got []tlsrpt.Batch

	agg := tlsrpt.NewAggregator("example", "mx1", tlsrpt.Limits{}, f.clk.now, func(b tlsrpt.Batch) { got = append(got, b) })
	agg.Record(tlsrpt.Finding{At: f.clk.now(), Policy: sts, Result: tlsrpt.Success})
	agg.Flush()

	if len(got) != 1 {
		t.Fatalf("batches %d", len(got))
	}

	body, err := got[0].Encode()
	if err != nil {
		t.Fatal(err)
	}

	// The first acknowledgment is lost: the service has recorded the batch
	// and answered, and the producer's connection breaks before it reads
	// the answer.
	lossy := &loseReply{next: client.Transport, lose: 1}
	sink.Client = &http.Client{Transport: lossy}

	if err := sink.Handoff(context.Background(), got[0], body); err == nil || lossy.status != http.StatusOK && lossy.status != http.StatusCreated {
		t.Fatalf("lost acknowledgment: error %v, service answered %d", err, lossy.status)
	}

	if d, _ := f.svc.Orgs["example"].Journal.(*Journal).Get(got[0].Day, "example.net"); successes(d) != 1 {
		t.Fatalf("day before the resend: %+v", d)
	}

	if err := sink.Handoff(context.Background(), got[0], body); err != nil {
		t.Fatal(err)
	}

	if d, _ := f.svc.Orgs["example"].Journal.(*Journal).Get(got[0].Day, "example.net"); successes(d) != 1 {
		t.Fatalf("day after a resend: %+v", d)
	}
}

// TestOutageFollowUp: after a restart the service
// waits the follow-up before fixing, so batches the sources queued during
// the outage still count.
func TestOutageFollowUp(t *testing.T) {
	f := newFixture(t)
	f.post("mx1", batch("mx1", 1, 10), "mx1/run1/1")

	f.svc.started = time.Time{} // restarted
	f.clk.set(day0.Add(27 * time.Hour))
	f.svc.Step(context.Background())

	if d, _ := f.svc.Orgs["example"].Journal.(*Journal).Get("2026-12-18", "example.net"); d.Fixed {
		t.Fatal("day fixed right after a restart")
	}

	if f.post("mx2", batch("mx2", 1, 500), "mx2/run1/1") != http.StatusCreated {
		t.Fatal("backlog batch refused")
	}

	f.clk.set(day0.Add(28*time.Hour + time.Minute))
	f.svc.Step(context.Background())

	f.mu.Lock()
	defer f.mu.Unlock()

	if late, _ := f.svc.Orgs["example"].Journal.(*Journal).Counters(); late != 0 || len(f.reports) == 0 || f.reports[0].Policies[0].Summary.Success != 510 {
		t.Fatalf("late %d, reports %+v", late, f.reports)
	}
}

// TestJournalFailure: a failed journal write answers
// 503, reports the failure once and stops report delivery.
func TestJournalFailure(t *testing.T) {
	f := newFixture(t)
	f.svc.Fatal = make(chan error, 1)
	j := f.svc.Orgs["example"].Journal.(*Journal)

	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")
	_ = j.f.Close() // every later write fails

	if got := f.post("mx1", batch("mx1", 2, 1), "mx1/run1/2"); got != http.StatusServiceUnavailable {
		t.Fatalf("write failure answered %d", got)
	}

	select {
	case err := <-f.svc.Fatal:
		if err == nil {
			t.Fatal("empty fatal error")
		}
	default:
		t.Fatal("no fatal error")
	}

	f.clk.set(day0.Add(25*time.Hour + time.Minute))
	f.svc.Step(context.Background())

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.reports) != 0 {
		t.Fatal("report sent from a broken journal")
	}
}

// TestSlowTarget: a report host that hangs does not
// hold back another domain's report.
func TestSlowTarget(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	slow.TLS = &tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "slow.example.net").Cert}, MinVersion: tls.VersionTLS12}
	slow.StartTLS()
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })

	port := slow.URL[strings.LastIndex(slow.URL, ":")+1:]
	f.txt["_smtp._tls.a-slow.test"] = []string{"v=TLSRPTv1; rua=https://slow.example.net:" + port + "/"}
	f.svc.PostTimeout = 2 * time.Second

	b := batch("mx1", 2, 1)
	b.Policies[0].Policy = tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: "a-slow.test"}
	f.post("mx1", b, b.ID)
	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")

	f.clk.set(day0.Add(25*time.Hour + time.Minute))

	start := time.Now()

	seen := make(chan time.Duration, 1)

	go func() {
		for time.Since(start) < 2*time.Second {
			f.mu.Lock()
			n := len(f.reports)
			f.mu.Unlock()

			if n > 0 {
				seen <- time.Since(start)

				return
			}

			time.Sleep(10 * time.Millisecond)
		}
	}()

	f.svc.Step(context.Background())

	var at time.Duration

	select {
	case at = <-seen:
	default:
	}

	if at == 0 || at > time.Second {
		t.Fatalf("fast report after %v", at)
	}
}

// TestBatchContent: days outside the window, names
// that are no host names, unknown results and details beyond the failure
// count are refused.
func TestBatchContent(t *testing.T) {
	now := day0.Add(time.Hour)
	ok := batch("mx1", 1, 1, tlsrpt.FailureDetail{Result: tlsrpt.CertificateExpired, ReceivingIP: "198.51.100.1", Count: 1})

	for name, mod := range map[string]func(*tlsrpt.Batch){
		"future day":      func(b *tlsrpt.Batch) { b.Day = "2099-01-01" },
		"old day":         func(b *tlsrpt.Batch) { b.Day = "2026-12-15" },
		"domain":          func(b *tlsrpt.Batch) { b.Policies[0].Policy.Domain = "a\"b\r\n/../x" },
		"mx pattern":      func(b *tlsrpt.Batch) { b.Policies[0].Policy.MXHost = []string{"mx;1"} },
		"policy string":   func(b *tlsrpt.Batch) { b.Policies[0].Policy.Strings = []string{"mode: enforce\n"} },
		"result":          func(b *tlsrpt.Batch) { b.Policies[0].Details[0].Result = "anything" },
		"address":         func(b *tlsrpt.Batch) { b.Policies[0].Details[0].ReceivingIP = "not-an-ip" },
		"details > count": func(b *tlsrpt.Batch) { b.Policies[0].Failure = 0 },
	} {
		b := ok
		b.Policies = []tlsrpt.PolicyCount{ok.Policies[0]}
		b.Policies[0].Details = append([]tlsrpt.FailureDetail(nil), ok.Policies[0].Details...)
		mod(&b)

		if validBatch(b, b.ID, now) == nil {
			t.Errorf("%s accepted", name)
		}
	}

	if err := validBatch(ok, ok.ID, now); err != nil {
		t.Fatalf("valid batch refused: %v", err)
	}
}

// TestReportGuard: a report host resolving to a
// private address is never dialed, and a target on another port than 443
// is not used.
func TestReportGuard(t *testing.T) {
	c := NewReportClient(fakeAddrs{"r.example.net": "10.0.0.1"}, nil, nil)

	resp, err := c.Post("https://r.example.net/v1", "application/tlsrpt+gzip", strings.NewReader("x"))
	if err == nil {
		_ = resp.Body.Close()
	}

	if !errors.Is(err, dnsres.ErrNoPermittedAddress) {
		t.Fatalf("private address: %v", err)
	}

	f := newFixture(t)
	f.svc.AllowPort = nil
	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")
	f.clk.set(day0.Add(25*time.Hour + time.Minute))
	f.svc.Step(context.Background())

	if d, _ := f.svc.Orgs["example"].Journal.(*Journal).Get("2026-12-18", "example.net"); d.Status != StatusNoHTTPS {
		t.Fatalf("target on another port: %s", d.Status)
	}
}

// TestJournalCorruptLine: a complete last line that
// does not parse refuses the open; only a line without its newline counts
// as torn.
func TestJournalCorruptLine(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: day0.Add(time.Hour)}

	j, err := OpenJournal(dir, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	_, _, _ = j.Accept(t.Context(), batch("mx1", 1, 1))
	_ = j.Close()

	f, _ := os.OpenFile(filepath.Join(dir, journalName), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("{broken}\n")
	_ = f.Close()

	if _, err := OpenJournal(dir, 7*24*time.Hour, clk.now); err == nil {
		t.Fatal("corrupt complete line accepted")
	}
}

// TestRetryWindowAfterStop: a report whose retry
// window ended while the service was stopped fails without a late post.
func TestRetryWindowAfterStop(t *testing.T) {
	f := newFixture(t)
	f.status = http.StatusServiceUnavailable
	f.post("mx1", batch("mx1", 1, 1), "mx1/run1/1")

	j := f.svc.Orgs["example"].Journal.(*Journal)
	first := day0.Add(25*time.Hour + time.Minute)

	f.clk.set(first)
	f.svc.Step(context.Background())

	f.mu.Lock()
	posts := len(f.reports)
	f.mu.Unlock()

	// Stopped past the 24 hour window; the next step sends nothing.
	f.status = http.StatusOK
	f.clk.set(first.Add(25 * time.Hour))
	f.svc.Step(context.Background())

	d, _ := j.Get("2026-12-18", "example.net")

	f.mu.Lock()
	defer f.mu.Unlock()

	if d.Status != StatusFailed || len(f.reports) != posts || posts == 0 {
		t.Fatalf("after the window: %+v, posts %d then %d", d, posts, len(f.reports))
	}
}

// TestBatchLongTLSA: a TLSA policy string with a full
// certificate in hex is accepted.
func TestBatchLongTLSA(t *testing.T) {
	f := newFixture(t)
	b := batch("mx1", 1, 1)
	b.Policies[0].Policy = tlsrpt.Policy{Type: tlsrpt.PolicyTLSA, Domain: "example.net", Strings: []string{"3 0 0 " + strings.Repeat("ab", 1500)}, MXHost: []string{"mx.example.net"}}

	if code := f.post("mx1", b, "mx1/run1/1"); code != http.StatusCreated {
		t.Fatalf("status %d", code)
	}
}

// stopStore notes whether an outcome still can be stored.
type stopStore struct {
	Store

	recorded []error
	next     time.Time
}

func (s *stopStore) Record(ctx context.Context, _ Day, status string, next time.Time, _ []string) error {
	s.recorded, s.next = append(s.recorded, ctx.Err()), next

	if status != StatusPending {
		return errors.New("a stop ended the report")
	}

	return nil
}

// TestStopDuringAttempt: an attempt the stop interrupts is recorded all the
// same and due at once for the next service.
func TestStopDuringAttempt(t *testing.T) {
	f := newFixture(t)
	org := f.svc.Orgs["example"]
	st := &stopStore{Store: org.Journal}
	org.Journal = st

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if !f.svc.deliver(ctx, org, Day{Day: "2026-12-18", Domain: "unknown.test"}, &hostFailures{m: map[string]error{}}) || len(st.recorded) != 1 || st.recorded[0] != nil || !st.next.Equal(f.clk.now()) {
		t.Errorf("recorded %v, next %v", st.recorded, st.next)
	}
}
