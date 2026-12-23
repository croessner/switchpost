package receive

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/smtp"
)

const verifyAR = "mx.example.test; dkim2=pass\theader.d=example.org"

// processAnswer is a ProcessResponse with disposition and actions.
func processAnswer(disposition, actions string) string {
	return `{"api_version":"v1","draft":"` + dkim2.Draft + `","verification":{},"authentication":{},"policy":{},"replay":{"class":"first_seen"},"disposition":"` + disposition + `","actions":` + actions + `}`
}

// processRequest is what the fake daemon saw.
type processRequest struct {
	Message struct {
		Raw []byte `json:"raw_rfc5322_base64"`
	} `json:"message"`
	SMTP struct {
		MailFrom string   `json:"mail_from"`
		RcptTo   []string `json:"rcpt_to"`
	} `json:"smtp"`
	Reporting *struct {
		AuthservID string `json:"authserv_id"`
	} `json:"reporting"`
	Context *struct {
		Tenant string `json:"tenant"`
	} `json:"context"`
}

// fakeVerifier is a loopback process route answering status and body.
type fakeVerifier struct {
	mu       sync.Mutex
	seen     []processRequest
	status   int
	body     string
	endpoint string
}

func newFakeVerifier(t *testing.T, status int, body string) *fakeVerifier {
	t.Helper()

	f := &fakeVerifier{status: status, body: body}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/process" || r.Header.Get("X-DKIM2-Capability") == "" {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		b, _ := io.ReadAll(r.Body)

		var req processRequest
		if err := json.Unmarshal(b, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		f.mu.Lock()
		f.seen = append(f.seen, req)
		status, body := f.status, f.body
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	f.endpoint = srv.URL

	return f
}

func (f *fakeVerifier) requests() []processRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]processRequest(nil), f.seen...)
}

// verifying turns on dkim2.verify against f.
func verifying(t *testing.T, f *fakeVerifier, messageBytes int64) func(*config.Instance) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "process")
	if err := os.WriteFile(path, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}

	return func(ic *config.Instance) {
		ic.DKIM2 = config.DKIM2Daemon{
			Enabled: true, Endpoint: f.endpoint, Timeout: config.Duration(2 * time.Second), MessageBytes: messageBytes,
			WorkingSetBytes: 64 << 20, Tenant: "main", Verify: true, ProcessCapability: config.SecretFile(path),
		}
	}
}

// TestDKIM2Verify: an accepted message is verified as received, with
// the SMTP envelope; the daemon's Authentication-Results field goes on
// top and a forged field claiming the same authserv-id is removed,
// while another authority's field stays (M3.5 WP-7c3).
func TestDKIM2Verify(t *testing.T) {
	ar := `[{"type":"add_header","name":"Authentication-Results","value":"` + strings.ReplaceAll(verifyAR, "\t", `\t`) + `"}]`
	f := newFakeVerifier(t, http.StatusOK, processAnswer("accept", ar))
	addrs, st := pipelineWith(t, verifying(t, f, 0), nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@EXAMPLE.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<Postmaster>"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	msg := "Authentication-Results: MX.example.test; dkim2=pass\r\nAuthentication-Results: (c) other.example; dkim=pass\r\n" +
		"Authentication-Results: (forged (nested)) mx.example.test;\r\n dkim2=pass\r\nSubject: synthetic\r\n\r\nbody line\r\n"

	got := c.cmd(msg + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}

	r := reqs[0]
	if string(r.Message.Raw) != msg {
		t.Fatalf("verified content %q", r.Message.Raw)
	}

	// The envelope as received: the RCPT as the client wrote it.
	if r.SMTP.MailFrom != "<sender@example.org>" || strings.Join(r.SMTP.RcptTo, ",") != "<user@EXAMPLE.test>,<Postmaster>" {
		t.Fatalf("envelope %+v", r.SMTP)
	}

	if r.Reporting == nil || r.Reporting.AuthservID != "mx.example.test" || r.Context == nil || r.Context.Tenant != "main" {
		t.Fatalf("reporting %+v context %+v", r.Reporting, r.Context)
	}

	stored := readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	_, rest, _ := strings.Cut(stored, "\r\n")

	// Received is folded: the stored field follows it.
	for strings.HasPrefix(rest, "\t") || strings.HasPrefix(rest, " ") {
		_, rest, _ = strings.Cut(rest, "\r\n")
	}

	want := "Authentication-Results: mx.example.test; dkim2=pass\r\n\theader.d=example.org\r\nAuthentication-Results: (c) other.example; dkim=pass\r\nSubject: synthetic\r\n\r\nbody line\r\n"
	if rest != want {
		t.Fatalf("stored header %q", rest)
	}

	expect(t, c.cmd("QUIT"), "221")
}

// TestDKIM2VerifyRefusals: reject refuses, tempfail and a failing daemon
// defer, a message over the limit is refused; none is published.
func TestDKIM2VerifyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		limit      int64
		want       string
		calls      int
	}{
		{"reject", processAnswer("reject", "[]"), http.StatusOK, 0, "550 5.7.1", 1},
		{"tempfail", processAnswer("tempfail", "[]"), http.StatusOK, 0, "451 4.7.1", 1},
		{"unavailable", "", http.StatusServiceUnavailable, 0, "451 4.7.1", 1},
		{"refused request", `{"error":"forbidden"}`, http.StatusForbidden, 0, "451 4.7.1", 1},
		{"contract", processAnswer("accept", `[{"type":"add_header","name":"Authentication-Results","value":"other.example; dkim2=pass"}]`), http.StatusOK, 0, "451 4.7.1", 1},
		{"too large", processAnswer("accept", "[]"), http.StatusOK, 10, "552 5.3.4", 0},
		{"daemon limit", `{"error":"too large"}`, http.StatusRequestEntityTooLarge, 0, "552 5.3.4", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeVerifier(t, tc.status, tc.body)
			addrs, st := pipelineWith(t, verifying(t, f, tc.limit), nil)

			c := dial(t, addrs["mx"])
			expect(t, c.cmd("EHLO client.example.test"), "250 ")
			expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
			expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
			expect(t, c.cmd("DATA"), "354")
			expect(t, c.cmd(content+"."), tc.want)

			if n := len(f.requests()); n != tc.calls {
				t.Fatalf("%d requests", n)
			}

			if n := len(st.Candidates(10)); n != 0 {
				t.Fatalf("%d jobs published", n)
			}

			// The session goes on: a continue answer accepts the next.
			f.mu.Lock()
			f.status, f.body = http.StatusOK, processAnswer("continue", "[]")
			f.mu.Unlock()

			if tc.limit != 0 {
				return
			}

			expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
			expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
			expect(t, c.cmd("DATA"), "354")
			expect(t, c.cmd(content+"."), "250 2.0.0 Queued as ")
		})
	}
}

// TestDKIM2VerifyNotSubmitted: an authenticated submission is not
// verified, the deliver side signs it instead.
func TestDKIM2VerifyNotSubmitted(t *testing.T) {
	s := &session{p: &Policy{DKIM2: &Verifier{}}, auth: &sessionAuth{account: "user@example.test"}}
	if s.verifies() {
		t.Fatal("a submission is verified")
	}

	if s.auth = nil; !s.verifies() {
		t.Fatal("an unauthenticated session is not verified")
	}

	if s.p.DKIM2 = nil; s.verifies() {
		t.Fatal("verified without a daemon")
	}
}

// TestARAuthserv: the authserv-id after comments and white space.
func TestARAuthserv(t *testing.T) {
	for in, want := range map[string]string{
		"mx.example.test; dkim2=pass":         "mx.example.test",
		" (a (b) \\) c) mx.example.test 1; x": "mx.example.test",
		"\n\tmx.example.test(c);":             "mx.example.test",
		"(unclosed mx.example.test":           "",
		"mx.example.test":                     "mx.example.test",
	} {
		if got := arAuthserv(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestVerifyBudget: holding the message waits for the working set,
// which the verification gives back; a wait that ends with the session
// deadline defers, the role's context alive.
func TestVerifyBudget(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))

	c, err := dkim2.New(dkim2.Config{Endpoint: f.endpoint, Timeout: time.Second, Capabilities: map[dkim2.Route]dkim2.Capability{dkim2.RouteProcess: dkim2.Capability(strings.Repeat("k", 32))}})
	if err != nil {
		t.Fatal(err)
	}

	b := dkim2.NewBudget(verifyCharge * 100)
	v := &Verifier{Processor: c, Budget: b, AuthservID: "mx.example.test"}

	s := &session{p: &Policy{DKIM2: v}, end: time.Now().Add(time.Minute), from: "a@example.org", sources: []origin{{received: "b@example.test"}, {received: "c@example.test", added: true}}}
	sp := spoolOf(t, "Subject: x\r\n\r\nbody\r\n")

	r, rp := s.holdReceived(context.Background(), sp)
	if rp.Code != 0 || b.Free() != verifyCharge*(100-sp.n) {
		t.Fatalf("held: %v, %d free", rp, b.Free())
	}

	if rp := s.verifyDKIM2(context.Background(), sp, r); rp.Code != 0 {
		t.Fatalf("verified: %v", rp)
	}

	if r.done(); b.Free() != verifyCharge*100 {
		t.Fatalf("after: %d free", b.Free())
	}

	if err := b.Acquire(context.Background(), verifyCharge*100); err != nil {
		t.Fatal(err)
	}

	s.end = time.Now().Add(50 * time.Millisecond)
	start := time.Now()

	if _, rp := s.holdReceived(context.Background(), sp); !sameReply(rp, replyDataDefer) || time.Since(start) > 5*time.Second {
		t.Fatalf("expired session: %v after %v", rp, time.Since(start))
	}

	b.Release(verifyCharge * 100)

	// An address an envelope change added is no RCPT the daemon saw.
	if reqs := f.requests(); len(reqs) != 1 || strings.Join(reqs[0].SMTP.RcptTo, ",") != "<b@example.test>" {
		t.Fatalf("requests %+v", reqs)
	}
}

// TestVerifyLast: the daemon is called after the end-of-message rules,
// so their deferral leaves no trace that would make the client's retry
// a replay.
func TestVerifyLast(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("accept", "[]"))
	verify := verifying(t, f, 0)
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		verify(ic)
		ic.EndOfMessageRules = []config.StageRule{{ID: "later", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, Action: "defer"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(content+"."), "451 4.7.1")

	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d daemon calls before a deferral", n)
	}
}

// TestVerifyRecipientLimit: with verification, RCPT stops at the
// daemon's limit with 452 4.5.3.
func TestVerifyRecipientLimit(t *testing.T) {
	s := &session{p: &Policy{DKIM2: &Verifier{}}, origins: dkim2.MaxRecipients}
	if rp := s.rcpt(context.Background(), smtp.RcptTo{}); !sameReply(rp, replyTooMany) {
		t.Fatalf("over the limit: %v", rp)
	}

	if s.auth = (&sessionAuth{account: "a"}); sameReply(s.rcptGate(smtp.RcptTo{}), replyTooMany) {
		t.Fatal("a submission is limited")
	}
}

// spoolOf is a spool holding msg.
func spoolOf(t *testing.T, msg string) *spool {
	t.Helper()

	f, err := os.CreateTemp(t.TempDir(), "msg-*")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = f.Close() })

	if _, err := f.WriteString(msg); err != nil {
		t.Fatal(err)
	}

	return &spool{f: f, n: int64(len(msg))}
}

// TestReportDKIM2: stripping removes every field of the own
// authserv-id in one rewrite and reports their occurrences; the daemon's
// fields go on top without stripping; a broken action changes nothing.
func TestReportDKIM2(t *testing.T) {
	s := &session{p: &Policy{DKIM2: &Verifier{AuthservID: "mx.example.test"}}}
	sp := spoolOf(t, "Authentication-Results: mx.example.test; a\r\nX: 1\r\nAuthentication-Results: \"mx.example.test\"; b\r\n"+
		"Authentication-Results: other; c\r\nauthentication-results: MX.EXAMPLE.TEST.; d\r\n\r\nbody\r\n")

	removed, err := s.reportDKIM2(sp, nil, true)
	if err != nil || len(removed) != 3 || removed[0] != 1 || removed[1] != 2 || removed[2] != 4 {
		t.Fatalf("removed %v, %v", removed, err)
	}

	// A local field the daemon adds is not stripped again.
	if _, err := s.reportDKIM2(sp, []dkim2.Action{{Name: "Authentication-Results", Value: "mx.example.test; dkim2=none"}}, false); err != nil {
		t.Fatal(err)
	}

	b, _ := io.ReadAll(io.NewSectionReader(sp.f, 0, sp.n))
	if want := "Authentication-Results: mx.example.test; dkim2=none\r\nX: 1\r\nAuthentication-Results: other; c\r\n\r\nbody\r\n"; string(b) != want {
		t.Fatalf("got %q", b)
	}

	before := sp.f.Name()
	if _, err := s.reportDKIM2(sp, []dkim2.Action{{Name: "Authentication-Results", Value: ""}}, false); err == nil || sp.f.Name() != before {
		t.Fatalf("broken action: %v", err)
	}

	if _, err := s.reportDKIM2(sp, []dkim2.Action{{Name: "Bad Name", Value: "x"}}, false); err == nil || sp.f.Name() != before {
		t.Fatalf("broken name: %v", err)
	}

	// Nothing to change keeps the spool.
	sp = spoolOf(t, "X: 1\r\n\r\nbody\r\n")
	if removed, err := s.reportDKIM2(sp, nil, true); removed != nil || err != nil || sp.edited {
		t.Fatal("no change rewrote the spool")
	}
}

// testOpenVerifierShared: a configured authserv-id in lower case and the
// role's budget.
func testOpenVerifierShared(t *testing.T, ic config.Instance) {
	t.Helper()

	ic.DKIM2.AuthservID = "Auth.Example.Test"
	shared := dkim2.NewBudget(1 << 20)

	if v, _ := openVerifier(ic, nil, quiet, shared); v == nil || v.AuthservID != "auth.example.test" || v.Budget != shared {
		t.Fatalf("configured authserv-id: %+v", v)
	}
}

// TestSameAuthserv: case and one trailing dot do not matter; nothing
// matches an unparsed id.
func TestSameAuthserv(t *testing.T) {
	if !sameAuthserv("MX.example.test.", "mx.example.test") || sameAuthserv("", "") || sameAuthserv("", ".") || sameAuthserv("mx.example", "mx.example.test") {
		t.Fatal("sameAuthserv")
	}
}

// TestOpenVerifier: the verifier exists only with dkim2.verify on an
// enabled daemon; its authserv-id defaults to the host name in lower
// case, and an unreadable capability fails the start.
func TestOpenVerifier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "process")
	if err := os.WriteFile(path, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}

	ic := config.Instance{Hostname: "MX.Example.TEST"}
	ic.DKIM2 = config.DKIM2Daemon{
		Enabled: true, Endpoint: "http://127.0.0.1:9", Timeout: config.Duration(time.Second), MessageBytes: 100,
		WorkingSetBytes: 1 << 20, Tenant: "main", Verify: true, ProcessCapability: config.SecretFile(path),
	}

	v, err := openVerifier(ic, nil, quiet, nil)
	if err != nil || v == nil || v.AuthservID != "mx.example.test" || v.Tenant != "main" || v.MessageBytes != 100 || v.Budget.Free() != 1<<20 {
		t.Fatalf("verifier %+v, %v", v, err)
	}

	testOpenVerifierShared(t, ic)

	for name, mutate := range map[string]func(*config.DKIM2Daemon){
		"disabled":  func(d *config.DKIM2Daemon) { d.Enabled = false },
		"sign only": func(d *config.DKIM2Daemon) { d.Verify, d.Sign = false, true },
	} {
		d := ic
		mutate(&d.DKIM2)

		if v, err := openVerifier(d, nil, quiet, nil); v != nil || err != nil {
			t.Errorf("%s: %+v, %v", name, v, err)
		}
	}

	ic.DKIM2.ProcessCapability = config.SecretFile(filepath.Join(t.TempDir(), "missing"))
	if _, err := openVerifier(ic, nil, quiet, nil); err == nil || strings.Contains(err.Error(), "kkkk") {
		t.Fatalf("missing capability: %v", err)
	}
}

// TestVerifyTooBigSoft: the size refusal is local configuration, so
// soft bounce makes it temporary.
func TestVerifyTooBigSoft(t *testing.T) {
	got, _ := soften(phaseMessage, replyVerifyTooBig)
	if got.Code != 451 || got.Enhanced != (smtp.EnhancedCode{Class: 4, Subject: 7}) {
		t.Fatalf("soft: %+v", got)
	}
}

const verifyHeadersPolicy = `
local p = { inbound = {} }

function p.inbound.end_of_headers(ctx, params)
  for _, h in ipairs(ctx.headers) do
    if h.name == "Authentication-Results" then
      return { action = "reject", reply_key = "header.denied", reason = "blocked" }
    end
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestVerifyHeaderRules: the end_of_headers rules see the header without
// the forged fields of the own authserv-id, and still see others.
func TestVerifyHeaderRules(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))
	verify := verifying(t, f, 0)
	mutate := luaInstance(t, verifyHeadersPolicy)
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		verify(ic)

		ic.LuaBindings = map[string]config.LuaBinding{"headers": {
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.end_of_headers", Mode: "enforce", OnError: "defer",
			Read: []string{"headers"}, Actions: []string{"reject"}, ReplyKeys: []string{"header.denied"}, ReasonKeys: []string{"blocked", "ok"},
			Budget: config.LuaBindingBudget{MaxLookups: -1},
		}}
		ic.RcptRules = slices.DeleteFunc(ic.RcptRules, func(r config.RcptRule) bool { return r.LuaRef != "" })
		ic.MailFromRules, ic.RelayRules, ic.EndOfMessageRules = nil, nil, nil
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "lua", Mode: "enforce", LuaRef: "headers"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Authentication-Results: mx.example.test; dkim2=pass\r\nSubject: hi\r\n\r\nbody\r\n"), "250 2.0.0")

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, sendMessage(t, c, "Authentication-Results: other.example; dkim=pass\r\nSubject: hi\r\n\r\nbody\r\n"), "550 5.7.1")
}

// TestVerifyBudgetShared: a reload keeps the role's one verification
// budget, so transactions spanning it stay within the working set.
func TestVerifyBudgetShared(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))
	h := newReloadHarness(t, verifying(t, f, 0))

	id, err := h.try(func(*config.Instance) {})
	if err != nil || id < 2 {
		t.Fatalf("reload: %d, %v", id, err)
	}

	first, next := h.gen(1), h.gen(id)
	if first == nil || next == nil || first.p.DKIM2 == nil || first.p.DKIM2.Budget != next.p.DKIM2.Budget {
		t.Fatal("a reload built a second budget")
	}
}

// TestVerifyHeaderUnusable: a header that rules or filters made too
// large defers before the daemon call, so no retry meets a replay
// record.
func TestVerifyHeaderUnusable(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))

	c, err := dkim2.New(dkim2.Config{Endpoint: f.endpoint, Timeout: time.Second, Capabilities: map[dkim2.Route]dkim2.Capability{dkim2.RouteProcess: dkim2.Capability(strings.Repeat("k", 32))}})
	if err != nil {
		t.Fatal(err)
	}

	s := &session{p: &Policy{DKIM2: &Verifier{Processor: c, AuthservID: "mx.example.test"}}, end: time.Now().Add(time.Minute), from: "a@example.org", sources: []origin{{received: "b@example.test"}}}
	r := &received{msg: []byte("Subject: x\r\n\r\nbody\r\n"), in: dkim2.Envelope{MailFrom: "a@example.org", RcptTo: []string{"b@example.test"}}}

	sp := spoolOf(t, "X-Big: "+strings.Repeat("a", maxMilterHeader+10)+"\r\n\r\nbody\r\n")
	if rp := s.verifyDKIM2(context.Background(), sp, r); !sameReply(rp, replyDataDefer) {
		t.Fatalf("unusable header: %v", rp)
	}

	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d daemon calls", n)
	}

	// No action leaves the spool as it is.
	sp = spoolOf(t, "Subject: x\r\n\r\nbody\r\n")
	if rp := s.verifyDKIM2(context.Background(), sp, r); rp.Code != 0 || sp.edited {
		t.Fatalf("continue: %v", rp)
	}
}

// TestVerifyAfterBegin: the daemon is asked only after cleanup opened
// the transaction.
func TestVerifyAfterBegin(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))

	c, err := dkim2.New(dkim2.Config{Endpoint: f.endpoint, Timeout: time.Second, Capabilities: map[dkim2.Route]dkim2.Capability{dkim2.RouteProcess: dkim2.Capability(strings.Repeat("k", 32))}})
	if err != nil {
		t.Fatal(err)
	}

	b := dkim2.NewBudget(verifyCharge * 100)
	s := &session{
		p:   &Policy{DKIM2: &Verifier{Processor: c, Budget: b, AuthservID: "mx.example.test"}, CleanupSocket: filepath.Join(t.TempDir(), "none.sock"), DialTimeout: time.Second, HandoffTimeout: time.Second},
		end: time.Now().Add(time.Minute), from: "a@example.org", sources: []origin{{received: "b@example.test"}},
		pending: []cleanupwire.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "mailbox"}},
	}
	sp := spoolOf(t, "Subject: x\r\n\r\nbody\r\n")

	r, rp := s.holdReceived(context.Background(), sp)
	if rp.Code != 0 {
		t.Fatalf("held: %v", rp)
	}

	defer r.done()

	if _, _, rp := s.handoffSpool(context.Background(), sp, r, sp.n, nil); rp.Code == 0 {
		t.Fatal("handed off without cleanup")
	}

	// The whole charge is taken at the end of DATA: two sessions cannot
	// each hold part and wait for the rest.
	if b.Free() != verifyCharge*(100-sp.n) {
		t.Fatalf("held %d", verifyCharge*100-b.Free())
	}

	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d daemon calls", n)
	}
}

// TestReceivedBudget: holding grows only upwards, and done returns what
// is held exactly once.
func TestReceivedBudget(t *testing.T) {
	b := dkim2.NewBudget(100)
	r := &received{budget: b}

	if err := r.grow(context.Background(), time.Now().Add(time.Second), 40); err != nil || b.Free() != 60 {
		t.Fatalf("grow: %v, %d free", err, b.Free())
	}

	if err := r.grow(context.Background(), time.Now().Add(time.Second), 10); err != nil || b.Free() != 60 || r.held != 40 {
		t.Fatalf("shrink: %v, %d free, %d held", err, b.Free(), r.held)
	}

	r.done()
	r.done()

	if b.Free() != 100 {
		t.Fatalf("after done: %d free", b.Free())
	}
}

// TestVerifyReleased: the room and the kept copy go back once the
// daemon has answered, while the transfer to cleanup is still running.
func TestVerifyReleased(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("continue", "[]"))

	c, err := dkim2.New(dkim2.Config{Endpoint: f.endpoint, Timeout: time.Second, Capabilities: map[dkim2.Route]dkim2.Capability{dkim2.RouteProcess: dkim2.Capability(strings.Repeat("k", 32))}})
	if err != nil {
		t.Fatal(err)
	}

	b := dkim2.NewBudget(verifyCharge * (1 << 20))
	path := filepath.Join(shortDir(t), "c.sock")

	l, err := ipc.Listen(ipc.ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	// A cleanup that accepts Begin and reads the content only after it
	// has observed the budget: the transfer is still running then.
	during := make(chan int64, 1)

	go func() {
		conn, _, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		if _, err := ipc.ServerHandshake(conn, time.Now(), time.Second, "mx1", "", cleanupwire.RoleReceive); err != nil {
			return
		}

		if m, err := conn.ReadMessage(); err != nil || m.Op != cleanupwire.OpBegin {
			return
		}

		_ = conn.WriteMessage(cleanupwire.OpReady, cleanupwire.Ready{QueueID: "Q1"})
		_ = conn.Flush()

		// Wait for the first content frame: the daemon has answered.
		cr := conn.Content(cleanupwire.OpEnd)
		buf := make([]byte, 1)
		_, _ = cr.Read(buf)

		during <- b.Free()

		_, _ = io.Copy(io.Discard, cr)
	}()

	s := &session{
		p:   &Policy{Instance: "mx1", DKIM2: &Verifier{Processor: c, Budget: b, AuthservID: "mx.example.test"}, CleanupSocket: path, CleanupUID: ipc.ServerUID(-1), DialTimeout: time.Second, HandoffTimeout: 5 * time.Second},
		end: time.Now().Add(time.Minute), from: "a@example.org", sources: []origin{{received: "b@example.test"}},
		pending: []cleanupwire.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "mailbox"}},
	}
	sp := spoolOf(t, "Subject: x\r\n\r\n"+strings.Repeat("body line\r\n", 80000))

	r, rp := s.holdReceived(context.Background(), sp)
	if rp.Code != 0 {
		t.Fatalf("held: %v", rp)
	}

	if _, _, rp := s.handoffSpool(context.Background(), sp, r, sp.n, sha256.New()); rp.Code != 0 {
		t.Fatalf("handoff: %v", rp)
	}

	select {
	case free := <-during:
		if free != verifyCharge*(1<<20) {
			t.Fatalf("during the transfer: %d free", free)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the transfer was not observed")
	}

	if len(f.requests()) != 1 || r.msg != nil {
		t.Fatalf("%d calls, copy kept", len(f.requests()))
	}
}

// TestVerifyAdvertisedLimit (RFC 9422 §4.2): with DKIM2
// verification, LIMITS RCPTMAX names the verification ceiling when the
// configured recipient limit is higher, and the configured limit without.
func TestVerifyAdvertisedLimit(t *testing.T) {
	f := newFakeVerifier(t, http.StatusOK, processAnswer("accept", "[]"))

	for _, tc := range []struct {
		verify bool
		want   string
	}{{true, "LIMITS RCPTMAX=" + strconv.Itoa(dkim2.MaxRecipients) + " "}, {false, "LIMITS RCPTMAX=5000 "}} {
		mutate := func(ic *config.Instance) {
			ic.Limits.MaxAcceptedRecipients = 5000
			if tc.verify {
				verifying(t, f, 0)(ic)
			}
		}

		addrs, _ := pipelineWith(t, mutate, nil)
		c := dial(t, addrs["mx"])

		if got := c.ehlo(); !strings.Contains(got, tc.want) {
			t.Fatalf("verify %v: %q", tc.verify, got)
		}

		expect(t, c.cmd("QUIT"), "221")
	}
}
