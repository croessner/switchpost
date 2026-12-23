package deliver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/hooks/hookstest"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/smtp"
)

// scanner is a synthetic MTA Hooks scanner on loopback: it echoes the
// requested subscriptions and answers each hook request with what its
// answer function returns ("" for no body).
type scanner struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
	answer func(body map[string]any) (int, string)
}

func startScanner(t *testing.T, answer func(body map[string]any) (int, string)) *scanner {
	t.Helper()

	s := &scanner{answer: answer}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /registrations", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any

		_ = json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Location", "/registrations/r1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "hookEndpoint": "/hooks/r1", "serialization": "application/json", "subscriptions": req["subscriptions"]})
	})
	mux.HandleFunc("DELETE /registrations/r1", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /hooks/r1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any

		_ = json.NewDecoder(r.Body).Decode(&body)

		s.mu.Lock()
		s.bodies = append(s.bodies, body)
		s.mu.Unlock()

		code, patch := s.answer(body)
		if patch == "" {
			w.WriteHeader(code)

			return
		}

		w.Header().Set("Content-Type", "application/json-patch+json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, patch)
	})

	s.srv = httptest.NewServer(hookstest.CBOR(mux))
	t.Cleanup(s.srv.Close)

	return s
}

func (s *scanner) requests(stage string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []map[string]any

	for _, b := range s.bodies {
		if b["stage"] == stage {
			out = append(out, b)
		}
	}

	return out
}

// reg registers with the scanner over loopback HTTP.
func (s *scanner) reg(t *testing.T, subs ...config.HookSub) *hookhost.Reg {
	t.Helper()

	return s.regAs(t, "audit", subs...)
}

// regAs registers under the given registration name.
func (s *scanner) regAs(t *testing.T, name string, subs ...config.HookSub) *hookhost.Reg {
	t.Helper()

	token := filepath.Join(t.TempDir(), "hook-token")
	if err := os.WriteFile(token, []byte("synthetic-hook-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := hookhost.Open("out.example.test", name, config.HookRegistration{
		RegistrationURL: s.srv.URL + "/registrations", LoopbackPlaintext: true, Bearer: config.SecretFile(token),
		Timeout: config.Duration(2 * time.Second), TTL: config.Duration(time.Hour), RenewBefore: config.Duration(time.Minute),
		MaxReplyBytes: 65536, MaxRetries: 0, RetryInterval: config.Duration(20 * time.Millisecond), Subscriptions: subs,
		MaxMessageBytes: 1 << 20, WorkingSetBytes: 1 << 26, Serialization: scannerSpeaks,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(r.Close)

	return r
}

var outboundGrants = []config.HookGrant{
	{Path: "/envelope/to/*/status", Values: []string{"deferred", "failed", "discarded"}, Max: -1},
	{Path: "/envelope/to/*/response", Max: -1},
	{Path: "/envelope/to/*/nextAttemptAt", Max: -1},
	{Path: "/envelope/to/*/nextDsnAt", Max: -1},
}

// recipients returns the addresses of a hook request.
func recipients(body map[string]any) []string {
	env, _ := body["envelope"].(map[string]any)
	to, _ := env["to"].([]any)

	var out []string

	for _, r := range to {
		m, _ := r.(map[string]any)
		a, _ := m["address"].(string)
		out = append(out, a)
	}

	return out
}

// patchFor builds a patch that sets fields of the named recipients.
func patchFor(body map[string]any, set map[string]string) string {
	var ops []string

	for i, a := range recipients(body) {
		if v, ok := set[a]; ok {
			for _, op := range strings.Split(v, "|") {
				k, val, _ := strings.Cut(op, "=")
				ops = append(ops, fmt.Sprintf(`{"op":"replace","path":"/envelope/to/%d/%s","value":%s}`, i, k, val))
			}
		}
	}

	if len(ops) == 0 {
		return ""
	}

	return "[" + strings.Join(ops, ",") + "]"
}

func (f *fixture) delivererWith(routes map[string]Route, regs ...*hookhost.Reg) {
	f.t.Helper()

	svc := New(Config{
		Instance: "mx1", QueueSocket: f.qsock, QueueUID: ipc.ServerUID(-1), LocalName: "out.example.test", Parallel: 2, Routes: routes,
		Client: func(c *smtp.ClientConfig) { c.DataFinalTimeout = 2 * time.Second }, Hooks: regs,
	})

	serve(f.t, func(ctx context.Context) { _ = svc.Run(ctx, ctx) })
}

// TestOutboundHookStages: a scanner fails, defers with a next attempt
// time and discards at route, discards at transmit, and suppresses the
// report of a peer's failure at delivery; only the rest is sent, and the
// queue manager records each outcome (MTA Hooks -03 §§2.3, 6.5, 6.7;
// M3.3 WP-7).
func TestOutboundHookStages(t *testing.T) {
	f := newFixture(t)

	var (
		mu    sync.Mutex
		rcpts []string
	)

	p := &peer{rcpt: func(a string) string {
		mu.Lock()

		rcpts = append(rcpts, a)
		mu.Unlock()

		if strings.HasPrefix(a, "e@") {
			return "550 5.1.1 unknown"
		}

		return "250 2.1.5 ok"
	}, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	next := time.Now().Add(42 * time.Minute).UTC().Truncate(time.Second)
	dsnAt := next.Add(time.Hour) // M3.5 WP-7: reschedules the delay notice

	s := startScanner(t, func(body map[string]any) (int, string) {
		var set map[string]string

		switch body["stage"] {
		case "route":
			set = map[string]string{
				"b@remote.test": `status="failed"|response={"code":554,"enhancedCode":"5.7.0","message":"policy"}`,
				"c@remote.test": `status="deferred"|nextAttemptAt="` + next.Format(time.RFC3339) + `"|nextDsnAt="` + dsnAt.Format(time.RFC3339) + `"`,
			}
		case "transmit":
			set = map[string]string{"d@remote.test": `status="discarded"`}
		case "delivery":
			set = map[string]string{"e@remote.test": `status="discarded"`}
		}

		if pt := patchFor(body, set); pt != "" {
			return http.StatusOK, pt
		}

		return http.StatusNoContent, ""
	})

	reg := s.reg(t, config.HookSub{Stages: []string{"route", "transmit", "delivery"}, Properties: []string{"/queue", "/envelope"}, Grants: outboundGrants, OnFailure: "tempfail"})

	qid := f.publish("a@example.test", message, "relay", "a@remote.test", "b@remote.test", "c@remote.test", "d@remote.test", "e@remote.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, reg)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[4].State.Final() })

	checkStageOutcomes(t, j, next)

	if got := j.Rcpts[2].DelayAt; !got.Equal(dsnAt) {
		t.Errorf("delay notice at %v, want %v", got, dsnAt)
	}

	mu.Lock()
	sent := slices.Clone(rcpts)
	mu.Unlock()

	if !slices.Equal(sent, []string{"a@remote.test", "e@remote.test"}) {
		t.Fatalf("RCPT sent for %v", sent)
	}

	checkStageRequests(t, s, qid)
}

// TestOutboundHookTempfail: a failing scanner with onFailure tempfail at
// route keeps every recipient deferred without sending and without
// counting an attempt; with continue the mail goes out unchanged (§7.3).
func TestOutboundHookTempfail(t *testing.T) {
	for _, onFailure := range []string{"tempfail", "continue"} {
		t.Run(onFailure, func(t *testing.T) {
			f := newFixture(t)
			p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
			addr := p.listen(t, "tcp", "127.0.0.1:0")

			s := startScanner(t, func(map[string]any) (int, string) { return http.StatusInternalServerError, "" })
			reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, OnFailure: onFailure})

			qid := f.publish("a@example.test", message, "relay", "x@remote.test")
			f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, reg)

			if onFailure == "continue" {
				if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
					t.Fatalf("continue: %+v", j.Rcpts[0])
				}

				return
			}

			j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 })
			if r := j.Rcpts[0]; r.State != queue.StateDeferred || r.Attempts != 0 || r.Reason != reasonHookSkipped {
				t.Fatalf("tempfail: %+v", r)
			}

			p.mu.Lock()
			defer p.mu.Unlock()

			if p.dots != 0 {
				t.Fatal("a skipped transaction was sent")
			}
		})
	}
}

// TestOutboundHookUncertainHidden: after a lost final reply the delivery
// stage never sees the uncertain recipient, so no scanner can fail or
// discard a possible handoff (ARCHITECTURE "Control suppression").
func TestOutboundHookUncertainHidden(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return nil }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	s := startScanner(t, func(body map[string]any) (int, string) {
		return http.StatusOK, patchFor(body, map[string]string{"x@remote.test": `status="discarded"`})
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"delivery"}, Properties: []string{"/envelope"}, Grants: outboundGrants, OnFailure: "continue"})

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, reg)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Attempts > 0 })
	if r := j.Rcpts[0]; r.State != queue.StateUncertain {
		t.Fatalf("uncertain recipient: %+v", r)
	}

	if n := len(s.requests("delivery")); n != 0 {
		t.Fatalf("delivery invoked %d times for an uncertain recipient", n)
	}
}

func checkStageOutcomes(t *testing.T, j filestore.Job, next time.Time) {
	t.Helper()

	if r := j.Rcpts[0]; r.State != queue.StateRelayed {
		t.Fatalf("untouched recipient: %+v", r)
	}

	if r := j.Rcpts[1]; r.State != queue.StateFailed || r.Code != 554 || r.Enhanced != "5.7.0" || !r.ReportPending || r.Reason != reasonHookFailed {
		t.Fatalf("failed at route: %+v", r)
	}

	if r := j.Rcpts[2]; r.State != queue.StateDeferred || !r.Due.Equal(next) || r.Reason != reasonHookDeferred {
		t.Fatalf("deferred at route: %+v, want due %v", r, next)
	}

	for _, k := range []int{3, 4} {
		if r := j.Rcpts[k]; r.State != queue.StateFailed || r.ReportPending || r.Reason != reasonHookDiscarded {
			t.Fatalf("discarded recipient %d: %+v", k, r)
		}
	}
}

func checkStageRequests(t *testing.T, s *scanner, qid queue.QueueID) {
	t.Helper()

	route, transmit, delivery := s.requests("route"), s.requests("transmit"), s.requests("delivery")
	if len(route) != 1 || len(recipients(route[0])) != 5 || len(transmit) != 1 || !slices.Equal(recipients(transmit[0]), []string{"a@remote.test", "d@remote.test", "e@remote.test"}) {
		t.Fatalf("route %v, transmit %v", route, transmit)
	}

	if len(delivery) != 1 || len(recipients(delivery[0])) != 5 {
		t.Fatalf("delivery %v", delivery)
	}

	if q, _ := route[0]["queue"].(map[string]any); q["id"] != string(qid) || q["expiresAt"] == nil {
		t.Fatalf("queue property %v", route[0]["queue"])
	}
}

// TestDecidedResponse: a scanner's reply is used only in the class of
// its outcome; a failure that kept the last attempt's 4xx reply gets the
// default 5xx reply.
func TestDecidedResponse(t *testing.T) {
	for name, c := range map[string]struct {
		resp     map[string]any
		code     int
		enhanced string
	}{
		"none":        {nil, 550, "5.7.1"},
		"same class":  {response(554, "5.7.0"), 554, "5.7.0"},
		"no enhanced": {response(553, ""), 553, ""},
		"kept 4xx":    {response(451, "4.4.1"), 550, "5.7.1"},
	} {
		if r := decided(3, queuewire.OutcomeFailed, reasonHookFailed, c.resp, 550, "5.7.1"); r.Code != c.code || r.Enhanced != c.enhanced || r.Recipient != 3 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// TestOutboundHookHiddenCopy: an automatic blind copy is never shown to
// an outbound scanner and is sent as without hooks, so no scanner can
// drop a compliance copy.
func TestOutboundHookHiddenCopy(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	s := startScanner(t, func(body map[string]any) (int, string) {
		if pt := patchFor(body, map[string]string{"x@remote.test": `status="discarded"`, "copy@archive.test": `status="discarded"`}); pt != "" {
			return http.StatusOK, pt
		}

		return http.StatusNoContent, ""
	})
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, Grants: outboundGrants, OnFailure: "continue"})

	qid := f.publishHidden("a@example.test", message, "relay", "x@remote.test", "copy@archive.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, reg)

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })

	if j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonHookDiscarded || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("states %+v", j.Rcpts)
	}

	for _, b := range s.requests("route") {
		if slices.Contains(recipients(b), "copy@archive.test") {
			t.Fatalf("hidden copy shown: %v", recipients(b))
		}
	}
}

// publishHidden publishes rcpts, the last one an automatic blind copy.
func (f *fixture) publishHidden(from, content, route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	e := queue.Envelope{From: from}

	for i, r := range rcpts {
		rc := queue.Recipient{Original: r, Effective: r, Route: route}
		if i == len(rcpts)-1 {
			rc.Via = []queue.Via{{Origin: queue.NoOrigin, Address: r, RuleID: "archive", Hidden: true}}
		}

		e.Recipients = append(e.Recipients, rc)
	}

	acc := queue.NewAcceptanceID()
	if _, err := f.st.Prepare(acc, time.Now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}

	n, sum, err := f.st.WriteContent(acc, strings.NewReader(content))
	if err != nil {
		f.t.Fatal(err)
	}

	qid, err := f.st.Publish(acc, e, n, sum, policy)
	if err != nil {
		f.t.Fatal(err)
	}

	return qid
}

// TestHookNoticeOnly: a scanner that changes only
// nextDsnAt makes no decision on the recipient: the attempt's own result
// stands, and the time joins it only when it is a deferral.
func TestHookNoticeOnly(t *testing.T) {
	at := "2026-12-20T15:00:00Z"
	view := func(dsn any) map[string]any {
		return map[string]any{"envelope": map[string]any{"to": []any{
			map[string]any{"address": "a@remote.test", "status": "deferred", "nextAttemptAt": nil, "nextDsnAt": dsn, "route": map[string]any{"name": "relay"}},
		}}}
	}

	for _, tc := range []struct {
		name string
		res  queuewire.Result
		want time.Time
	}{
		{"deferred attempt", queuewire.Result{Recipient: 0, Outcome: queuewire.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "budget.wait", NotBefore: time.Unix(1e9, 0)}, time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)},
		{"delivered attempt", queuewire.Result{Recipient: 0, Outcome: queuewire.OutcomeRelayed, Code: 250, Enhanced: "2.0.0"}, time.Time{}},
	} {
		a := &run{s: &Service{cfg: Config{Log: slog.New(slog.DiscardHandler)}}, l: queuewire.Lease{QueueID: "Q1", Recipients: []queuewire.LeaseRecipient{{Index: 0, Address: "a@remote.test"}}},
			hk: []hookRcpt{{status: statusDeferred}}}

		a.apply("route", "scan", []int{0}, view(nil), view(at))

		if h := a.hk[0]; h.decided || h.dsnAt != at {
			t.Fatalf("%s: %+v", tc.name, h)
		}

		got := a.hookResults([]queuewire.Result{tc.res})[0]
		if got.Reason != tc.res.Reason || got.Outcome != tc.res.Outcome || !got.NotBefore.Equal(tc.res.NotBefore) || !got.DelayAt.Equal(tc.want) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// TestOutboundHookDSN: a report the queue manager generated passes the
// dsn stage alone, as a whole, with queue naming the reported original;
// a scanner discards one report recipient, which is final without a
// report, and the other is sent. The original passes no dsn stage, and
// under tempfail a failing scanner holds the report back without an
// attempt (MTA Hooks -03 §§2.3, 6.5, 7.3; M3.5 WP-7b).
func TestOutboundHookDSN(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("fail=", fail), func(t *testing.T) {
			f := newFixture(t)

			var (
				mu    sync.Mutex
				rcpts []string
			)

			p := &peer{rcpt: func(a string) string {
				mu.Lock()

				rcpts = append(rcpts, a)
				mu.Unlock()

				if a == "x@remote.test" {
					return "550 5.1.1 unknown"
				}

				return "250 2.1.5 ok"
			}, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
			addr := p.listen(t, "tcp", "127.0.0.1:0")

			s := startScanner(t, func(body map[string]any) (int, string) {
				if fail {
					return http.StatusInternalServerError, ""
				}

				if pt := patchFor(body, map[string]string{"b@example.test": `status="discarded"`}); pt != "" {
					return http.StatusOK, pt
				}

				return http.StatusNoContent, ""
			})
			// A second registration for the other outbound stages sees
			// the original only, never the report.
			other := startScanner(t, func(map[string]any) (int, string) { return http.StatusNoContent, "" })
			// The filter matches the report as a whole (§4.1): b is in
			// the request through a.
			reg := s.reg(t, config.HookSub{Stages: []string{"dsn"}, Filter: config.HookFilter{HookCondition: config.HookCondition{EnvelopeTo: "a@example.test"}}, Properties: []string{"/queue", "/envelope"},
				Grants: []config.HookGrant{{Path: "/envelope/to/*/status", Values: []string{"discarded"}, Max: -1}}, OnFailure: "tempfail"})
			regOther := other.regAs(t, "other", config.HookSub{Stages: []string{"route", "transmit", "delivery"}, Properties: []string{"/queue", "/envelope"}})

			orig := f.publish("a@example.test", message, "relay", "x@remote.test")
			f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, reg, regOther)
			f.waitFinal(orig, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

			rep := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: orig, Recipients: []int{0}}}, message, "relay", "a@example.test", "b@example.test")

			if fail {
				checkReportSkipped(t, f.waitFinal(rep, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 && j.Rcpts[1].Failures > 0 }))
				checkDSNRequests(t, s, orig, []string{"a@example.test", "b@example.test"})

				return
			}

			checkReportOutcomes(t, f.waitFinal(rep, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() }))

			mu.Lock()
			sent := slices.Clone(rcpts)
			mu.Unlock()

			if !slices.Equal(sent, []string{"x@remote.test", "a@example.test"}) {
				t.Fatalf("RCPT sent for %v", sent)
			}

			checkDSNRequests(t, s, orig, []string{"a@example.test", "b@example.test"})
			checkOtherRequests(t, other, orig)
		})
	}
}

// checkOtherRequests: the registration without dsn saw only the
// original, at route and delivery (transmit sends no request for a
// recipient refused at RCPT).
func checkOtherRequests(t *testing.T, s *scanner, orig queue.QueueID) {
	t.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, b := range s.bodies {
		if q, _ := b["queue"].(map[string]any); q["id"] != string(orig) || !slices.Equal(recipients(b), []string{"x@remote.test"}) {
			t.Fatalf("other registration saw stage %v queue %v recipients %v", b["stage"], q, recipients(b))
		}
	}

	if len(s.bodies) < 2 {
		t.Fatalf("other registration saw %d requests", len(s.bodies))
	}
}

// checkReportSkipped: a tempfail skip keeps every report recipient
// deferred without an attempt.
func checkReportSkipped(t *testing.T, j filestore.Job) {
	t.Helper()

	for _, r := range j.Rcpts {
		if r.State != queue.StateDeferred || r.Attempts != 0 || r.Reason != reasonHookSkipped {
			t.Fatalf("tempfail: %+v", r)
		}
	}
}

// checkReportOutcomes: a is relayed, the discarded b is final without a
// report.
func checkReportOutcomes(t *testing.T, j filestore.Job) {
	t.Helper()

	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateFailed || j.Rcpts[1].ReportPending || j.Rcpts[1].Reason != reasonHookDiscarded {
		t.Fatalf("report outcomes: %+v", j.Rcpts)
	}
}

// checkDSNRequests: every request was at the dsn stage for the report as
// a whole, queue naming the original, each recipient still accepted.
func checkDSNRequests(t *testing.T, s *scanner, orig queue.QueueID, want []string) {
	t.Helper()

	s.mu.Lock()
	bodies := slices.Clone(s.bodies)
	s.mu.Unlock()

	if len(bodies) == 0 {
		t.Fatal("no dsn request")
	}

	for _, b := range bodies {
		q, _ := b["queue"].(map[string]any)
		if b["stage"] != "dsn" || q["id"] != string(orig) || q["expiresAt"] != nil || !slices.Equal(recipients(b), want) {
			t.Fatalf("request: stage %v queue %v recipients %v", b["stage"], q, recipients(b))
		}

		to, _ := b["envelope"].(map[string]any)["to"].([]any)
		for _, r := range to {
			if st := r.(map[string]any)["status"]; st != "accepted" {
				t.Fatalf("status %v at dsn", st)
			}
		}
	}
}

// TestHookStateReport: a report recipient stays accepted after an
// attempt, since dsn allows only accepted to discarded (§6.5 Table 5);
// a normal recipient is deferred.
func TestHookStateReport(t *testing.T) {
	for _, report := range []string{"", "Q0"} {
		a := &run{l: queuewire.Lease{Report: report, Recipients: []queuewire.LeaseRecipient{{Address: "a@example.test", Attempts: 1, Code: 451, Enhanced: "4.4.1"}}}}

		want := statusDeferred
		if report != "" {
			want = statusAccepted
		}

		h := a.hookState()[0]
		if h.status != want || (h.response == nil) != (report != "") {
			t.Errorf("report %q: status %s response %v, want %s", report, h.status, h.response, want)
		}
	}
}

// TestOutboundHookData (M14, draft-03 §§5.2, 5.4, 5.8): outbound scanners see
// what was kept with the message, its parameters and, on a retry, the last
// attempt; what they add is there for the next attempt.
func TestOutboundHookData(t *testing.T) {
	s := startScanner(t, func(body map[string]any) (int, string) {
		if ext, _ := body["ext"].(map[string]any); body["stage"] == "route" && ext["org.out"] == nil {
			return 200, `[{"op":"add","path":"/ext/org.out","value":{"seen":1}},{"op":"replace","path":"/traceId","value":"T-1"}]`
		}

		return 204, ""
	})

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.Retry = queue.RetryPolicy{InitialInterval: 50 * time.Millisecond, MaxInterval: time.Second, MaxAttempts: 5, MaxAge: time.Hour}
	})

	var tries atomic.Int32

	p := &peer{rcpt: func(string) string {
		if tries.Add(1) == 1 {
			return "451 4.3.0 later"
		}

		return "250 2.1.5 ok"
	}, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publish("a@example.test", message, "relay", "a@remote.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, s.reg(t, config.HookSub{
		Stages: []string{"route", "delivery"}, Properties: []string{"/envelope", "/ext", "/traceId"}, OnFailure: "tempfail",
		Grants: []config.HookGrant{{Path: "/ext", Max: -1}, {Path: "/traceId", Max: -1}},
	}))

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if j.Env.HookData != `{"traceId":"T-1","ext":{"org.out":{"seen":1}}}` {
		t.Errorf("kept %s", j.Env.HookData)
	}

	at := func(body map[string]any, path string) string {
		ptr, _ := hooks.ParsePointer(path)
		v, _ := hooks.Get(body, ptr)
		b, _ := json.Marshal(v)

		return string(b)
	}

	route, delivery := s.requests("route"), s.requests("delivery")
	if len(route) != 2 || len(delivery) != 2 {
		t.Fatalf("%d route and %d delivery requests", len(route), len(delivery))
	}

	host, port, _ := net.SplitHostPort(addr)

	for i, tc := range []struct {
		body map[string]any
		want map[string]string
	}{
		{route[0], map[string]string{"/traceId": "null", "/ext": "{}", "/envelope/to/0/lastAttempt": "null", "/envelope/from/parameters/SIZE": `"` + strconv.Itoa(len(message)) + `"`}},
		{delivery[0], map[string]string{"/traceId": `"T-1"`, "/ext/org.out/seen": "1", "/envelope/to/0/lastAttempt/remote/port": port, "/envelope/to/0/response/code": "451"}},
		{route[1], map[string]string{
			"/traceId": `"T-1"`, "/ext/org.out/seen": "1", "/envelope/to/0/attempts": "1", "/envelope/to/0/lastAttempt/remote/ip": `"` + host + `"`,
			"/envelope/to/0/lastAttempt/remote/port": port, "/envelope/to/0/lastAttempt/sourceIp": `"127.0.0.1"`, "/envelope/to/0/lastAttempt/tls": "null",
		}},
	} {
		for path, want := range tc.want {
			if got := at(tc.body, path); got != want {
				t.Errorf("request %d %s: %s, want %s", i, path, got, want)
			}
		}
	}
}

// TestOutboundHookContent (M14, draft-03 §6.7): at transmit a scanner changes the
// copy of this transaction only, the next attempt starts from the queued
// message; at dsn it changes the report. A message above its limit fails the
// scanner, never the filter that looks into it.
func TestOutboundHookContent(t *testing.T) {
	var (
		mu    sync.Mutex
		texts []string
	)

	s := startScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		ptr, _ := hooks.ParsePointer("/message/bodyValues/1/value")
		v, _ := hooks.Get(body, ptr)
		text, _ := v.(string)
		texts = append(texts, fmt.Sprint(body["stage"], ":", text))

		return 200, `[{"op":"replace","path":"/message/bodyValues/1/value","value":"changed at ` + fmt.Sprint(body["stage"]) + `"},` +
			`{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" ` + strconv.Itoa(len(texts)) + `"}}]`
	})

	run := func(limit int64, p *peer) (*fixture, *hookhost.Reg) {
		f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
			c.Retry = queue.RetryPolicy{InitialInterval: 50 * time.Millisecond, MaxInterval: time.Second, MaxAttempts: 5, MaxAge: time.Hour}
		})

		sub := func(stage string) config.HookSub {
			return config.HookSub{Stages: []string{stage}, Properties: []string{"/message/bodyValues"}, Grants: []config.HookGrant{{Path: "/message", Max: -1}}, OnFailure: "tempfail",
				Filter: config.HookFilter{HookCondition: config.HookCondition{Subject: "synthetic"}}}
		}

		reg := s.reg(t, sub("transmit"), sub("dsn"))
		reg.MaxMessage = limit
		f.delivererWith(map[string]Route{"relay": {NextHop: p.listen(t, "tcp", "127.0.0.1:0")}}, reg)

		return f, reg
	}

	tries := 0
	p := &peer{rcpt: func(a string) string {
		if a == "x@remote.test" {
			return "550 5.1.1 unknown"
		}

		return "250 2.1.5 ok"
	}, final: func([]string) []string {
		if tries++; tries == 1 {
			return []string{"451 4.3.0 later"}
		}

		return []string{"250 2.0.0 queued"}
	}}

	f, _ := run(1<<20, p)
	failed := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.waitFinal(failed, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	qid := f.publish("a@example.test", message, "relay", "a@remote.test")
	f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	rep := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: failed, Recipients: []int{0}}}, message, "relay", "a@example.test")
	f.waitFinal(rep, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })

	changed := func(n int, stage string) string {
		return "X-Scan: " + strconv.Itoa(n) + "\r\nSubject: synthetic\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nMIME-Version: 1.0\r\n\r\nchanged at " + stage + "\r\n"
	}

	p.mu.Lock()
	if want := []string{changed(2, "transmit"), changed(3, "transmit"), changed(4, "dsn")}; !slices.Equal(p.messages, want) {
		t.Errorf("sent %q, want %q", p.messages, want)
	}
	p.mu.Unlock()

	mu.Lock()
	if want := []string{"transmit:.leading dot\nbody\n", "transmit:.leading dot\nbody\n", "transmit:.leading dot\nbody\n", "dsn:.leading dot\nbody\n"}; !slices.Equal(texts, want) {
		t.Errorf("shown %q", texts)
	}
	mu.Unlock()

	// Too large for the scanner: tempfail keeps the message, unsent.
	q := &peer{rcpt: p.rcpt, final: p.final}
	f, _ = run(10, q)
	qid = f.publish("a@example.test", message, "relay", "a@remote.test")
	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Failures > 0 })

	q.mu.Lock()
	defer q.mu.Unlock()

	if j.Rcpts[0].Reason != reasonHookSkipped || len(q.messages) != 0 {
		t.Errorf("too large: %+v, sent %q", j.Rcpts[0], q.messages)
	}
}

// TestScannersAlone (M14): one scanner's limit is not another's, a refused patch
// changes nothing of what it holds, and at delivery a recipient shows its own
// attempt only.
func TestScannersAlone(t *testing.T) {
	var small, large atomic.Int32

	seen := func(n *atomic.Int32) *scanner {
		return startScanner(t, func(map[string]any) (int, string) {
			n.Add(1)

			return 204, ""
		})
	}

	sub := config.HookSub{Stages: []string{"transmit"}, Properties: []string{"/message/bodyValues"}, OnFailure: "continue"}
	a, b := seen(&small).regAs(t, "small", sub), seen(&large).regAs(t, "large", sub)
	a.MaxMessage = 10

	_, addr, sent := countingPeer(t)

	f := newFixture(t)
	qid := f.publish("a@example.test", message, "relay", "a@remote.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, a, b)
	f.waitFinal(qid, settled(1))

	if small.Load() != 0 || large.Load() != 1 || len(sent()) != 1 {
		t.Errorf("small asked %d times, large %d, sent to %v", small.Load(), large.Load(), sent())
	}
}

// TestRefusedChoice (M14): a route choice in a patch that is refused for another
// reason has no effect (draft-03 §6.2).
func TestRefusedChoice(t *testing.T) {
	s := startScanner(t, func(map[string]any) (int, string) {
		return 200, `[{"op":"add","path":"/envelope/to/0/route/port","value":9},{"op":"add","path":"/ext/org.big","value":{"v":"` + strings.Repeat("x", 20000) + `"}}]`
	})
	_, addr, sent := countingPeer(t)

	f := newFixture(t)
	qid := f.publish("a@example.test", message, "relay", "a@remote.test")
	reg := s.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope", "/ext"}, OnFailure: "continue",
		Grants: []config.HookGrant{{Path: "/envelope/to/*/route/port", Max: -1}, {Path: "/ext", Max: -1}}})
	f.delivererSel(map[string]Route{"relay": {NextHop: addr}}, []Choice{{Hook: "audit"}}, reg)

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].Override != "" || len(sent()) != 1 {
		t.Errorf("a refused choice: %+v, sent to %v", j.Rcpts[0], sent())
	}
}

// TestOwnAttempt (M14, draft-03 §5.4): a recipient a scanner held back shows no
// attempt at delivery, whoever else was reached.
func TestOwnAttempt(t *testing.T) {
	s := startScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] == "route" {
			return 200, patchFor(body, map[string]string{"held@remote.test": `status="deferred"`})
		}

		return 204, ""
	})
	_, addr, _ := countingPeer(t)

	f := newFixture(t)
	qid := f.publish("a@example.test", message, "relay", "held@remote.test", "sent@remote.test")
	f.delivererWith(map[string]Route{"relay": {NextHop: addr}}, s.reg(t, config.HookSub{Stages: []string{"route", "delivery"}, Properties: []string{"/envelope"}, OnFailure: "tempfail", Grants: outboundGrants}))
	f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[1].State.Final() })

	got := s.requests("delivery")
	if len(got) == 0 {
		t.Fatal("no delivery request")
	}

	to, _ := got[0]["envelope"].(map[string]any)["to"].([]any)
	for i, attempted := range []bool{false, true} {
		if (to[i].(map[string]any)["lastAttempt"] != nil) != attempted {
			t.Errorf("recipient %d: %v", i, to[i])
		}
	}
}

// scannerSpeaks is the serialization the scanners of these tests register with.
var scannerSpeaks = "json"

// TestHooksOverCBOR: every scanner test gives the same results when requests and
// patches travel as CBOR (draft-03 §2.2).
func TestHooksOverCBOR(t *testing.T) {
	scannerSpeaks = "cbor"

	defer func() { scannerSpeaks = "json" }()

	for name, test := range map[string]func(*testing.T){
		"OutboundHookStages":        TestOutboundHookStages,
		"OutboundHookTempfail":      TestOutboundHookTempfail,
		"OutboundHookHiddenCopy":    TestOutboundHookHiddenCopy,
		"OutboundHookDSN":           TestOutboundHookDSN,
		"OutboundHookData":          TestOutboundHookData,
		"OutboundHookContent":       TestOutboundHookContent,
		"RouteSelectionHook":        TestRouteSelectionHook,
		"RouteSelectionTwoScanners": TestRouteSelectionTwoScanners,
		"DirectRoute":               TestDirectRoute,
	} {
		t.Run(name, test)
	}
}
