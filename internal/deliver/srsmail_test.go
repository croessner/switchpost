package deliver

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
	"github.com/croessner/switchpost/smtp"
)

// fakeSRSMail is an independent stand-in for the srsmail API: it keeps
// contexts by ID as srsmail does, so a repeated registration of the same
// plan is idempotent, and answers deliver from a script.
type fakeSRSMail struct {
	mu       sync.Mutex
	calls    []string
	auth     []string
	contexts map[string]srsContext
	accepted map[string]bool
	complete map[string]bool
	// register, commit and deliver give the HTTP status and code of the
	// next calls, one by one; an empty script succeeds.
	register []fakeReply
	commit   []fakeReply
	deliver  []fakeReply
	// returns keeps return deliveries by ID; target is the issued target
	// a validation names, returnsScript answers return deliveries.
	returns       map[string]srsReturn
	target        string
	returnsScript []fakeReply
	returnCalls   []srsReturn
	// validateStatus is the HTTP status of validations, 200 when zero;
	// with validateCode they answer that refusal.
	validateStatus int
	validateCode   string
}

type fakeReply struct {
	status int
	code   string
	// result replaces "error" as the status of the Result; with the
	// prefix "raw:" the rest is the whole reply body, and code, if set,
	// its Location.
	result string
}

func (f *fakeSRSMail) listen(t *testing.T) string {
	t.Helper()

	sock := filepath.Join(shortDir(t), "srs.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	f.contexts, f.accepted, f.complete, f.returns = map[string]srsContext{}, map[string]bool{}, map[string]bool{}, map[string]srsReturn{}
	srv := &http.Server{Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: time.Second}

	go func() { _ = srv.Serve(l) }()

	t.Cleanup(func() { _ = srv.Close() })

	return sock
}

func (f *fakeSRSMail) reply(w http.ResponseWriter, status int, s, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	if raw, ok := strings.CutPrefix(s, "raw:"); ok {
		_, _ = w.Write([]byte(raw))

		return
	}

	if s == "" {
		// A ReturnResult: the issued target.
		_ = json.NewEncoder(w).Encode(map[string]string{"recipient": f.target, "issued_at": "2026-12-21T00:00:00Z", "expires_at": "2027-01-11T00:00:00Z"})

		return
	}

	_ = json.NewEncoder(w).Encode(srsReply{Status: s, Code: code})
}

func next(script *[]fakeReply) (fakeReply, bool) {
	if len(*script) == 0 {
		return fakeReply{}, false
	}

	r := (*script)[0]
	*script = (*script)[1:]

	return r, true
}

func (f *fakeSRSMail) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))

	var body map[string]json.RawMessage

	raw := json.NewDecoder(r.Body)
	switch r.URL.Path {
	case "/v3/contexts":
		var c srsContext
		if err := raw.Decode(&c); err != nil {
			f.reply(w, http.StatusBadRequest, "error", "invalid_json_document")

			return
		}

		if rep, ok := next(&f.register); ok {
			f.reply(w, rep.status, cmp.Or(rep.result, "error"), rep.code)

			return
		}

		if f.complete[c.ID] {
			f.reply(w, http.StatusConflict, "error", "context_completed")

			return
		}

		f.contexts[c.ID] = c
		f.reply(w, http.StatusCreated, "registered", "")
	case "/v1/returns/validate":
		if f.validateCode != "" {
			f.reply(w, f.validateStatus, "error", f.validateCode)

			return
		}

		f.reply(w, cmp.Or(f.validateStatus, http.StatusOK), "", "")
	case "/v1/returns/deliver":
		f.serveReturn(w, raw)
	case "/v1/contexts/commit":
		_ = raw.Decode(&body)

		if rep, ok := next(&f.commit); ok {
			f.reply(w, rep.status, cmp.Or(rep.result, "error"), rep.code)

			return
		}

		f.reply(w, http.StatusOK, "committed", "")
	case "/v1/deliver":
		f.serveDeliver(w, raw)
	case "/v1/contexts/complete":
		_ = raw.Decode(&body)

		var id string

		_ = json.Unmarshal(body["context_id"], &id)
		f.complete[id] = true
		f.reply(w, http.StatusOK, "completed", "")
	default:
		f.reply(w, http.StatusNotFound, "error", "unknown")
	}
}

// serveDeliver answers /v1/deliver from the script, accepting the copy
// unless the script refuses it; the lock is held.
func (f *fakeSRSMail) serveDeliver(w http.ResponseWriter, dec *json.Decoder) {
	var body map[string]json.RawMessage

	_ = dec.Decode(&body)

	var id string

	_ = json.Unmarshal(body["context_id"], &id)

	rep, ok := next(&f.deliver)

	switch raw, cut := strings.CutPrefix(rep.result, "raw:"); {
	case ok && rep.status < 0:
		// The answer is lost after srsmail took the copy.
		f.accepted[id] = true

		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = c.Close()
		}
	case ok && cut:
		f.accepted[id] = true

		if rep.code != "" {
			w.Header().Set("Location", rep.code)
		}

		w.WriteHeader(rep.status)
		_, _ = w.Write([]byte(raw))
	case ok:
		f.reply(w, rep.status, cmp.Or(rep.result, "error"), rep.code)
	default:
		f.accepted[id] = true
		f.reply(w, http.StatusOK, "accepted", "")
	}
}

const marked = "Received: from shardpost by mx\r\n\tfor <t@remote.test>\r\nX-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: synthetic\r\n\r\nbody\r\n"

func srsRoutes(sock, unmarked string) map[string]Route {
	return map[string]Route{"forward": {NextHop: "unix:" + sock, SRSMail: &SRSMail{Socket: sock, Token: "synthetic-token", Instance: "mx-1", Route: "egress",
		SigningDomain: "forward.example.test", MarkerField: "X-Sieve-Redirected-From", Unmarked: unmarked, Timeout: 5 * time.Second,
		MaxBytes: 1 << 20, Budget: dkim2.NewBudget(64 << 20)}}}
}

// TestSRSMailRelayedRedirect: each target of a marked redirect becomes
// its own relayed_redirect context with the redirecting address as the
// incoming recipient and the queued message unchanged; both are relayed
// and completed.
func TestSRSMailRelayedRedirect(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	qid := f.publishEnv(queue.Envelope{From: "sender@origin.test", Ret: "HDRS", EnvID: "ab+2Bc", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, marked, "forward", "x@remote.test", "y@remote.test")
	f.deliverer(srsRoutes(sock, ""))

	j := f.waitFinal(qid, settled(2))
	for _, r := range j.Rcpts {
		if r.State != queue.StateRelayed || !r.Selected {
			t.Fatalf("state %+v", j.Rcpts)
		}
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.contexts) != 2 || len(srs.complete) != 2 || srs.auth[0] != "Bearer synthetic-token" {
		t.Fatalf("contexts %d complete %d auth %q", len(srs.contexts), len(srs.complete), srs.auth[0])
	}

	targets := map[string]bool{}

	for id, c := range srs.contexts {
		targets[c.Branches[0].Recipient] = true

		checkRelayedContext(t, id, c)
	}

	if !targets["x@remote.test"] || !targets["y@remote.test"] {
		t.Fatalf("targets %v", targets)
	}
}

// checkRelayedContext checks one context of TestSRSMailRelayedRedirect.
func checkRelayedContext(t *testing.T, id string, c srsContext) {
	t.Helper()

	b := c.Branches[0]
	if c.Version != 3 || c.Operation != "relayed_redirect" || len(c.ID) < 16 || id == c.Generation || string(c.Message) != marked ||
		c.Incoming.Recipients[0].Address != "owner@hosted.test" || b.NativeOriginalAddress != "owner@hosted.test" ||
		b.MailFrom != "sender@origin.test" || c.Incoming.MailFrom != b.MailFrom || b.Kind != "external" || b.Policy.Route != "egress" ||
		c.Incoming.Attributes.Profile != "smtp_dsn_7bit_v1" || c.Incoming.Attributes.Ret.Value != "HDRS" || c.Incoming.Attributes.EnvID.Value != "ab+c" {
		t.Fatalf("context %+v", c)
	}
}

// TestSRSMailRetrySameContext: a temporary refusal defers; the retry
// registers the very same context, which srsmail takes as the same plan.
func TestSRSMailRetrySameContext(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fastRetry })
	f.retry = &fastRetry
	srs := &fakeSRSMail{deliver: []fakeReply{{http.StatusServiceUnavailable, "egress_unavailable", ""}}}
	sock := srs.listen(t)

	qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, ""))

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].Attempts < 2 {
		t.Fatalf("state %+v", j.Rcpts)
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.contexts) != 1 || strings.Count(strings.Join(srs.calls, " "), "/v3/contexts") != 2 {
		t.Fatalf("contexts %d calls %v", len(srs.contexts), srs.calls)
	}
}

// TestSRSMailOutcomes maps srsmail's answers: a completed plan was
// relayed before, egress' refusal fails and retires the context, a
// retired context is uncertain, and the operator's grants defer.
func TestSRSMailOutcomes(t *testing.T) {
	cases := []struct {
		name     string
		srs      *fakeSRSMail
		want     queue.State
		reason   string
		delivers int
	}{
		{"completed", &fakeSRSMail{register: []fakeReply{{http.StatusConflict, "context_completed", ""}}}, queue.StateRelayed, "", 0},
		{"rejected", &fakeSRSMail{deliver: []fakeReply{{http.StatusUnprocessableEntity, "egress_rejected", ""}}}, queue.StateFailed, reasonSRSRejected, 1},
		{"retired", &fakeSRSMail{register: []fakeReply{{http.StatusConflict, "context_retired", ""}}}, queue.StateUncertain, reasonSRSRetired, 0},
		{"policy", &fakeSRSMail{register: []fakeReply{{http.StatusForbidden, "operation_not_authorized", ""}}}, queue.StateDeferred, reasonSRSPolicy, 0},
		{"profile", &fakeSRSMail{register: []fakeReply{{http.StatusUnprocessableEntity, "unsupported_smtp_profile", ""}}}, queue.StateFailed, reasonSRSRefused, 0},
		{"uncertain", &fakeSRSMail{deliver: []fakeReply{{http.StatusServiceUnavailable, "smtp_acceptance_uncertain", ""}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		// The code wins over the status that carries it.
		{"uncertain conflict", &fakeSRSMail{deliver: []fakeReply{{http.StatusConflict, "smtp_acceptance_uncertain", ""}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"uncertain permanent", &fakeSRSMail{deliver: []fakeReply{{http.StatusUnprocessableEntity, "smtp_acceptance_uncertain", ""}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		// Registration and commit must answer their own state.
		{"registration pending", &fakeSRSMail{register: []fakeReply{{http.StatusCreated, "", "pending"}}}, queue.StateDeferred, reasonSRSInvalid, 0},
		{"commit pending", &fakeSRSMail{commit: []fakeReply{{http.StatusOK, "", "pending"}}}, queue.StateDeferred, reasonSRSInvalid, 0},
		{"commit as validation", &fakeSRSMail{commit: []fakeReply{{http.StatusOK, "", `raw:{"recipient":"user@origin.test"}`}}}, queue.StateDeferred, reasonSRSInvalid, 0},
		{"temporary", &fakeSRSMail{deliver: []fakeReply{{http.StatusServiceUnavailable, "store_unavailable", ""}}}, queue.StateDeferred, reasonSRSTemporary, 1},
		{"token", &fakeSRSMail{register: []fakeReply{{http.StatusUnauthorized, "authentication_required", ""}}}, queue.StateDeferred, reasonSRSPolicy, 0},
		// A success without acceptance never proves srsmail did not take it.
		{"not accepted", &fakeSRSMail{deliver: []fakeReply{{http.StatusOK, "", "attempting"}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"answer lost", &fakeSRSMail{deliver: []fakeReply{{-1, "", ""}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		// A success that is cut, followed by more data or names a refusal
		// is no proof either way.
		{"accepted with code", &fakeSRSMail{deliver: []fakeReply{{http.StatusOK, "store_unavailable", "accepted"}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"status twice", &fakeSRSMail{deliver: []fakeReply{{http.StatusOK, "", `raw:{"status":"error","status":"accepted"}`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"trailing data", &fakeSRSMail{deliver: []fakeReply{{http.StatusOK, "", `raw:{"status":"accepted"}{"status":"error"}`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		// A refusal must be an error Result with its code; a redirection
		// is never followed.
		{"refusal saying accepted", &fakeSRSMail{deliver: []fakeReply{{http.StatusUnprocessableEntity, "", `raw:{"status":"accepted","code":"invalid_srs_token"}`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"refusal without code", &fakeSRSMail{deliver: []fakeReply{{http.StatusServiceUnavailable, "", `raw:{"status":"error"}`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"refusal null", &fakeSRSMail{deliver: []fakeReply{{http.StatusServiceUnavailable, "", `raw:null`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"redirection", &fakeSRSMail{deliver: []fakeReply{{http.StatusTemporaryRedirect, "/v1/deliver", `raw:{"status":"error","code":"moved"}`}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
		{"over limit", &fakeSRSMail{deliver: []fakeReply{{http.StatusOK, "", `raw:{"status":"accepted"}` + strings.Repeat(" ", maxSRSReply)}}}, queue.StateUncertain, reasonSRSUnconfirmed, 1},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			srs := c.srs
			sock := srs.listen(t)

			qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
			f.deliverer(srsRoutes(sock, ""))

			j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })
			if j.Rcpts[0].State != c.want || j.Rcpts[0].Reason != c.reason {
				t.Fatalf("state %+v", j.Rcpts[0])
			}

			srs.mu.Lock()
			defer srs.mu.Unlock()

			if n := strings.Count(strings.Join(srs.calls, " "), "/v1/deliver"); n != c.delivers {
				t.Fatalf("deliver calls %d: %v", n, srs.calls)
			}

			// A final branch retires the context; an open one leaves it.
			completes := 0
			if c.want == queue.StateFailed && c.delivers > 0 {
				completes = 1
			}

			if n := strings.Count(strings.Join(srs.calls, " "), "/v1/contexts/complete"); n != completes {
				t.Fatalf("complete calls %d: %v", n, srs.calls)
			}
		})
	}
}

// TestSRSMailUnavailable: an unreachable API defers; the marker was
// read, so the recipient is bound to the srsmail route.
func TestSRSMailUnavailable(t *testing.T) {
	f := newFixture(t)
	qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
	f.deliverer(srsRoutes(filepath.Join(shortDir(t), "none.sock"), ""))

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred })
	if j.Rcpts[0].Reason != reasonSRSUnavailable || !j.Rcpts[0].Selected {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// TestSRSMailOrdinaryInput: a marker in a message from any other input
// than a redirect input is a client's text: the message takes the
// unmarked route as it came, and srsmail is never called.
func TestSRSMailOrdinaryInput(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	routes := srsRoutes(sock, "direct")
	routes["direct"] = Route{NextHop: addr}

	qid := f.publish("sender@origin.test", marked, "forward", "x@remote.test")
	f.deliverer(routes)

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "direct" {
		t.Fatalf("state %+v %s", j.Rcpts[0], j.RouteOf(0))
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.calls) != 0 {
		t.Fatalf("srsmail %v", srs.calls)
	}
}

// TestSRSMailUnmarked: a message without the marker, such as a
// vacation reply or a notification, moves to the unmarked route and is
// sent there unchanged; without such a route it fails.
func TestSRSMailUnmarked(t *testing.T) {
	notify := "Received: from shardpost by mx\r\nFrom: user@hosted.test\r\nSubject: away\r\n\r\nX-Sieve-Redirected-From: <owner@hosted.test>\r\n"

	t.Run("moved", func(t *testing.T) {
		f := newFixture(t)
		srs := &fakeSRSMail{}
		sock := srs.listen(t)
		p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		routes := srsRoutes(sock, "direct")
		routes["direct"] = Route{NextHop: addr}

		qid := f.publishRedirect("", notify, "forward", "x@remote.test")
		f.deliverer(routes)

		j := f.waitFinal(qid, settled(1))
		if j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "direct" {
			t.Fatalf("state %+v %s", j.Rcpts[0], j.RouteOf(0))
		}

		p.mu.Lock()
		defer p.mu.Unlock()

		srs.mu.Lock()
		defer srs.mu.Unlock()

		if len(p.messages) != 1 || p.messages[0] != notify || len(srs.calls) != 0 {
			t.Fatalf("peer %q srsmail %v", p.messages, srs.calls)
		}
	})

	t.Run("failed", func(t *testing.T) {
		f := newFixture(t)
		srs := &fakeSRSMail{}
		sock := srs.listen(t)

		qid := f.publishRedirect("", notify, "forward", "x@remote.test")
		f.deliverer(srsRoutes(sock, ""))

		j := f.waitFinal(qid, settled(1))
		if j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonSRSUnmarked {
			t.Fatalf("state %+v", j.Rcpts[0])
		}
	})
}

// TestRedirectedFrom reads only the first field after the trace fields
// and tells an absent marker from one without a usable address.
func TestRedirectedFrom(t *testing.T) {
	long := "X-Sieve-Redirected-From: <a@b.test>" + strings.Repeat("\r\n x", 600) + "\r\n\r\n"

	cases := []struct {
		name, content, want string
		state               markerState
	}{
		{"first", "X-Sieve-Redirected-From: <a@b.test>\r\nSubject: s\r\n\r\nx\r\n", "a@b.test", markerValid},
		{"after trace", "Received: x\r\n\tfolded\r\nreceived: y\r\nx-sieve-redirected-from:a@b.test\r\n\r\n", "a@b.test", markerValid},
		{"folded value", "X-Sieve-Redirected-From:\r\n <a@b.test>\r\n\r\n", "a@b.test", markerValid},
		{"headers only", "X-Sieve-Redirected-From: <a@b.test>\r\n", "a@b.test", markerValid},
		{"no line end", "X-Sieve-Redirected-From: <a@b.test>", "a@b.test", markerValid},
		{"below another", "From: c@d.test\r\nX-Sieve-Redirected-From: <a@b.test>\r\n\r\n", "", markerInvalid},
		{"below a prepended field", "Received: x\r\nX-Greylist: delayed\r\nx-sieve-redirected-from : <a@b.test>\r\n\r\n", "", markerInvalid},
		{"in the body", "From: c@d.test\r\n\r\nX-Sieve-Redirected-From: <a@b.test>\r\n", "", markerAbsent},
		{"other fields only", "From: c@d.test\r\nSubject: s\r\n\r\n", "", markerAbsent},
		{"in the body", "Subject: s\r\n\r\nX-Sieve-Redirected-From: <a@b.test>\r\n", "", markerAbsent},
		{"only trace", "Received: x\r\n\r\nbody\r\n", "", markerAbsent},
		{"not a field", "From user@hosted.test\r\nX-Sieve-Redirected-From: <a@b.test>\r\n\r\n", "", markerAbsent},
		// The header section ends at a line that is no field, as cleanup
		// ends it, also without an empty line.
		{"body without separator", "Subject: test\r\nbody text\r\nX-Sieve-Redirected-From: <a@b.test>\r\n", "", markerAbsent},
		{"below a continued field", "Subject: a\r\n b\r\nX-Sieve-Redirected-From: <a@b.test>\r\n\r\n", "", markerInvalid},
		{"two addresses", "X-Sieve-Redirected-From: <a@b.test>, <c@d.test>\r\n\r\n", "", markerInvalid},
		{"quoted local part", "X-Sieve-Redirected-From: <\"a b\"@b.test>\r\n\r\n", "", markerInvalid},
		{"no domain", "X-Sieve-Redirected-From: <a>\r\n\r\n", "", markerInvalid},
		{"open bracket", "X-Sieve-Redirected-From: <a@b.test\r\n\r\n", "", markerInvalid},
		{"close bracket", "X-Sieve-Redirected-From: a@b.test>\r\n\r\n", "", markerInvalid},
		{"two at signs", "X-Sieve-Redirected-From: <a@b@b.test>\r\n\r\n", "", markerInvalid},
		{"bare", "X-Sieve-Redirected-From: a@b.test\r\n\r\n", "a@b.test", markerValid},
		{"empty", "X-Sieve-Redirected-From:\r\n\r\n", "", markerInvalid},
		{"overlong", long, "", markerInvalid},
	}

	for _, c := range cases {
		got, state := redirectedFrom([]byte(c.content), "X-Sieve-Redirected-From")
		if got != c.want || state != c.state {
			t.Fatalf("%s: %q %v", c.name, got, state)
		}
	}
}

// TestSRSAttributes chooses the narrowest profile and passes the DSN
// parameters as received, decoded.
func TestSRSAttributes(t *testing.T) {
	a := &run{l: queuewire.Lease{EightBit: true}}
	if at := a.srsAttributes(); at.Profile != "smtp_dsn_8bitmime_v1" || at.Body != "8BITMIME" || at.SMTPUTF8 || at.Ret.Presence != "absent" {
		t.Fatalf("%+v", at)
	}

	a = &run{l: queuewire.Lease{SMTPUTF8: true}}
	if at := a.srsAttributes(); at.Profile != "smtp_dsn_utf8_v1" || at.Body != "7BIT" || !at.SMTPUTF8 {
		t.Fatalf("%+v", at)
	}

	a = &run{l: queuewire.Lease{UTF8Header: true}}
	if at := a.srsAttributes(); at.Profile != "smtp_dsn_utf8_v1" || at.SMTPUTF8 {
		t.Fatalf("%+v", at)
	}
}

// TestSRSRecipientDSN passes NOTIFY and ORCPT decoded and refuses an
// ORCPT type srsmail cannot carry.
func TestSRSRecipientDSN(t *testing.T) {
	d := srsRecipientDSN(queuewire.LeaseRecipient{Notify: "success,FAILURE", ORCPT: "rfc822;a+2Bb@c.test"})
	if d.Notify.Presence != "present" || strings.Join(d.Notify.Values, ",") != "SUCCESS,FAILURE" || d.ORCPT.Value != "rfc822;a+b@c.test" {
		t.Fatalf("%+v", d)
	}

	if d = srsRecipientDSN(queuewire.LeaseRecipient{}); d.ORCPT.Presence != "absent" || d.Notify.Presence != "absent" {
		t.Fatalf("%+v", d)
	}

	if _, ok := srsORCPT("x400;abc"); ok {
		t.Fatal("x400 ORCPT carried")
	}
}

// TestSRSCallContext: a call ends with its context.
func TestSRSCallContext(t *testing.T) {
	s := &SRSMail{Socket: filepath.Join(shortDir(t), "none.sock"), Timeout: time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := s.call(ctx, "/v1/status", map[string]string{}); err == nil {
		t.Fatal("call succeeded")
	}
}

// TestSRSCancelledBeforeDispatch: a call cancelled before it reached a
// connection to a listening srsmail was never sent, so the recipient
// defers instead of becoming uncertain.
func TestSRSCancelledBeforeDispatch(t *testing.T) {
	srs := &fakeSRSMail{}
	s := &SRSMail{Socket: srs.listen(t), Timeout: time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.call(ctx, "/v1/status", map[string]string{})

	var res queuewire.Result
	if err == nil || !srsNotSent(err) || srsLost(err, &res) {
		t.Fatalf("cancelled call: %v, lost %v", err, res)
	}
}

// TestSRSPendingUnbound: before the marker was read no result binds a
// recipient, so it may still move to the unmarked route.
func TestSRSPendingUnbound(t *testing.T) {
	a := &run{l: queuewire.Lease{Recipients: []queuewire.LeaseRecipient{{Index: 0}}}}
	res := queuewire.Result{Outcome: queuewire.OutcomeDeferred, Reason: "queue.unavailable"}

	if !a.bindable(0, res) {
		t.Fatal("not bindable without srsmail")
	}

	a.srsPending = true
	if a.bindable(0, res) {
		t.Fatal("bindable before the marker was read")
	}

	// Taken by srsmail: bound; another of the same lease stays unbound.
	a.l.Recipients = append(a.l.Recipients, queuewire.LeaseRecipient{Index: 1})
	a.srsTaken = map[int]bool{0: true}

	if !a.bindable(0, res) || a.bindable(1, res) {
		t.Fatal("binding not per recipient")
	}
}

// TestRedirectBindingUnbound: a recipient the queue bound to an srsmail
// redirect route stays unbound while this generation knows the route as
// ordinary SMTP, so restoring srsmail keeps the unmarked move possible.
func TestRedirectBindingUnbound(t *testing.T) {
	res := queuewire.Result{Outcome: queuewire.OutcomeDeferred, Reason: "binding.changed"}

	a := &run{l: queuewire.Lease{Route: "forward", Recipients: []queuewire.LeaseRecipient{{Binding: "route=forward srsmail=unix:/s instance=mx-1 mode=redirect marker=x-sieve-redirected-from"}}}}
	if a.bindable(0, res) {
		t.Fatal("redirect binding bound")
	}

	a.l.Recipients[0].Binding = "route=returns srsmail=unix:/s instance=mx-1 mode=return marker=x"
	if !a.bindable(0, res) {
		t.Fatal("return binding held")
	}
}

// TestUnadmittedUnbound: an unadmitted lease binds no recipient, also
// when a hook deferred it before the forwarding check ran.
func TestUnadmittedUnbound(t *testing.T) {
	a := &run{l: queuewire.Lease{Unadmitted: true, Recipients: []queuewire.LeaseRecipient{{Index: 0}}}}
	if a.bindable(0, queuewire.Result{Outcome: queuewire.OutcomeDeferred, Reason: "hook.deferred"}) {
		t.Fatal("unadmitted lease bound")
	}
}

// TestSRSMailRouteBuilt: an srsmail route reads its token at activation
// and takes the socket of its next hop; a missing token file fails it.
func TestSRSMailRouteBuilt(t *testing.T) {
	t.Run("return", srsReturnRouteBuilt)

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := config.Route{Transport: "srsmail", NextHop: "unix:/run/srsmail/api.sock", SRSMail: config.SRSMailRoute{Token: config.SecretFile(token), Instance: "mx-1", Route: "egress",
		SigningDomain: "forward.example.test", MarkerField: "X-Sieve-Redirected-From", UnmarkedRoute: "direct", MaxMessageBytes: 4096, WorkingSetBytes: 1 << 20,
		ClassicLocalRoute: "return-classic-local", LocalDomains: []string{"Local.Test"}}}

	routes, err := buildRoutes(config.Config{Routes: map[string]config.Route{"forward": r}}, config.Instance{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	s := routes["forward"].SRSMail
	if s == nil || s.Socket != "/run/srsmail/api.sock" || s.Token != "synthetic-token" || s.Unmarked != "direct" || s.Instance != "mx-1" ||
		s.MaxBytes != 4096 || s.Budget.Size() != 1<<20 || s.Return || s.ClassicLocal != "return-classic-local" || !s.Local["local.test"] {
		t.Fatalf("%+v", s)
	}

	r.SRSMail.Token = config.SecretFile(filepath.Join(t.TempDir(), "missing"))
	if _, err := buildRoutes(config.Config{Routes: map[string]config.Route{"forward": r}}, config.Instance{}, nil); err == nil {
		t.Fatal("route built without its token")
	}
}

// TestSRSMailPolicyAndHeaderOnly: REQUIRETLS of the message reaches the
// egress policy, and a message of header fields only gets its empty
// body line.
func TestSRSMailPolicyAndHeaderOnly(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	headers := "X-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: synthetic\r\n"

	qid := f.publishEnv(queue.Envelope{From: "sender@origin.test", RequireTLS: true, RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, headers, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, ""))
	f.waitFinal(qid, settled(1))

	srs.mu.Lock()
	defer srs.mu.Unlock()

	for _, c := range srs.contexts {
		if !c.Branches[0].Policy.RequireTLS || string(c.Message) != headers+"\r\n" {
			t.Fatalf("context %+v", c)
		}
	}

	if len(srs.contexts) != 1 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}
}

// TestSRSMailMarkerInvalid: a marker without a usable address fails,
// also with an unmarked route, which would send it without SRS.
func TestSRSMailMarkerInvalid(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	routes := srsRoutes(sock, "direct")
	routes["direct"] = Route{NextHop: addr}

	qid := f.publishRedirect("sender@origin.test", "X-Sieve-Redirected-From: <\"a b\"@hosted.test>\r\n\r\nbody\r\n", "forward", "x@remote.test")
	f.deliverer(routes)

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonSRSMarker || j.RouteOf(0) != "forward" {
		t.Fatalf("state %+v %s", j.Rcpts[0], j.RouteOf(0))
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 0 {
		t.Fatal("sent without SRS")
	}
}

// TestSRSMailHeld: a hold set after the lease stops the handoff at the
// risk marker, before srsmail is asked to deliver.
func TestSRSMailHeld(t *testing.T) {
	f := newWrappedFixture(t, func(s queue.Store) queue.Store { return heldAtRisk{s} })
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, ""))

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred })
	if j.Rcpts[0].Reason != queue.ReasonHeld || j.Rcpts[0].Risk {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if strings.Contains(strings.Join(srs.calls, " "), "/v1/deliver") {
		t.Fatalf("delivered while held: %v", srs.calls)
	}
}

// TestSRSMailORCPTUnsupported: an ORCPT type srsmail cannot carry fails
// instead of being dropped (RFC 3461 §5.2.1).
func TestSRSMailORCPTUnsupported(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	e := queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward", Recipients: []queue.Recipient{{Original: "x@remote.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "x@remote.test", ORCPT: "x400;abc"}}}}}
	qid := f.publishEnv(e, marked, "forward")
	f.deliverer(srsRoutes(sock, ""))

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonSRSORCPT {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// TestSRSMailHookDeferUnbound: a route hook that defers every recipient
// before the marker was read binds none, so the unmarked message still
// moves on its retry.
func TestSRSMailHookDeferUnbound(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fastRetry })
	f.retry = &fastRetry
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	var (
		mu    sync.Mutex
		calls int
	)

	sc := startScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		if calls++; calls > 1 {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@remote.test": `status="deferred"`})
	})
	reg := sc.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, Grants: outboundGrants, OnFailure: "tempfail"})

	routes := srsRoutes(sock, "direct")
	routes["direct"] = Route{NextHop: addr}

	qid := f.publishRedirect("", "From: user@hosted.test\r\n\r\nvacation\r\n", "forward", "x@remote.test")
	f.delivererWith(routes, reg)

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "direct" {
		t.Fatalf("state %+v %s", j.Rcpts[0], j.RouteOf(0))
	}
}

// TestSRSMailDSNResponsibility: srsmail took NOTIFY=SUCCESS with the
// branch, so the queue owes no relayed report of its own.
func TestSRSMailDSNResponsibility(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	e := queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward", Recipients: []queue.Recipient{{Original: "x@remote.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "x@remote.test", Notify: "SUCCESS"}}}}}
	qid := f.publishEnv(e, marked, "forward")
	f.deliverer(srsRoutes(sock, ""))

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[0].ReportPending {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// TestSRSMailSizeAndBudget: a message over the route's limit fails
// unread; one whose request does not fit the free working set defers.
func TestSRSMailSizeAndBudget(t *testing.T) {
	for _, c := range []struct {
		name   string
		max    int64
		budget int64
		want   queue.State
		reason string
	}{
		{"too large", 16, 64 << 20, queue.StateFailed, reasonSRSSize},
		{"busy", 1 << 20, 64 << 20, queue.StateDeferred, reasonSRSBusy},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := signWait
			signWait = 50 * time.Millisecond

			t.Cleanup(func() { signWait = old })

			f := newFixture(t)
			srs := &fakeSRSMail{}
			sock := srs.listen(t)

			routes := srsRoutes(sock, "")
			routes["forward"].SRSMail.MaxBytes, routes["forward"].SRSMail.Budget = c.max, dkim2.NewBudget(c.budget)

			if c.reason == reasonSRSBusy {
				// Other attempts hold the whole working set.
				_ = routes["forward"].SRSMail.Budget.Acquire(context.Background(), c.budget)
			}

			qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
			f.deliverer(routes)

			j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })
			if j.Rcpts[0].State != c.want || j.Rcpts[0].Reason != c.reason {
				t.Fatalf("state %+v", j.Rcpts[0])
			}

			srs.mu.Lock()
			defer srs.mu.Unlock()

			if len(srs.calls) != 0 {
				t.Fatalf("calls %v", srs.calls)
			}
		})
	}
}

// TestSRSMailRouteSelectionIgnored: a route choice never moves a
// recipient off an srsmail route, so a redirect never leaves with its
// original sender.
func TestSRSMailRouteSelectionIgnored(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	_, b, sentB := countingPeer(t)

	routes := srsRoutes(sock, "")
	routes["direct"] = Route{NextHop: b}

	qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test")
	f.delivererSel(routes, []Choice{{Map: map[string]string{"remote.test": "direct"}}})

	j := f.waitFinal(qid, settled(1))
	if len(sentB()) != 0 || j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "forward" {
		t.Fatalf("moved off the srsmail route: %v %+v %s", sentB(), j.Rcpts[0], j.RouteOf(0))
	}
}

// TestSRSMailRouteSelectionInto: a route choice never moves an
// ordinary recipient onto an srsmail route, so a client's marker or an
// address at the return domain never reaches srsmail that way.
func TestSRSMailRouteSelectionInto(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)
	_, b, sentB := countingPeer(t)

	routes := srsRoutes(sock, "")
	maps.Copy(routes, returnRoutes(sock))
	routes["direct"] = Route{NextHop: b}

	marked := f.publishRedirect("sender@origin.test", marked, "direct", "x@remote.test")
	bounced := f.publishEnv(queue.Envelope{}, bounce, "direct", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.delivererSel(routes, []Choice{{Map: map[string]string{"remote.test": "forward", "srs.example.test": "returns"}}})

	for _, qid := range []queue.QueueID{marked, bounced} {
		if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "direct" {
			t.Fatalf("%s moved onto an srsmail route: %+v %s", qid, j.Rcpts[0], j.RouteOf(0))
		}
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(sentB()) != 2 || len(srs.contexts) != 0 || len(srs.returnCalls) != 0 {
		t.Fatalf("sent %d, contexts %d, returns %d", len(sentB()), len(srs.contexts), len(srs.returnCalls))
	}

	r := config.Route{Transport: "srsmail", SRSMail: config.SRSMailRoute{Mode: "return"}}

	p := Preview{Inbound: "direct", Route: "returns"}
	if settle(map[string]config.Route{"returns": r}, nil, config.Route{}, &p); p.Route != "direct" {
		t.Fatalf("preview %+v", p)
	}
}

// TestSRSLogCode: only srsmail's known codes reach a log.
func TestSRSLogCode(t *testing.T) {
	if srsLogCode("context_reuse_conflict") != "context_reuse_conflict" || srsLogCode("user@example.test") != "other" || srsLogCode("") != "other" {
		t.Fatal("log code")
	}
}

// TestSRSMailMixedHookDefer: with a route choice for both recipients
// of a marked redirect and a hook that defers one, neither takes the
// chosen route: both leave through srsmail, the deferred one on its
// retry.
func TestSRSMailMixedHookDefer(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fastRetry })
	f.retry = &fastRetry
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	_, b, sentB := countingPeer(t)

	var (
		mu    sync.Mutex
		calls int
	)

	sc := startScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		if calls++; calls > 1 {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@remote.test": `status="deferred"`})
	})
	reg := sc.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, Grants: outboundGrants, OnFailure: "tempfail"})

	routes := srsRoutes(sock, "")
	routes["direct"] = Route{NextHop: b}

	qid := f.publishRedirect("sender@origin.test", marked, "forward", "x@remote.test", "y@remote.test")
	f.delivererSel(routes, []Choice{{Map: map[string]string{"remote.test": "direct"}}}, reg)

	j := f.waitFinal(qid, settled(2))
	for i := range 2 {
		if j.Rcpts[i].State != queue.StateRelayed || j.RouteOf(i) != "forward" {
			t.Fatalf("recipient %d: %+v %s", i, j.Rcpts[i], j.RouteOf(i))
		}
	}

	if len(sentB()) != 0 {
		t.Fatalf("sent without SRS: %v", sentB())
	}
}

// returnRoutes is an srsmail route in mode return with a classic local
// route for local.test.
func returnRoutes(sock string) map[string]Route {
	return map[string]Route{"returns": {NextHop: "unix:" + sock, SRSMail: &SRSMail{Socket: sock, Token: "synthetic-return-token", Instance: "mx-1", Route: "return",
		Timeout: 5 * time.Second, MaxBytes: 1 << 20, Budget: dkim2.NewBudget(64 << 20),
		Return: true, ClassicLocal: "return-classic-local", Local: map[string]bool{"local.test": true}}}}
}

const bounce = "Received: from mx.origin.test by mx\r\nFrom: MAILER-DAEMON@origin.test\r\nSubject: Undelivered\r\n\r\nbody\r\n"

// TestSRSMailReturn: a bounce to an SRS address goes to srsmail as one
// return per recipient, the queued bytes as both messages and the
// address still encoded; a local target without DKIM2 fields takes the
// classic local route, a remote one or a DKIM2 message the primary, also
// one whose DKIM2 fields a change removed before publication; a retry is
// the same return.
func TestSRSMailReturn(t *testing.T) {
	for _, c := range []struct {
		name, target, msg, route string
		received                 bool
	}{
		{"local classic", "user@local.test", bounce, "return-classic-local", false},
		{"remote", "user@origin.test", bounce, "return", false},
		{"dkim2", "user@local.test", "DKIM2-Signature: i=1\r\n" + bounce, "return", false},
		{"dkim2 removed", "user@local.test", bounce, "return", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			srs := &fakeSRSMail{target: c.target}
			sock := srs.listen(t)

			rcpt := "SRS0=abcd=AA=origin.test=user@srs.example.test"
			qid := f.publishEnv(queue.Envelope{RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward", DKIM2: c.received}, c.msg, "returns", rcpt)
			f.deliverer(returnRoutes(sock))

			j := f.waitFinal(qid, settled(1))
			if j.Rcpts[0].State != queue.StateRelayed {
				t.Fatalf("state %+v", j.Rcpts[0])
			}

			srs.mu.Lock()
			defer srs.mu.Unlock()

			if len(srs.returns) != 1 {
				t.Fatalf("returns %d", len(srs.returns))
			}

			for _, in := range srs.returns {
				if in.Route != c.route || in.Recipient != rcpt || in.MailFrom != "" || string(in.Message) != c.msg || string(in.OriginalMessage) != c.msg ||
					in.NativeID != string(qid) || in.Attributes.Profile != "smtp_dsn_7bit_v1" || len(in.ID) < 16 || len(in.Generation) < 16 {
					t.Fatalf("return %+v", in)
				}
			}

			if srs.auth[0] != "Bearer synthetic-return-token" {
				t.Fatalf("auth %v", srs.auth)
			}
		})
	}
}

// TestSRSMailReturnOutcomes: a non-null sender fails unsent, an address
// srsmail no longer honors fails as unknown, a lost answer is
// uncertain, a retired return uncertain and a temporary refusal defers.
func TestSRSMailReturnOutcomes(t *testing.T) {
	for _, c := range []struct {
		name, from string
		target     string
		script     []fakeReply
		want       queue.State
		reason     string
		code       int
	}{
		{"sender", "someone@origin.test", "user@origin.test", nil, queue.StateFailed, reasonSRSSender, 550},
		{"expired", "", "user@origin.test", []fakeReply{{http.StatusForbidden, "invalid_srs_token", ""}}, queue.StateFailed, reasonSRSExpired, 550},
		{"lost", "", "user@origin.test", []fakeReply{{-1, "", ""}}, queue.StateUncertain, reasonSRSUnconfirmed, 0},
		{"retired", "", "user@origin.test", []fakeReply{{http.StatusConflict, "return_context_retired", ""}}, queue.StateUncertain, reasonSRSRetired, 0},
		{"uncertain", "", "user@origin.test", []fakeReply{{http.StatusServiceUnavailable, "return_delivery_uncertain", ""}}, queue.StateUncertain, reasonSRSUnconfirmed, 0},
		{"uncertain conflict", "", "user@origin.test", []fakeReply{{http.StatusConflict, "return_delivery_uncertain", ""}}, queue.StateUncertain, reasonSRSUnconfirmed, 0},
		{"uncertain permanent", "", "user@origin.test", []fakeReply{{http.StatusUnprocessableEntity, "return_delivery_uncertain", ""}}, queue.StateUncertain, reasonSRSUnconfirmed, 0},
		{"temporary", "", "user@origin.test", []fakeReply{{http.StatusServiceUnavailable, "store_unavailable", ""}}, queue.StateDeferred, reasonSRSTemporary, 0},
		// A refused service credential defers, never as an expired address.
		{"token", "", "user@origin.test", []fakeReply{{http.StatusUnauthorized, "return_not_authorized", ""}}, queue.StateDeferred, reasonSRSPolicy, 0},
		{"not accepted", "", "user@origin.test", []fakeReply{{http.StatusOK, "", "attempting"}}, queue.StateUncertain, reasonSRSUnconfirmed, 0},
		{"no target", "", "", nil, queue.StateDeferred, reasonSRSTemporary, 0},
		// A target that is no mailbox defers before any handoff.
		{"bad local target", "", "bad address@local.test", nil, queue.StateDeferred, reasonSRSTemporary, 0},
		{"bad remote target", "", "user@@origin.test", nil, queue.StateDeferred, reasonSRSTemporary, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			srs := &fakeSRSMail{target: c.target, returnsScript: c.script}
			sock := srs.listen(t)

			qid := f.publishRedirect(c.from, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
			f.deliverer(returnRoutes(sock))

			j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })
			// A return has no marker to read: its first result binds.
			if j.Rcpts[0].State != c.want || j.Rcpts[0].Reason != c.reason || j.Rcpts[0].Code != c.code || !j.Rcpts[0].Selected {
				t.Fatalf("state %+v", j.Rcpts[0])
			}
		})
	}
}

// TestDKIM2Fields: only a DKIM2-Signature or Message-Instance field of
// the header section counts.
func TestDKIM2Fields(t *testing.T) {
	for msg, want := range map[string]bool{
		"From: a\r\n\r\nbody\r\n":                         false,
		"dkim2-signature : x\r\n\r\n":                     true,
		"Message-Instance: 1\r\n\r\n":                     true,
		"Subject: x\r\n DKIM2-Signature: folded\r\n\r\n":  false,
		"From: a\r\n\r\nDKIM2-Signature: in the body\r\n": false,
		// Without the empty line the body starts at the first line
		// that is no field, as cleanup reads it.
		"Subject: test\r\nbody text\r\nMessage-Instance: 1\r\n":       false,
		"Subject: test\r\nbody text: more\r\nMessage-Instance: 1\r\n": false,
	} {
		if dkim2Fields([]byte(msg)) != want {
			t.Errorf("%q: want %v", msg, want)
		}
	}
}

// TestSRSMailReturnRetry: after a temporary refusal the retry sends the
// very same return, which srsmail takes as a replay.
func TestSRSMailReturnRetry(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fastRetry })
	f.retry = &fastRetry
	srs := &fakeSRSMail{target: "user@origin.test", returnsScript: []fakeReply{{http.StatusServiceUnavailable, "store_unavailable", ""}}}
	sock := srs.listen(t)

	qid := f.publishRedirect("", bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.deliverer(returnRoutes(sock))

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.returnCalls) != 2 || !reflect.DeepEqual(srs.returnCalls[0], srs.returnCalls[1]) {
		t.Fatalf("calls %v", srs.calls)
	}
}

// TestSRSMailReturnHeld: a hold set since the lease stops a return
// before srsmail sees it.
func TestSRSMailReturnHeld(t *testing.T) {
	f := newWrappedFixture(t, func(s queue.Store) queue.Store { return heldAtRisk{s} })
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	qid := f.publishRedirect("", bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.deliverer(returnRoutes(sock))

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred })
	if j.Rcpts[0].Reason != queue.ReasonHeld || j.Rcpts[0].Risk {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.returnCalls) != 0 {
		t.Fatalf("returned while held: %v", srs.calls)
	}
}

// serveReturn keeps a return delivery by ID; a different input under
// the same ID is a reuse conflict, as in srsmail.
func (f *fakeSRSMail) serveReturn(w http.ResponseWriter, raw *json.Decoder) {
	var in srsReturn
	if err := raw.Decode(&in); err != nil {
		f.reply(w, http.StatusBadRequest, "error", "invalid_json_document")

		return
	}

	f.returnCalls = append(f.returnCalls, in)

	if rep, ok := next(&f.returnsScript); ok {
		f.reply(w, rep.status, cmp.Or(rep.result, "error"), rep.code)

		return
	}

	if old, ok := f.returns[in.ID]; ok && !reflect.DeepEqual(old, in) {
		f.reply(w, http.StatusConflict, "error", "return_context_reuse")

		return
	}

	f.returns[in.ID] = in
	f.reply(w, http.StatusOK, "accepted", "")
}

// srsReturnRouteBuilt: forwarding.mode return reaches the route.
func srsReturnRouteBuilt(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := config.Route{Transport: "srsmail", NextHop: "unix:/run/srsmail/api.sock", SRSMail: config.SRSMailRoute{Mode: "return", Token: config.SecretFile(token), Instance: "mx-1", Route: "return"}}

	routes, err := buildRoutes(config.Config{Routes: map[string]config.Route{"returns": r}}, config.Instance{}, nil)
	if err != nil || !routes["returns"].SRSMail.Return {
		t.Fatalf("return mode lost: %v", err)
	}
}

// TestSRSMailReturnRequireTLS: srsmail's return carries no TLS
// requirement, so a REQUIRETLS bounce fails unsent (RFC 8689 §4.2.1).
func TestSRSMailReturnRequireTLS(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	qid := f.publishEnv(queue.Envelope{RequireTLS: true}, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.deliverer(returnRoutes(sock))

	j := f.waitFinal(qid, settled(1))
	if j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonSRSTLS || j.Rcpts[0].Enhanced != "5.7.30" {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.calls) != 0 {
		t.Fatalf("calls %v", srs.calls)
	}
}

// srsTransmitPolicy holds a message whose Subject is "hold" and
// otherwise adds X-Policy and, unless the Subject is "keep", removes
// the redirect marker; srsDSNPolicy
// holds every report.
const srsTransmitPolicy = `
local p = { outbound = {} }
function p.outbound.transmit(ctx, params)
  local subject, marker
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" then subject = h end
    if h.name == "X-Sieve-Redirected-From" then marker = h end
  end
  if subject.value == "hold" then return { action = "defer", reason = "ok" } end
  local changes = { { op = "add_header", name = "X-Policy", value = "checked" } }
  if marker and subject.value ~= "keep" then changes[2] = { op = "remove_header", id = marker.id } end
  return { action = "edit", changes = changes, reason = "ok" }
end
return p
`

const srsDSNPolicy = `
local p = { dsn = {} }
function p.dsn.transmit(ctx, params) return { action = "defer", reason = "ok" } end
return p
`

// TestSRSMailLuaTransmit: outbound.transmit runs on the copy srsmail
// gets: an edit changes it after the marker was read from the queued
// message, a defer holds the recipient without a handoff.
func TestSRSMailLuaTransmit(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	f.luaDeliverer(srsRoutes(sock, ""), luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.NewTextHandler(testWriter{t}, nil)))

	edited := f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, marked, "forward", "x@remote.test")
	if j := f.waitFinal(edited, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("edited: %+v", j.Rcpts[0])
	}

	held := f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, strings.Replace(marked, "Subject: synthetic", "Subject: hold", 1), "forward", "y@remote.test")
	if j := f.waitFinal(held, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred {
		t.Fatalf("held: %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	want := "Received: from shardpost by mx\r\n\tfor <t@remote.test>\r\nSubject: synthetic\r\nX-Policy: checked\r\n\r\nbody\r\n"

	if len(srs.contexts) != 1 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}

	for _, c := range srs.contexts {
		if string(c.Message) != want || c.Operation != "relayed_redirect" {
			t.Fatalf("message %q", c.Message)
		}
	}
}

// TestSRSMailLuaDSNTransmit: dsn.transmit holds a generated report on
// an srsmail route before srsmail sees it.
func TestSRSMailLuaDSNTransmit(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	f.luaDeliverer(returnRoutes(sock), luaInstance(t, "dsn.lua", srsDSNPolicy, false, "dsn.transmit"), slog.New(slog.DiscardHandler))

	// A non-null sender fails unsent and owes the report.
	orig := f.publishEnv(queue.Envelope{From: "a@example.test"}, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.waitFinal(orig, settled(1))

	report := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: orig, Recipients: []int{0}, Return: "headers"}}, strings.Replace(bounce, "Undelivered", "Report", 1), "returns", "SRS0=abcd=AA=origin.test=other@srs.example.test")
	if j := f.waitFinal(report, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred {
		t.Fatalf("report: %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.calls) != 0 {
		t.Fatalf("calls %v", srs.calls)
	}
}

// TestSRSMailLuaTransmitEdges: outbound.transmit also holds a return,
// edits a message of header fields only, and a header section over the
// limit fails as on a streamed copy.
func TestSRSMailLuaTransmitEdges(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)
	ic := luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit")

	routes := srsRoutes(sock, "")
	routes["forward"].SRSMail.MaxBytes, routes["forward"].SRSMail.Budget = 8<<20, dkim2.NewBudget(128<<20)
	maps.Copy(routes, returnRoutes(sock))
	f.luaDeliverer(routes, ic, slog.New(slog.DiscardHandler))

	held := f.publishEnv(queue.Envelope{}, strings.Replace(bounce, "Undelivered", "hold", 1), "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	if j := f.waitFinal(held, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred {
		t.Fatalf("held return: %+v", j.Rcpts[0])
	}

	headOnly := "X-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: synthetic\r\n"
	if j := f.waitFinal(f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, headOnly, "forward", "x@remote.test"), settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("header only: %+v", j.Rcpts[0])
	}

	long := "X-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: synthetic\r\n" + strings.Repeat("X-Pad: "+strings.Repeat("a", 990)+"\r\n", 4300) + "\r\nbody\r\n"
	if j := f.waitFinal(f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, long, "forward", "y@remote.test"), settled(1)); j.Rcpts[0].Reason != reasonHeaderTooLong {
		t.Fatalf("long header: %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.returnCalls) != 0 || len(srs.contexts) != 1 {
		t.Fatalf("returns %d contexts %d", len(srs.returnCalls), len(srs.contexts))
	}

	for _, c := range srs.contexts {
		// srsPlan ends a message of header fields only with the empty
		// line srsmail takes.
		if string(c.Message) != "Subject: synthetic\r\nX-Policy: checked\r\n\r\n" {
			t.Fatalf("message %q", c.Message)
		}
	}
}

// TestSRSMailFinalSize: the copy srsmail gets counts against the route's
// limit and working set after a script's edits and the empty body line.
func TestSRSMailFinalSize(t *testing.T) {
	old := signWait
	signWait = 50 * time.Millisecond

	t.Cleanup(func() { signWait = old })

	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	routes := srsRoutes(sock, "")
	keep := strings.Replace(marked, "Subject: synthetic", "Subject: keep", 1)
	routes["forward"].SRSMail.MaxBytes = int64(len(keep))
	tight := srsRoutes(sock, "")["forward"]
	tight.SRSMail.Budget = dkim2.NewBudget(config.SRSMailCharge * int64(len(keep)))
	routes["tight"] = tight
	f.luaDeliverer(routes, luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	// At the limit as queued, over it with the added field.
	grown := f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, keep, "forward", "x@remote.test")
	if j := f.waitFinal(grown, settled(1)); j.Rcpts[0].Reason != reasonSRSSize || j.Rcpts[0].Code != 554 {
		t.Fatalf("grown: %+v", j.Rcpts[0])
	}

	// The working set holds the queued copy, not its growth.
	busy := f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, keep, "tight", "y@remote.test")
	if j := f.waitFinal(busy, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonSRSBusy {
		t.Fatalf("busy: %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.contexts) != 0 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}
}

// TestSRSMailFinalSizeHeaderOnly: a message of header fields only at the
// limit is over it with its empty body line, for redirects and returns.
func TestSRSMailFinalSizeHeaderOnly(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	redirect := "X-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: synthetic\r\n"
	ret := "From: MAILER-DAEMON@origin.test\r\nSubject: Undelivered\r\n"

	routes := srsRoutes(sock, "")
	maps.Copy(routes, returnRoutes(sock))
	routes["forward"].SRSMail.MaxBytes, routes["returns"].SRSMail.MaxBytes = int64(len(redirect)), int64(len(ret))
	f.deliverer(routes)

	for _, qid := range []queue.QueueID{
		f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, redirect, "forward", "x@remote.test"),
		f.publishEnv(queue.Envelope{}, ret, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test"),
	} {
		if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].Reason != reasonSRSSize {
			t.Fatalf("%s: %+v", qid, j.Rcpts[0])
		}
	}
}

// TestSRSMailReturnLuaEdit: an edited return carries the bounce as
// queued as its original and the edited copy as its message.
func TestSRSMailReturnLuaEdit(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	f.luaDeliverer(returnRoutes(sock), luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publishEnv(queue.Envelope{}, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	edited := strings.Replace(bounce, "Subject: Undelivered\r\n", "Subject: Undelivered\r\nX-Policy: checked\r\n", 1)
	if len(srs.returnCalls) != 1 || string(srs.returnCalls[0].OriginalMessage) != bounce || string(srs.returnCalls[0].Message) != edited {
		t.Fatalf("returns %+v", srs.returnCalls)
	}
}

// TestSRSMailReturnLuaPrepared: a prepared copy at a return route leaves
// unedited, outbound.transmit never runs on it.
func TestSRSMailReturnLuaPrepared(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	f.luaDeliverer(returnRoutes(sock), luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publishEnv(queue.Envelope{Prepared: true}, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.returnCalls) != 1 || string(srs.returnCalls[0].Message) != bounce {
		t.Fatalf("returns %+v", srs.returnCalls)
	}
}

// publishRedirect publishes a message as a redirect input received it.
func (f *fixture) publishRedirect(from, content, route string, rcpts ...string) queue.QueueID {
	f.t.Helper()

	return f.publishEnv(queue.Envelope{From: from, RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, content, route, rcpts...)
}

// TestSRSMailProducerAlias (M6.1): an unmarked message whose target only
// alias expansion reached goes through srsmail as the producer's own
// alias expansion of the hosted address; another recipient of the same
// message takes the unmarked route.
func TestSRSMailProducerAlias(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	routes := srsRoutes(sock, "direct")
	routes["direct"] = Route{NextHop: addr}

	plain := "Received: from mx by forward\r\nFrom: sender@origin.test\r\nSubject: s\r\n\r\nbody\r\n"
	e := queue.Envelope{From: "sender@origin.test", Recipients: []queue.Recipient{
		{Original: "team@hosted.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "team@hosted.test", Rule: "alias", Path: []string{"x@remote.test"}}}},
		// Named directly as well as through the alias: no pure forward.
		{Original: "y@remote.test", Effective: "y@remote.test", Route: "forward", Via: []queue.Via{{Origin: 1, Address: "y@remote.test"}}},
		// A job of an older receive names no paths: no proof of alias.
		{Original: "old@hosted.test", Effective: "z@remote.test", Route: "forward"},
		// An alias an envelope edit added expands as at RCPT; an address
		// it added and canonical rewriting moved does not.
		{Original: "crew@hosted.test", Effective: "w@remote.test", Route: "forward", Via: []queue.Via{{Origin: queue.NoOrigin, Address: "crew@hosted.test", Rule: "edit", Expanded: true}}},
		{Original: "moved@hosted.test", Effective: "v@remote.test", Route: "forward", Via: []queue.Via{{Origin: queue.NoOrigin, Address: "moved@hosted.test", Rule: "edit"}}},
		// An expansion back to the received address is still an alias
		// forward, never an unmarked recipient.
		{Original: "u@remote.test", Effective: "u@remote.test", Route: "forward", Via: []queue.Via{{Origin: 2, Address: "u@remote.test", Rule: "alias", Path: []string{"u@remote.test"}}}},
	}}
	qid := f.publishEnv(e, plain, "forward")
	f.deliverer(routes)

	j := f.waitFinal(qid, settled(6))
	for i, want := range []string{"forward", "direct", "direct", "forward", "direct", "forward"} {
		if j.RouteOf(i) != want {
			t.Fatalf("recipient %d route %s", i, j.RouteOf(i))
		}
	}

	if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("states %+v", j.Rcpts)
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.contexts) != 3 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}

	alias := map[string]string{"x@remote.test": "team@hosted.test", "w@remote.test": "crew@hosted.test", "u@remote.test": "u@remote.test"}

	for _, c := range srs.contexts {
		b := c.Branches[0]
		if c.Operation != "producer_alias_expansion" || c.Incoming.Recipients[0].Address != alias[b.Recipient] || b.NativeOriginalAddress != alias[b.Recipient] ||
			b.MailFrom != "sender@origin.test" || string(c.Message) != plain {
			t.Fatalf("context %+v", c)
		}
	}
}

// TestSRSMailProducerAliasOnly: a message whose every recipient is a pure
// alias target goes through srsmail alone, and no unmarked move is
// logged for it.
func TestSRSMailProducerAliasOnly(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	var logs syncBuffer

	e := queue.Envelope{From: "sender@origin.test", Recipients: []queue.Recipient{
		{Original: "team@hosted.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "team@hosted.test", Rule: "alias", Path: []string{"x@remote.test"}}}},
	}}
	qid := f.publishEnv(e, "Subject: s\r\n\r\nbody\r\n", "forward")
	f.delivererCfg(srsRoutes(sock, "direct"), func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	if strings.Contains(logs.String(), "without the redirect marker") {
		t.Fatalf("unmarked move logged: %s", logs.String())
	}
}

// TestSRSMailReceivedDKIM2: an alias expansion and a relayed redirect
// state whether the message arrived with DKIM2 fields, also when the
// queued copy no longer has them.
func TestSRSMailReceivedDKIM2(t *testing.T) {
	const plain = "Subject: s\r\n\r\nbody\r\n"

	alias := queue.Envelope{From: "sender@origin.test", Recipients: []queue.Recipient{
		{Original: "team@hosted.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "team@hosted.test", Rule: "alias", Path: []string{"x@remote.test"}}}},
	}}

	for _, test := range []struct {
		name, content string
		received      bool
		want          string
	}{
		{"removed", plain, true, "present"},
		{"kept", "DKIM2-Signature: i=1\r\n" + plain, true, "present"},
		{"queued", "Message-Instance: m=1\r\n" + plain, false, "present"},
		{"never", plain, false, "absent"},
		{"redirect", marked, false, "absent"},
		{"redirect signed", strings.Replace(marked, "\r\n\r\n", "\r\nDKIM2-Signature: i=1\r\n\r\n", 1), false, "present"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			srs := &fakeSRSMail{}
			sock := srs.listen(t)

			var qid queue.QueueID

			if strings.HasPrefix(test.name, "redirect") {
				qid = f.publishRedirect("sender@origin.test", test.content, "forward", "x@remote.test")
			} else {
				e := alias
				e.DKIM2 = test.received
				qid = f.publishEnv(e, test.content, "forward")
			}

			f.deliverer(srsRoutes(sock, "direct"))

			if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
				t.Fatalf("rcpt %+v", j.Rcpts[0])
			}

			srs.mu.Lock()
			defer srs.mu.Unlock()

			if len(srs.contexts) != 1 {
				t.Fatalf("contexts %d", len(srs.contexts))
			}

			for _, c := range srs.contexts {
				if c.ReceivedDKIM2 != test.want {
					t.Fatalf("received_dkim2 %q, want %q", c.ReceivedDKIM2, test.want)
				}
			}
		})
	}
}

// TestSRSMailMarkerChanged: a redirect admitted under another marker
// field than the route names now waits, never taking the unmarked route
// without SRS.
func TestSRSMailMarkerChanged(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	old := strings.Replace(marked, "X-Sieve-Redirected-From:", "X-Old-Redirect:", 1)
	qid := f.publishEnv(queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Old-Redirect"}, old, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, "direct"))

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady })
	if j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSMarkerChanged || j.RouteOf(0) != "forward" {
		t.Fatalf("rcpt %+v route %s", j.Rcpts[0], j.RouteOf(0))
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.calls) != 0 {
		t.Fatalf("srsmail %v", srs.calls)
	}
}

// TestSRSMailProducerAliasLuaRecipients: outbound.transmit on the
// forwarded copy sees only its own recipient, not the direct one that
// took the unmarked route.
func TestSRSMailProducerAliasLuaRecipients(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	routes := srsRoutes(sock, "direct")
	routes["direct"] = Route{NextHop: addr}

	const policy = `
local p = { outbound = {} }
function p.outbound.transmit(ctx, params)
  if ctx.route.name == "forward" then
    for _, r in ipairs(ctx.recipients) do
      if r == "y@remote.test" then return { action = "defer", reason = "ok" } end
    end
  end
  return { action = "continue", reason = "ok" }
end
return p
`
	f.luaDeliverer(routes, luaInstance(t, "transmit.lua", policy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	plain := "Received: from mx by forward\r\nFrom: sender@origin.test\r\nSubject: s\r\n\r\nbody\r\n"
	e := queue.Envelope{From: "sender@origin.test", Recipients: []queue.Recipient{
		{Original: "team@hosted.test", Effective: "x@remote.test", Route: "forward", Via: []queue.Via{{Origin: 0, Address: "team@hosted.test", Rule: "alias", Path: []string{"x@remote.test"}}}},
		{Original: "y@remote.test", Effective: "y@remote.test", Route: "forward", Via: []queue.Via{{Origin: 1, Address: "y@remote.test"}}},
	}}
	qid := f.publishEnv(e, plain, "forward")

	if j := f.waitFinal(qid, settled(2)); j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "forward" || j.Rcpts[1].State != queue.StateRelayed {
		t.Fatalf("states %+v", j.Rcpts)
	}
}

// TestSRSMailReceivedSender: with canonical sender rewriting, srsmail
// registers the reverse-path as received for the incoming envelope; the
// branch leaves with the rewritten sender.
func TestSRSMailReceivedSender(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	qid := f.publishEnv(queue.Envelope{From: "user@origin.test", Sender: "alias@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}, marked, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, ""))

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	for _, c := range srs.contexts {
		if c.Incoming.MailFrom != "user@origin.test" || c.Branches[0].MailFrom != "alias@origin.test" {
			t.Fatalf("incoming %q branch %q", c.Incoming.MailFrom, c.Branches[0].MailFrom)
		}
	}

	if len(srs.contexts) != 1 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}
}

// TestSRSMailRouteChanged: a redirect still on the relay host it was
// admitted for waits when that route is no srsmail route any more; one
// on another route leaves.
func TestSRSMailRouteChanged(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	e := queue.Envelope{From: "sender@origin.test", RedirectInput: true, RedirectMarker: "X-Sieve-Redirected-From", RedirectRoute: "forward"}
	held := f.publishEnv(e, marked, "forward", "x@remote.test")
	local := f.publishEnv(e, marked, "mailbox", "owner@hosted.test")
	// No route choice moves it off that relay host either.
	f.delivererSel(map[string]Route{"forward": {NextHop: addr}, "mailbox": {NextHop: addr}, "other": {NextHop: addr}}, []Choice{{Map: map[string]string{"remote.test": "other"}}})

	if j := f.waitFinal(held, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSRouteChanged || j.RouteOf(0) != "forward" || j.Rcpts[0].Selected {
		// Unselected: restoring the route may still move it to the
		// unmarked route.
		t.Fatalf("held %+v %s", j.Rcpts[0], j.RouteOf(0))
	}

	if j := f.waitFinal(local, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("local %+v", j.Rcpts[0])
	}
}

// TestSRSMailReturnRouteChanged: a bounce published on a return route
// waits when that route is no return route any more, never delivering
// its SRS address as is, and so does an alias forward published on a
// redirect route; no route choice moves them either.
func TestSRSMailReturnRouteChanged(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	qid := f.publishEnv(queue.Envelope{ReturnRoutes: []string{"returns"}}, bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	f.delivererSel(map[string]Route{"returns": {NextHop: addr}, "other": {NextHop: addr}}, []Choice{{Map: map[string]string{"srs.example.test": "other"}}})

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSRouteChanged || j.RouteOf(0) != "returns" {
		t.Fatalf("bounce %+v %s", j.Rcpts[0], j.RouteOf(0))
	}

	// An srsmail route in redirect mode is no return route either.
	g := newFixture(t)
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	qid = g.publishEnv(queue.Envelope{ReturnRoutes: []string{"forward"}}, bounce, "forward", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	g.deliverer(srsRoutes(sock, ""))

	if j := g.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSRouteChanged {
		t.Fatalf("redirect mode %+v", j.Rcpts[0])
	}

	// An alias forward published on a redirect route waits once that
	// route is ordinary SMTP, never leaving without SRS.
	h := newFixture(t)
	qid = h.publishEnv(queue.Envelope{From: "a@origin.test", ForwardRoutes: []string{"forward"}}, "Subject: x\r\n\r\nbody\r\n", "forward", "v@remote.test")
	h.deliverer(map[string]Route{"forward": {NextHop: addr}})

	if j := h.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSRouteChanged {
		t.Fatalf("alias forward %+v", j.Rcpts[0])
	}
}

// TestSRSMailChoiceDeferred: a route choice onto an srsmail route is
// ignored also when a scanner defers the recipient, so its retry stays
// on its own route.
func TestSRSMailChoiceDeferred(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.Retry = fastRetry })
	f.retry = &fastRetry
	srs := &fakeSRSMail{}
	sock := srs.listen(t)
	_, b, sentB := countingPeer(t)

	var (
		mu    sync.Mutex
		calls int
	)

	sc := startScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		if calls++; calls > 1 {
			return http.StatusNoContent, ""
		}

		return http.StatusOK, patchFor(body, map[string]string{"x@remote.test": `status="deferred"`})
	})
	reg := sc.reg(t, config.HookSub{Stages: []string{"route"}, Properties: []string{"/envelope"}, Grants: outboundGrants, OnFailure: "tempfail"})

	routes := srsRoutes(sock, "")
	routes["direct"] = Route{NextHop: b}

	qid := f.publishEnv(queue.Envelope{From: "sender@origin.test"}, marked, "direct", "x@remote.test")
	f.delivererSel(routes, []Choice{{Map: map[string]string{"remote.test": "forward"}}}, reg)

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed || j.RouteOf(0) != "direct" {
		t.Fatalf("recipient %+v %s", j.Rcpts[0], j.RouteOf(0))
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(sentB()) != 1 || len(srs.contexts) != 0 {
		t.Fatalf("sent %d contexts %d", len(sentB()), len(srs.contexts))
	}
}

// TestSRSFitsOriginal: a return checks the queued original as srsmail
// gets it too, with its empty body line, and reserves its growth.
func TestSRSFitsOriginal(t *testing.T) {
	original := []byte("From: a@origin.test\r\nX-Drop: x\r\n")
	edited := []byte("From: a@origin.test\r\n\r\n")
	a := &run{l: queuewire.Lease{Length: int64(len(original))}}

	results := make([]queuewire.Result, 1)
	s := &SRSMail{MaxBytes: int64(len(original)), Budget: dkim2.NewBudget(1 << 20)}

	if _, ok := a.srsFits(context.Background(), s, edited, original, []int{0}, results); ok || results[0].Reason != reasonSRSSize {
		t.Fatalf("over the limit: %v %+v", ok, results[0])
	}

	s.MaxBytes = int64(len(original)) + 2

	release, ok := a.srsFits(context.Background(), s, edited, original, []int{0}, results)
	if !ok || s.Budget.Size()-s.Budget.Free() != config.SRSMailCharge*2 {
		t.Fatalf("growth not reserved: %v used %d", ok, s.Budget.Size()-s.Budget.Free())
	}

	release()
}

// TestSRSMailReturnOriginalSize: an edit that shrinks a header-only
// return does not let its original past the limit once the original
// gains its empty body line.
func TestSRSMailReturnOriginalSize(t *testing.T) {
	f := newFixture(t)
	srs := &fakeSRSMail{target: "user@origin.test"}
	sock := srs.listen(t)

	head := "From: MAILER-DAEMON@origin.test\r\nSubject: Undelivered\r\nX-Sieve-Redirected-From: <someone-with-a-long-name@hosted.test>\r\n"
	routes := returnRoutes(sock)
	r := routes["returns"]
	r.SRSMail.MaxBytes = int64(len(head)) + 1
	routes["returns"] = r

	f.luaDeliverer(routes, luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publishEnv(queue.Envelope{}, head, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonSRSSize {
		t.Fatalf("state %+v", j.Rcpts[0])
	}
}

// TestReadSRSReplyValidation: a validated return names its target and
// no status or code field at all, not even an empty or null one.
func TestReadSRSReplyValidation(t *testing.T) {
	for body, ok := range map[string]bool{
		`{"recipient":"user@origin.test"}`:               true,
		`{"recipient":"user@origin.test","status":null}`: false,
		`{"recipient":"user@origin.test","code":""}`:     false,
		`{"recipient":"user@origin.test","status":""}`:   false,
		"{\"recipient\":\"us\xffer@origin.test\"}":       false,
		`{"recipient":"\ud800@origin.test"}`:             false,
	} {
		resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
		if _, err := readSRSReply(resp); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// TestSRSFitsHeaderOnlyReturn: an unedited header-only return grows
// once, not once per copy, so the smallest working set still takes it.
func TestSRSFitsHeaderOnlyReturn(t *testing.T) {
	queued := []byte("From: a@origin.test\r\n")
	a := &run{l: queuewire.Lease{Length: int64(len(queued))}}
	s := &SRSMail{MaxBytes: int64(len(queued)) + 2, Budget: dkim2.NewBudget(config.SRSMailCharge * 2)}

	release, ok := a.srsFits(context.Background(), s, queued, queued, []int{0}, make([]queuewire.Result, 1))
	if !ok {
		t.Fatal("refused")
	}

	release()
}

// TestSRSMailUnadmitted: a lease the queue marks as no longer matching
// its admission defers before any srsmail call, unbound and unselected,
// even where deliver's own view still matches.
func TestSRSMailUnadmitted(t *testing.T) {
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.SRSMarkers = map[string]string{"forward": "X-Other"} })
	srs := &fakeSRSMail{}
	sock := srs.listen(t)

	qid := f.publishRedirect("", marked, "forward", "x@remote.test")
	f.deliverer(srsRoutes(sock, ""))

	if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }); j.Rcpts[0].State != queue.StateDeferred || j.Rcpts[0].Reason != reasonSRSRouteChanged ||
		j.Rcpts[0].Selected || j.Rcpts[0].Binding != "" {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	srs.mu.Lock()
	defer srs.mu.Unlock()

	if len(srs.contexts) != 0 {
		t.Fatalf("contexts %d", len(srs.contexts))
	}
}

// TestHeaderOnly: only a message of header fields gains the empty body
// line; a body after a line that is no field keeps its bytes.
func TestHeaderOnly(t *testing.T) {
	for msg, want := range map[string]bool{
		"Subject: t\r\n":                 true,
		"Subject: t\r\n folded\r\n":      true,
		"Subject: t\r\nbody\r\n":         false,
		"Subject: t\r\nbody text: x\r\n": false,
		"Subject: t\r\n\r\nbody\r\n":     false,
		"\r\nbody\r\n":                   false,
	} {
		if headerOnly([]byte(msg)) != want {
			t.Errorf("%q: want %v", msg, want)
		}

		grow := int64(0)
		if want {
			grow = 2
		}

		if p := (&run{}).srsPlan([]byte(msg), ""); int64(len(p.message)) != int64(len(msg))+grow || srsSize([]byte(msg)) != int64(len(msg))+grow {
			t.Errorf("%q: plan %q", msg, p.message)
		}
	}
}

// TestLogAddress: a diagnostic names a return lease's recipient without
// its local part, srsmail's return token; any other keeps the address.
func TestLogAddress(t *testing.T) {
	rcpts := []queuewire.LeaseRecipient{{Address: "SRS0=abcd=AA=origin.test=user@srs.example.test"}}
	routes := returnRoutes("/s")
	routes["relay"] = Route{NextHop: "127.0.0.1:25"}

	for name, c := range map[string]struct {
		l    queuewire.Lease
		want string
	}{
		"return route":  {queuewire.Lease{Route: "returns", Recipients: rcpts}, "(return address)@srs.example.test"},
		"recorded mode": {queuewire.Lease{Route: "relay", SRSMode: "return", Recipients: rcpts}, "(return address)@srs.example.test"},
		"ordinary":      {queuewire.Lease{Route: "relay", Recipients: rcpts}, rcpts[0].Address},
	} {
		if got := (&run{l: c.l, g: gen{routes: routes}}).logAddress(0); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestLuaContentReserve: an edited copy's size reaches the reservation
// before the copy is built, and a refused reservation builds none.
func TestLuaContentReserve(t *testing.T) {
	lua, err := openLua(nil, "mx1", luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer lua.close()

	routes := returnRoutes("/s")
	a := &run{s: &Service{cfg: Config{Log: slog.New(slog.DiscardHandler)}}, g: gen{routes: routes, lua: lua},
		l: queuewire.Lease{QueueID: "Q1", Route: "returns", Recipients: []queuewire.LeaseRecipient{{Address: "SRS0=abcd=AA=origin.test=user@srs.example.test"}}}}
	env := smtp.Envelope{To: []smtp.Path{{Local: "SRS0=abcd=AA=origin.test=user", Domain: "srs.example.test"}}}
	edited := strings.Replace(bounce, "Subject: Undelivered\r\n", "Subject: Undelivered\r\nX-Policy: checked\r\n", 1)

	var got int64

	out, idx := a.luaContent(context.Background(), routes["returns"], &env, []byte(bounce), []int{0}, make([]queuewire.Result, 1), func(n int64) bool { got = n; return false })
	if out != nil || idx != nil || got != int64(len(edited)) {
		t.Fatalf("out %q idx %v size %d, want %d", out, idx, got, len(edited))
	}
}

// TestShareBudgets: a reload hands an srsmail route's working set on,
// so both generations draw from one budget; a changed size needs a
// restart.
func TestShareBudgets(t *testing.T) {
	old := map[string]Route{"forward": {SRSMail: &SRSMail{Budget: dkim2.NewBudget(1 << 20)}}, "relay": {}}
	next := map[string]Route{"forward": {SRSMail: &SRSMail{Budget: dkim2.NewBudget(1 << 20)}}, "relay": {}}

	if out := shareBudgets(old, next); out != nil || next["forward"].SRSMail.Budget != old["forward"].SRSMail.Budget {
		t.Fatalf("not shared: %v", out)
	}

	next["forward"].SRSMail.Budget = dkim2.NewBudget(2 << 20)
	if out := shareBudgets(old, next); len(out) != 1 {
		t.Fatalf("size change: %v", out)
	}
}

// TestSRSGrowthNoWait: growth past the queued length never waits while
// the attempt holds its share; with no room now it defers at once.
func TestSRSGrowthNoWait(t *testing.T) {
	s := &SRSMail{MaxBytes: 1 << 20, Budget: dkim2.NewBudget(1 << 20)}
	if !s.Budget.TryAcquire(1 << 20) {
		t.Fatal("budget not free")
	}

	a := &run{l: queuewire.Lease{Length: 10}}
	results := make([]queuewire.Result, 1)
	start := time.Now()

	if _, ok := a.srsFitsSize(context.Background(), s, 100, 0, 0, []int{0}, results); ok || results[0].Reason != reasonSRSBusy || time.Since(start) > time.Second {
		t.Fatalf("growth %v %+v after %v", ok, results[0], time.Since(start))
	}

	s.Budget.Release(1 << 20)

	release, ok := a.srsFitsSize(context.Background(), s, 100, 0, 0, []int{0}, make([]queuewire.Result, 1))
	if !ok || s.Budget.Free() != 1<<20-config.SRSMailCharge*90 {
		t.Fatalf("growth not reserved: %v free %d", ok, s.Budget.Free())
	}

	release()
}

// TestLuaReservedReturnCopy: a return whose copy a script edited holds
// that copy beside the queued original, and its working set counts it
// as well as the growth.
func TestLuaReservedReturnCopy(t *testing.T) {
	lua, err := openLua(nil, "mx1", luaInstance(t, "transmit.lua", srsTransmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer lua.close()

	routes := returnRoutes("/s")
	s := routes["returns"].SRSMail
	a := &run{s: &Service{cfg: Config{Log: slog.New(slog.DiscardHandler)}}, g: gen{routes: routes, lua: lua},
		l: queuewire.Lease{QueueID: "Q1", Route: "returns", Length: int64(len(bounce)), Recipients: []queuewire.LeaseRecipient{{Address: "SRS0=abcd=AA=origin.test=user@srs.example.test"}}}}
	env := smtp.Envelope{To: []smtp.Path{{Local: "SRS0=abcd=AA=origin.test=user", Domain: "srs.example.test"}}}
	free := s.Budget.Free()

	out, idx, release := a.luaReserved(context.Background(), s, routes["returns"], &env, []byte(bounce), int64(len(bounce)), []int{0}, make([]queuewire.Result, 1))
	if release == nil || len(idx) != 1 {
		t.Fatalf("not reserved: %v", idx)
	}

	n := int64(len(out))
	if want := config.SRSMailCharge*(n-int64(len(bounce))) + n; free-s.Budget.Free() != want {
		t.Fatalf("reserved %d, want %d", free-s.Budget.Free(), want)
	}

	release()
}

// TestSRSLocalDeferralsNoAttempt: srsmail deferrals that never reach the
// provider do not count against the attempt cap.
func TestSRSLocalDeferralsNoAttempt(t *testing.T) {
	for _, r := range []string{reasonSRSRouteChanged, reasonSRSMarkerChanged, reasonSRSBusy, reasonSRSSkipped} {
		if !queue.NoAttempt(r) {
			t.Errorf("%s counts as an attempt", r)
		}
	}
}

// TestLuaProtocolSRSMail (M6.1): a policy sees srsmail as the transport
// of both srsmail route kinds, never smtp.
func TestLuaProtocolSRSMail(t *testing.T) {
	for name, c := range map[string]struct {
		r    Route
		want string
	}{
		"smtp":     {Route{}, "smtp"},
		"lmtp":     {Route{LMTP: true}, "lmtp"},
		"redirect": {Route{SRSMail: &SRSMail{Route: "forward"}}, "srsmail"},
		"return":   {Route{SRSMail: &SRSMail{Return: true}}, "srsmail"},
	} {
		if got := luaProtocol(c.r); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestSRSReturnValidateOutcomes: target validation hands nothing over.
// An answer of 201 or a refusal defers before any handoff, never
// uncertain or final, instead of taking the classic local route; only an
// address srsmail no longer honors fails, as at RCPT.
func TestSRSReturnValidateOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		status       int
		code, reason string
		state        queue.State
	}{
		"created":     {http.StatusCreated, "", reasonSRSTemporary, queue.StateDeferred},
		"unsupported": {http.StatusUnprocessableEntity, "unsupported_smtp_profile", reasonSRSTemporary, queue.StateDeferred},
		"retired":     {http.StatusConflict, "return_context_retired", reasonSRSTemporary, queue.StateDeferred},
		"expired":     {http.StatusForbidden, "invalid_srs_token", reasonSRSExpired, queue.StateFailed},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			srs := &fakeSRSMail{target: "user@local.test", validateStatus: c.status, validateCode: c.code}
			sock := srs.listen(t)

			qid := f.publishRedirect("", bounce, "returns", "SRS0=abcd=AA=origin.test=user@srs.example.test")
			f.deliverer(returnRoutes(sock))

			if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" }); j.Rcpts[0].State != c.state || j.Rcpts[0].Reason != c.reason {
				t.Fatalf("state %+v", j.Rcpts[0])
			}

			srs.mu.Lock()
			defer srs.mu.Unlock()

			if len(srs.returnCalls) != 0 {
				t.Fatalf("returned %d", len(srs.returnCalls))
			}
		})
	}
}

// TestSRSHandoffLeaseShort: a recipient the lease has too little time
// left for defers as skipped, which costs no attempt.
func TestSRSHandoffLeaseShort(t *testing.T) {
	a := &run{l: queuewire.Lease{FixedEnd: time.Now().Add(resultReserve + finalAllowance - time.Second)}, deadline: time.Now().Add(time.Minute)}

	var res queuewire.Result
	if a.srsHandoff(context.Background(), 0, &res) || res.Outcome != queuewire.OutcomeDeferred || res.Reason != reasonSRSSkipped || !queue.NoAttempt(res.Reason) {
		t.Fatalf("short lease: %+v", res)
	}
}

// TestContentLongerThanLease: content beyond the leased length is
// refused as it arrives, before a buffering reader holds it.
func TestContentLongerThanLease(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{"exact": {"0123456789", true}, "longer": {"0123456789x", false}} {
		srv, cli := net.Pipe()
		sum := sha256.Sum256([]byte(c.body))

		go func() {
			w := ipc.NewConn(srv)
			_ = w.WriteContent([]byte(c.body))
			_ = w.WriteMessage(queuewire.OpEnd, queuewire.End{Length: 10, SHA256: hex.EncodeToString(sum[:])})
			_ = w.Flush()
		}()

		got, err := io.ReadAll(&contentReader{cr: ipc.NewConn(cli).Content(queuewire.OpEnd), length: 10, sum: hex.EncodeToString(sum[:])})
		if (err == nil) != c.ok || (c.ok && string(got) != c.body) || (!c.ok && len(got) > 10) {
			t.Errorf("%s: %q %v", name, got, err)
		}

		_ = srv.Close()
		_ = cli.Close()
	}
}
