package receive

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// reloadHarness drives SIGHUP reloads of a receive role: each try
// compiles the base configuration with a mutation and reports the
// active generation and the refusal, if any. built and closed record
// the generations the role built and closed.
type reloadHarness struct {
	t        *testing.T
	addrs    map[string]string
	st       *filestore.Store
	next     func(*config.Instance)
	reload   chan struct{}
	reloaded chan [2]any
	closed   chan uint64

	mu    sync.Mutex
	built map[uint64]*generation
}

func newReloadHarness(t *testing.T, mutate func(*config.Instance)) *reloadHarness {
	t.Helper()

	h := &reloadHarness{
		t: t, next: func(*config.Instance) {}, reload: make(chan struct{}), reloaded: make(chan [2]any, 1),
		closed: make(chan uint64, 8), built: map[uint64]*generation{},
	}

	h.addrs, h.st = pipelineOpts(t, mutate, func(o *RoleOptions) {
		base := o.Config
		o.Reload = h.reload
		o.Reloaded = func(id uint64, err error) { h.reloaded <- [2]any{id, err} }
		o.closed = func(id uint64) { h.closed <- id }
		o.built = func(g *generation) {
			h.mu.Lock()
			h.built[g.id] = g
			h.mu.Unlock()
		}
		o.Candidates = func() (Candidate, error) {
			c := base
			c.Listeners = maps.Clone(base.Listeners)
			h.next(&c)

			return Candidate{Config: c}, nil
		}
	})

	return h
}

func (h *reloadHarness) try(mutate func(*config.Instance)) (uint64, error) {
	h.next = mutate
	h.reload <- struct{}{}

	r := <-h.reloaded
	err, _ := r[1].(error)

	return r[0].(uint64), err
}

func (h *reloadHarness) gen(id uint64) *generation {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.built[id]
}

// waitClosed waits until generation id closed.
func (h *reloadHarness) waitClosed(id uint64) {
	h.t.Helper()

	select {
	case got := <-h.closed:
		if got != id {
			h.t.Fatalf("closed %d, want %d", got, id)
		}
	case <-time.After(10 * time.Second):
		h.t.Fatalf("generation %d not closed", id)
	}
}

// TestGenerationLua (M3.3 WP-8): a reload changes a Lua parameter and
// shrinks the enforced pool from two workers to one; a transaction that
// started before keeps the old binding, the next takes the new one; a
// broken script is refused and the last valid generation stays; the
// replaced generation stops its workers once its session ends.
func TestGenerationLua(t *testing.T) {
	mutate := luaInstance(t, luaTestPolicy)
	h := newReloadHarness(t, func(ic *config.Instance) {
		mutate(ic)
		ic.LuaWorker.Processes = 2
	})

	if n := h.gen(1).lk.lua.Processes("enforce"); n != 2 {
		t.Fatalf("generation 1: %d workers", n)
	}

	c := dial(t, h.addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	retag := func(tag string, processes int64) func(*config.Instance) {
		return func(ic *config.Instance) {
			mutate(ic)
			ic.LuaWorker.Processes = processes
			b := ic.LuaBindings["tag"]
			b.Params = map[string][]string{"tag": {tag}}
			ic.LuaBindings["tag"] = b
		}
	}

	if id, err := h.try(retag("second", 1)); id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	if n := h.gen(2).lk.lua.Processes("enforce"); n != 1 {
		t.Fatalf("generation 2: %d workers", n)
	}

	// The open transaction pinned generation 1 at MAIL.
	if got := h.queued(t, c); !strings.Contains(got, "X-Policy: checked ") {
		t.Fatalf("running transaction: %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := h.queued(t, c); !strings.Contains(got, "X-Policy: second ") {
		t.Fatalf("next transaction: %q", got)
	}

	// A script that does not compile never becomes active.
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "policy.lua"), []byte("return {\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if id, err := h.try(func(ic *config.Instance) { retag("broken", 1)(ic); ic.LuaRoot = broken }); id != 2 || err == nil {
		t.Fatalf("broken script: generation %d, %v", id, err)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := h.queued(t, c); !strings.Contains(got, "X-Policy: second ") {
		t.Fatalf("after the refused reload: %q", got)
	}

	expect(t, c.cmd("QUIT"), "221 ")
	h.waitClosed(1)

	if n := h.gen(1).lk.lua.Processes("enforce"); n != 0 {
		t.Fatalf("closed generation keeps %d workers", n)
	}
}

// queued sends a message in the open transaction and returns what the
// queue stored.
func (h *reloadHarness) queued(t *testing.T, c *smtpClient) string {
	t.Helper()

	got := sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	if qid == got {
		t.Fatalf("end of message: %q", got)
	}

	return readContent(t, h.st, qid)
}

// tokenScanner is a synthetic MTA Hooks scanner that accepts either of
// two bearer tokens and records which one each request carried.
type tokenScanner struct {
	srv *httptest.Server

	mu      sync.Mutex
	tokens  []string // per hook request
	regs    []string // per registration
	deleted []string // registration ids deleted, in order
}

func startTokenScanner(t *testing.T) *tokenScanner {
	t.Helper()

	s := &tokenScanner{}
	auth := func(r *http.Request) (string, bool) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")

		return tok, tok == "synthetic-token-a" || tok == "synthetic-token-b"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /registrations", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := auth(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		var req map[string]any

		_ = json.NewDecoder(r.Body).Decode(&req)

		s.mu.Lock()
		s.regs = append(s.regs, tok)
		id := "r" + strconv.Itoa(len(s.regs))
		s.mu.Unlock()

		w.Header().Set("Location", "/registrations/"+id)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "hookEndpoint": "/hooks/" + id, "serialization": "application/json", "subscriptions": req["subscriptions"]})
	})
	mux.HandleFunc("DELETE /registrations/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth(r); !ok {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		s.mu.Lock()
		s.deleted = append(s.deleted, r.PathValue("id"))
		s.mu.Unlock()

		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /hooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := auth(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		s.mu.Lock()
		s.tokens = append(s.tokens, tok)
		s.mu.Unlock()

		w.WriteHeader(http.StatusNoContent)
	})

	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)

	return s
}

func (s *tokenScanner) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.tokens) == 0 {
		return ""
	}

	return s.tokens[len(s.tokens)-1]
}

// TestGenerationHookSecret (M3.3 WP-8): rotating the bearer file and
// reloading registers the scanner again with the new token; the open
// transaction keeps the old generation's client and token, the next one
// uses the new; an empty secret file is refused and the last valid
// generation stays.
func TestGenerationHookSecret(t *testing.T) {
	s := startTokenScanner(t)
	token := filepath.Join(t.TempDir(), "hook-token")

	write := func(v string) {
		if err := os.WriteFile(token, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("synthetic-token-a\n")

	hookCfg := func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": {
			Label: "scan", RegistrationURL: s.srv.URL + "/registrations", LoopbackPlaintext: true, Bearer: config.SecretFile(token),
			Timeout: config.Duration(2 * time.Second), TTL: config.Duration(time.Hour), RenewBefore: config.Duration(time.Minute),
			MaxReplyBytes: 65536, MaxRetries: 1, RetryInterval: config.Duration(20 * time.Millisecond),
			Subscriptions: []config.HookSub{{Stages: []string{"rcpt"}, Properties: []string{"/envelope"}, OnFailure: "tempfail"}},
		}}
		ic.RcptRules = []config.RcptRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.RcptDefault = "permit"
	}

	h := newReloadHarness(t, hookCfg)

	c := dial(t, h.addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	write("synthetic-token-b\n")

	if id, err := h.try(hookCfg); id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := s.last(); got != "synthetic-token-a" {
		t.Fatalf("running transaction used %q", got)
	}

	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := s.last(); got != "synthetic-token-b" {
		t.Fatalf("next transaction used %q", got)
	}

	write("")

	if id, err := h.try(hookCfg); id != 2 || err == nil {
		t.Fatalf("empty secret: generation %d, %v", id, err)
	}

	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := s.last(); got != "synthetic-token-b" {
		t.Fatalf("after the refused reload: %q", got)
	}

	s.mu.Lock()
	regs := append([]string(nil), s.regs...)
	s.mu.Unlock()

	if len(regs) != 2 || regs[0] != "synthetic-token-a" || regs[1] != "synthetic-token-b" {
		t.Fatalf("registrations %v (the refused candidate must not register)", regs)
	}

	// Generation 1 deletes its registration once its session ended.
	expect(t, c.cmd("QUIT"), "221 ")
	h.waitClosed(1)

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.deleted) != 1 || s.deleted[0] != "r1" {
		t.Fatalf("deleted %v", s.deleted)
	}
}

// TestGenerationPolicyService (M3.3 WP-8): a reload moves a Policy
// Service to another endpoint; the open transaction keeps asking the old
// one, the next asks the new one, and the old generation closes with the
// session. Endpoint syntax is refused by the compiler before a candidate
// exists, so the build-refusal path is shown with Lua and hooks.
func TestGenerationPolicyService(t *testing.T) {
	oldPS, oldEP := startPolicyServer(t, map[string]string{})
	newPS, newEP := startPolicyServer(t, map[string]string{})

	cfg := func(ep string) func(*config.Instance) {
		return func(ic *config.Instance) {
			ic.PolicyServices = map[string]config.PolicyService{"rate": {Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096}}
			ic.RcptRules = []config.RcptRule{{ID: "rate", Mode: "enforce", PolicyServiceRef: "rate"}}
			ic.RcptDefault = "permit"
		}
	}

	h := newReloadHarness(t, cfg(oldEP))

	c := dial(t, h.addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

	if id, err := h.try(cfg(newEP)); id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if len(oldPS.requests()) != 1 || len(newPS.requests()) != 0 {
		t.Fatalf("running transaction: old %d, new %d requests", len(oldPS.requests()), len(newPS.requests()))
	}

	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if len(oldPS.requests()) != 1 || len(newPS.requests()) != 1 {
		t.Fatalf("next transaction: old %d, new %d requests", len(oldPS.requests()), len(newPS.requests()))
	}

	expect(t, c.cmd("QUIT"), "221 ")
	h.waitClosed(1)
}

// TestGenerationMilter (M3.3 WP-8): a reload points a Milter rule at
// another filter; the open transaction keeps its filter session to the
// old one through the end of message, the next transaction talks to the
// new one.
func TestGenerationMilter(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)

	filter := func(name string) *miltertest.Filter {
		return miltertest.Start(t, miltertest.Options{
			Actions: milter.ActAddHeaders,
			Answer: func(e miltertest.Event) []miltertest.Packet {
				if e.Cmd == 'E' {
					mu.Lock()

					seen = append(seen, name)
					mu.Unlock()

					return []miltertest.Packet{miltertest.AddHeader("X-Filter", name), miltertest.Continue}
				}

				return []miltertest.Packet{miltertest.Continue}
			},
		})
	}

	oldF, newF := filter("old"), filter("new")

	cfg := func(f *miltertest.Filter) func(*config.Instance) {
		return func(ic *config.Instance) {
			ic.MilterFilters = map[string]config.MilterFilter{"scan": milterConfig(f)}
			ic.EndOfMessageRules = []config.StageRule{{ID: "content", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "scan"}}
		}
	}

	h := newReloadHarness(t, cfg(oldF))

	c := dial(t, h.addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if id, err := h.try(cfg(newF)); id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	if got := h.queued(t, c); !strings.Contains(got, "X-Filter: old") {
		t.Fatalf("running transaction: %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	if got := h.queued(t, c); !strings.Contains(got, "X-Filter: new") {
		t.Fatalf("next transaction: %q", got)
	}

	mu.Lock()
	defer mu.Unlock()

	if strings.Join(seen, ",") != "old,new" {
		t.Fatalf("filters asked: %v", seen)
	}
}
