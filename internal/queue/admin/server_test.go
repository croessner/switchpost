//go:build unix

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue"
)

// fakeStore holds jobs in memory and applies holds with the store's own
// rules (queue.HoldPlan).
type fakeStore struct {
	mu     sync.Mutex
	jobs   map[string]queue.Job
	events map[string][]queue.Event
	err    error
}

func (f *fakeStore) CopyFailures(_ context.Context, after int64, limit int, pending bool) ([]queue.CopyFailure, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	var out []queue.CopyFailure

	for seq := after + 1; seq <= 3 && len(out) < limit; seq++ {
		if c := (queue.CopyFailure{Seq: seq, QID: "Q1", Recipient: 1, Route: "archive", Code: 550, Enhanced: "5.7.1", Reason: "smtp.rcpt", At: time.Unix(1700000000, 0), Escalated: seq < 3}); !pending || !c.Escalated {
			out = append(out, c)
		}
	}

	return out, nil
}

func (f *fakeStore) Events(_ context.Context, qid queue.QueueID, from, count int) ([]queue.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	if _, ok := f.jobs[string(qid)]; !ok {
		return nil, queue.ErrNoJob
	}

	var out []queue.Event

	for _, e := range f.events[string(qid)] {
		if e.Recipient >= from && e.Recipient < from+count {
			out = append(out, e)
		}
	}

	return out, nil
}

func (f *fakeStore) Job(_ context.Context, qid queue.QueueID) (queue.Job, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return queue.Job{}, false, f.err
	}

	j, ok := f.jobs[string(qid)]
	j.Rcpts = slices.Clone(j.Rcpts)
	// As the stores do: a job is held while any recipient is.
	j.Held = slices.ContainsFunc(j.Rcpts, queue.RecipientInfo.Held)

	return j, ok, nil
}

func (f *fakeStore) change(qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	j, ok := f.jobs[string(qid)]
	if !ok {
		return nil, queue.ErrNoJob
	}

	if version != "" && queue.HoldVersion(j.Rcpts) != version {
		return nil, queue.ErrStale
	}

	now := time.Unix(1700000000, 0)

	changed, err := queue.HoldPlan(j.Rcpts, rcpts, lock, release, now)
	if err != nil {
		return nil, err
	}

	for _, i := range changed {
		r := j.Rcpts[i]
		r.Locks = slices.Clone(r.Locks)

		if release {
			r.Release(lock, now)
		} else {
			_, _ = r.Hold(lock, now)
		}

		j.Rcpts[i] = r
	}

	f.jobs[string(qid)] = j

	return changed, nil
}

func (f *fakeStore) HoldRecipients(_ context.Context, qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	return f.change(qid, rcpts, lock, false, "")
}

func (f *fakeStore) HoldChecked(_ context.Context, qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error) {
	changed, err := f.change(qid, rcpts, lock, release, version)
	if err != nil {
		return nil, "", err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	return changed, queue.HoldVersion(f.jobs[string(qid)].Rcpts), nil
}

func (f *fakeStore) Jobs(_ context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	var out []queue.QueueID

	for q := range f.jobs {
		if q > string(after) {
			out = append(out, queue.QueueID(q))
		}
	}

	slices.Sort(out)

	return out[:min(limit, len(out))], nil
}

func testJob() queue.Job {
	exp := time.Unix(1700086400, 0)

	return queue.Job{
		QID: "Q1", Len: 1234, AcceptedAt: time.Unix(1699990000, 0), MaxAttempts: 30,
		Env: queue.Envelope{From: "sender@example.test", Recipients: []queue.Recipient{
			{Original: "a@example.test", Effective: "a@example.test", Route: "out"},
			{Original: "b@example.test", Effective: "b@example.test", Route: "out"},
		}},
		Rcpts: []queue.RecipientInfo{
			{State: queue.StateDeferred, Attempts: 2, Failures: 2, Code: 451, Enhanced: "4.4.1", Reason: "connect.timeout", Expires: exp},
			{State: queue.StateDelivered, Attempts: 1, Code: 250},
		},
	}
}

type harness struct {
	t     *testing.T
	store *fakeStore
	cfg   *fakeConfig
	h     http.Handler
	logs  *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	var logs bytes.Buffer

	st := &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}
	cfg := &fakeConfig{plan: ConfigPlan{Generation: "1", Changed: []string{}, Restart: []string{}}}
	s := &Server{
		Store: st, Instance: "mx1", Generation: func() uint64 { return 7 }, Config: cfg, Explain: fakeExplainer{}, Log: slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Grants: map[uint32][]string{100: {PermInspect}, 200: {PermInspect, PermMutate}, 300: {PermMutate}, 400: {PermSimulate}, 500: {PermActivate}},
	}

	return &harness{t: t, store: st, cfg: cfg, h: s.Handler(), logs: &logs}
}

// fakeExplainer suggests one explanation resting on the first event.
type fakeExplainer struct{}

func (fakeExplainer) Explain(_ context.Context, _ string, events []Event, _ string) ([]Explanation, error) {
	if len(events) == 0 {
		return []Explanation{{Binding: "b", Status: ExplainNone, Reason: "no_events"}}, nil
	}

	return []Explanation{{Binding: "b", Status: ExplainSuggested, Explanation: "recorded_failure", EvidenceIDs: []string{events[0].ID}, Reason: "r"}}, nil
}

// fakeConfig answers check and activate with plan, or refuses with err;
// an activation without err moves the generation.
type fakeConfig struct {
	mu        sync.Mutex
	plan      ConfigPlan
	err       error
	activated int
}

func (f *fakeConfig) Check(context.Context) (ConfigPlan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.plan, f.err
}

func (f *fakeConfig) Activate(_ context.Context, expected string) (ConfigPlan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if cur := strconv.Itoa(f.activated + 1); expected != cur {
		return ConfigPlan{Generation: cur, Changed: []string{}, Restart: []string{}}, ErrStaleGeneration
	}

	if f.err != nil {
		return f.plan, f.err
	}

	f.activated++
	p := f.plan
	p.Activated, p.Generation = true, strconv.Itoa(f.activated+1)

	return p, nil
}

func (h *harness) do(uid uint32, method, path string, body any) (int, []byte) {
	h.t.Helper()

	var rd *bytes.Reader

	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}

	req := httptest.NewRequest(method, path, rd)
	if uid != 0 {
		req = req.WithContext(context.WithValue(req.Context(), uidKey{}, uid))
	}

	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)

	return w.Code, w.Body.Bytes()
}

// mutated posts m by a peer with queue_mutate and expects changed.
func (h *harness) mutated(path string, m Mutation, changed []int) Result {
	h.t.Helper()

	code, b := h.do(300, http.MethodPost, path, m)

	var r Result
	if err := json.Unmarshal(b, &r); code != http.StatusOK || err != nil || !slices.Equal(r.Changed, changed) {
		h.t.Fatalf("%s: %d %s", path, code, b)
	}

	return r
}

func errCode(b []byte) string {
	var p Problem

	_ = json.Unmarshal(b, &p)

	return p.Error.Code
}

// TestPermissions: each operation needs its permission; a request without
// a verified peer gets nothing; an unknown path is not_found.
func TestPermissions(t *testing.T) {
	h := newHarness(t)

	for _, tc := range []struct {
		uid          uint32
		method, path string
		want         int
	}{
		{0, http.MethodGet, "/v1/status", http.StatusForbidden},
		{999, http.MethodGet, "/v1/status", http.StatusForbidden},
		{100, http.MethodGet, "/v1/status", http.StatusOK},
		{300, http.MethodGet, "/v1/jobs/Q1", http.StatusForbidden},
		{100, http.MethodGet, "/v1/jobs/Q1", http.StatusOK},
		{100, http.MethodPost, "/v1/jobs/Q1/hold", http.StatusForbidden},
		{100, http.MethodPost, "/v1/jobs/Q1/release", http.StatusForbidden},
		{200, http.MethodGet, "/v1/nothing", http.StatusNotFound},
		{200, http.MethodDelete, "/v1/jobs/Q1", http.StatusNotFound},
	} {
		if code, _ := h.do(tc.uid, tc.method, tc.path, nil); code != tc.want {
			t.Errorf("uid %d %s %s: %d, want %d", tc.uid, tc.method, tc.path, code, tc.want)
		}
	}

	if !strings.Contains(h.logs.String(), `"msg":"admin request refused"`) {
		t.Error("refusal not logged")
	}
}

// TestInspect: the job view carries the state and no content; unknown,
// malformed and unavailable cases have their codes.
func TestInspect(t *testing.T) {
	h := newHarness(t)

	code, b := h.do(100, http.MethodGet, "/v1/jobs/Q1", nil)

	var j Job
	if err := json.Unmarshal(b, &j); code != http.StatusOK || err != nil {
		t.Fatalf("%d %s", code, b)
	}

	if j.QueueID != "Q1" || j.From != "sender@example.test" || len(j.Recipients) != 2 || j.Recipients[0].Address != "a@example.test" ||
		j.Recipients[0].State != string(queue.StateDeferred) || j.Recipients[0].Reason != "connect.timeout" || j.Version != Version(testJob()) {
		t.Fatalf("job: %+v", j)
	}

	for _, tc := range []struct {
		path, code string
		status     int
	}{
		{"/v1/jobs/Q2", CodeNotFound, http.StatusNotFound},
		{"/v1/jobs/a%2Fb", CodeInvalid, http.StatusBadRequest},
		{"/v1/jobs/a%20b", CodeInvalid, http.StatusBadRequest},
	} {
		if status, b := h.do(100, http.MethodGet, tc.path, nil); status != tc.status || errCode(b) != tc.code {
			t.Errorf("%s: %d %s", tc.path, status, b)
		}
	}

	h.store.err = errors.New("down")

	if status, b := h.do(100, http.MethodGet, "/v1/jobs/Q1", nil); status != http.StatusServiceUnavailable || errCode(b) != CodeUnavailable {
		t.Errorf("unavailable: %d %s", status, b)
	}
}

// TestMutationRefused: a malformed request and a stale version change
// nothing.
func TestMutationRefused(t *testing.T) {
	h := newHarness(t)
	v := Version(testJob())

	for name, body := range map[string]any{
		"no reason":      Mutation{ExpectedVersion: v},
		"blank reason":   Mutation{Reason: "   ", ExpectedVersion: v},
		"control char":   Mutation{Reason: "a\nb", ExpectedVersion: v},
		"long reason":    Mutation{Reason: strings.Repeat("x", MaxReason+1), ExpectedVersion: v},
		"no version":     Mutation{Reason: "r"},
		"unknown field":  `{"reason":"r","expected_version":"` + v + `","lock":"integrity"}`,
		"trailing data":  `{"reason":"r","expected_version":"` + v + `"} {}`,
		"bad recipient":  Mutation{Reason: "r", ExpectedVersion: v, Recipients: []int{5}},
		"same recipient": Mutation{Reason: "r", ExpectedVersion: v, Recipients: []int{0, 0}},
	} {
		if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/hold", body); code != http.StatusBadRequest || errCode(b) != CodeInvalid {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}

	if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "r", ExpectedVersion: "0000000000000000"}); code != http.StatusConflict || errCode(b) != CodeStale {
		t.Fatalf("stale: %d %s", code, b)
	}

	if j, _, _ := h.store.Job(context.Background(), "Q1"); Version(j) != v {
		t.Fatal("a refused request changed the job")
	}
}

// TestHoldRelease: a hold needs the current version and a reason, holds
// only open recipients, changes the version and is audited; release
// resumes.
func TestHoldRelease(t *testing.T) {
	h := newHarness(t)
	v := Version(testJob())

	r := h.mutated("/v1/jobs/Q1/hold", Mutation{Reason: "ticket 4711", ExpectedVersion: v}, []int{0})
	if r.Version == v {
		t.Fatal("hold kept the version")
	}

	j, _, _ := h.store.Job(context.Background(), "Q1")
	if !slices.Equal(j.Rcpts[0].Locks, []string{Lock}) || len(j.Rcpts[1].Locks) != 0 || r.Version != Version(j) {
		t.Fatalf("held job: %+v", j.Rcpts)
	}

	if !strings.Contains(h.logs.String(), `"reason":"ticket 4711"`) || !strings.Contains(h.logs.String(), `"outcome":"applied"`) {
		t.Fatalf("audit: %s", h.logs.String())
	}

	// The old version is stale now; a second hold with the new one changes
	// nothing.
	if code, _ := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "again", ExpectedVersion: v}); code != http.StatusConflict {
		t.Fatalf("old version: %d", code)
	}

	if code, b := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "again", ExpectedVersion: r.Version}); code != http.StatusOK || !strings.Contains(string(b), `"changed":[]`) {
		t.Fatalf("idempotent hold: %d %s", code, b)
	}

	h.mutated("/v1/jobs/Q1/release", Mutation{Reason: "resolved", ExpectedVersion: r.Version}, []int{0})

	if j, _, _ := h.store.Job(context.Background(), "Q1"); len(j.Rcpts[0].Locks) != 0 {
		t.Fatalf("released job: %+v", j.Rcpts)
	}
}

// TestReleaseKeepsOtherLocks: the operator release removes its own lock
// only, never the integrity lock.
func TestReleaseKeepsOtherLocks(t *testing.T) {
	h := newHarness(t)

	if _, err := h.store.HoldRecipients(context.Background(), "Q1", []int{0}, queue.LockIntegrity); err != nil {
		t.Fatal(err)
	}

	j, _, _ := h.store.Job(context.Background(), "Q1")

	if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/release", Mutation{Reason: "r", ExpectedVersion: Version(j)}); code != http.StatusOK || !strings.Contains(string(b), `"changed":[]`) {
		t.Fatalf("release: %d %s", code, b)
	}

	if j, _, _ := h.store.Job(context.Background(), "Q1"); !slices.Equal(j.Rcpts[0].Locks, []string{queue.LockIntegrity}) {
		t.Fatalf("locks: %v", j.Rcpts[0].Locks)
	}
}

// TestReleaseQuarantine (M13.1): the hold of an acceptance is released only by
// its name, with a reason in the audit, and stays in the job's view; a hold
// never sets it.
func TestReleaseQuarantine(t *testing.T) {
	h := newHarness(t)

	if _, err := h.store.HoldRecipients(context.Background(), "Q1", []int{0}, queue.LockQuarantine); err != nil {
		t.Fatal(err)
	}

	j, _, _ := h.store.Job(context.Background(), "Q1")
	v := Version(j)

	r := h.mutated("/v1/jobs/Q1/release", Mutation{Reason: "r", ExpectedVersion: v}, []int{})
	r = h.mutated("/v1/jobs/Q1/release", Mutation{Reason: "checked by hand", ExpectedVersion: r.Version, Lock: "quarantine"}, []int{0})

	if j, _, _ := h.store.Job(context.Background(), "Q1"); len(j.Rcpts[0].Locks) != 0 {
		t.Fatalf("locks: %v", j.Rcpts[0].Locks)
	}

	if !strings.Contains(h.logs.String(), `"lock":"quarantine","reason":"checked by hand"`) {
		t.Errorf("audit: %s", h.logs.String())
	}

	for _, m := range []struct {
		path string
		lock string
	}{{"hold", "quarantine"}, {"release", "integrity"}} {
		if code, b := h.do(300, http.MethodPost, "/v1/jobs/Q1/"+m.path, Mutation{Reason: "r", ExpectedVersion: r.Version, Lock: m.lock}); code != http.StatusBadRequest {
			t.Errorf("%s of %s: %d %s", m.path, m.lock, code, b)
		}
	}

	j.Env.Hold = &queue.AcceptHold{Source: "milter:scan", Reason: "bad"}
	if got := view(j).Hold; got == nil || *got != (Hold{Source: "milter:scan", Reason: "bad"}) {
		t.Errorf("view %+v", got)
	}
}

// TestLocksFull: a recipient at the lock limit refuses another hold.
func TestLocksFull(t *testing.T) {
	h := newHarness(t)

	for i := range queue.MaxLocks {
		if _, err := h.store.HoldRecipients(context.Background(), "Q1", []int{0}, "l"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}

	j, _, _ := h.store.Job(context.Background(), "Q1")

	if code, b := h.do(200, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "r", ExpectedVersion: Version(j), Recipients: []int{0}}); code != http.StatusConflict || errCode(b) != CodeLocksFull {
		t.Fatalf("%d %s", code, b)
	}
}

// TestSocket: over the real socket the server sees the peer's user ID; a
// user without a grant is refused at accept, and the client refuses a
// socket another user serves.
func TestSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "adm") // short: Unix socket paths are bounded
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	path := filepath.Join(dir, Socket)
	self := uint32(os.Getuid())

	l, err := ipc.Listen(ipc.ListenConfig{Path: path, AllowedUIDs: []uint32{self}})
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{Store: &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}, Instance: "mx1", Generation: func() uint64 { return 7 }, Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{self: {PermInspect}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- s.Serve(ctx, l) }()

	c := &Client{Socket: path, Server: self, Timeout: 5 * time.Second}

	checkLocalStatus(t, c, self)

	if _, err := c.Hold(context.Background(), "Q1", Mutation{Reason: "r", ExpectedVersion: "v"}); !isCode(err, CodeForbidden) {
		t.Fatalf("hold without permission: %v", err)
	}

	if _, err := c.Job(context.Background(), "Q9"); !isCode(err, CodeNotFound) {
		t.Fatalf("unknown job: %v", err)
	}

	checkCopyFailures(t, c)

	other := &Client{Socket: path, Server: self + 1, Timeout: 5 * time.Second, Hint: "check core.queue_uid"}
	if _, err := other.Status(context.Background()); err == nil || !errors.Is(err, ipc.ErrServerRefused) || !strings.Contains(err.Error(), "check core.queue_uid") {
		t.Fatalf("socket of another user accepted: %v", err)
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if _, err := net.Dial("unix", path); err == nil {
		t.Fatal("socket still served after stop")
	}
}

// checkCopyFailures pages the three records of fakeStore and filters the
// pending one.
func checkCopyFailures(t *testing.T, c *Client) {
	t.Helper()

	first, err := c.CopyFailures(context.Background(), 0, 2, false)
	if err != nil || len(first.Failures) != 2 || first.Next != 2 || first.Failures[0].QueueID != "Q1" || first.Failures[0].Code != 550 || !first.Failures[0].Escalated {
		t.Fatalf("first page %+v %v", first, err)
	}

	rest, err := c.CopyFailures(context.Background(), first.Next, 2, false)
	if err != nil || len(rest.Failures) != 1 || rest.Failures[0].Sequence != 3 || rest.Next != 0 {
		t.Fatalf("second page %+v %v", rest, err)
	}

	if p, err := c.CopyFailures(context.Background(), 0, 0, true); err != nil || len(p.Failures) != 1 || p.Failures[0].Escalated {
		t.Fatalf("pending %+v %v", p, err)
	}
}

// TestSocketRefusesPeer: a peer whose user ID has no grant is closed
// before any byte is read.
func TestSocketRefusesPeer(t *testing.T) {
	dir, err := os.MkdirTemp("", "adm")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	path := filepath.Join(dir, Socket)
	self := uint32(os.Getuid())

	l, err := ipc.Listen(ipc.ListenConfig{Path: path, AllowedUIDs: []uint32{self + 1}})
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer

	s := &Server{Store: &fakeStore{}, Log: slog.New(slog.NewTextHandler(&logs, nil)), Grants: map[uint32][]string{self + 1: {PermInspect}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- s.Serve(ctx, l) }()

	c := &Client{Socket: path, Server: self, Timeout: 2 * time.Second}
	if _, err := c.Status(context.Background()); err == nil {
		t.Fatal("peer without a grant answered")
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(logs.String(), "admin peer refused") {
		t.Fatalf("refusal not logged: %s", logs.String())
	}
}

func isCode(err error, code string) bool {
	var ae *APIError

	return errors.As(err, &ae) && ae.Code == code
}

// checkLocalStatus checks that a local caller's status names its user ID
// and no principal.
func checkLocalStatus(t *testing.T, c *Client, self uint32) {
	t.Helper()

	st, err := c.Status(context.Background())
	if err != nil || st.UID == nil || *st.UID != self || st.Principal != "" || !slices.Equal(st.Permissions, []string{PermInspect}) || st.Instance != "mx1" {
		t.Fatalf("status: %+v %v", st, err)
	}
}

// TestExplain (M4.5 WP-3): the explanation reads one page of the history,
// is marked inferred, refuses a malformed question and answers not found
// without an ops.explain binding.
func TestExplain(t *testing.T) {
	h := newHarness(t)

	code, b := h.do(100, "GET", "/v1/jobs/Q1/explain?question=why", nil)
	if code != http.StatusOK || !strings.Contains(string(b), `"inferred":true`) {
		t.Fatalf("explain: %d %s", code, b)
	}

	for _, q := range []string{strings.Repeat("x", MaxQuestion+1), "a%0Ab", "a%E2%80%AEb"} {
		if code, b := h.do(100, "GET", "/v1/jobs/Q1/explain?question="+q, nil); code != http.StatusBadRequest {
			t.Errorf("question %q: %d %s", q, code, b)
		}
	}

	none := &Server{Store: h.store, Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{100: {PermInspect}}}
	h.h = none.Handler()

	if code, b := h.do(100, "GET", "/v1/jobs/Q1/explain", nil); code != http.StatusNotFound {
		t.Fatalf("without an explainer: %d %s", code, b)
	}
}
