//go:build unix

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue"
)

// Malformed selections, the audit
// level, the generation, hidden copies, the concurrency bound and a
// drain at stop.

// A null selection or a null item never reads as "every recipient" or as
// index 0: the request is refused and the job stays as it was.
func TestRecipientsMalformed(t *testing.T) {
	h := newHarness(t)
	v := Version(testJob())

	for _, sel := range []string{`null`, `[null]`, `"0"`, `[-1]`, `[1.5]`, `{}`, `[true]`, `["0"]`} {
		body := `{"reason":"r","expected_version":"` + v + `","recipients":` + sel + `}`

		code, b := h.do(300, http.MethodPost, "/v1/jobs/Q1/release", body)
		if code != http.StatusBadRequest || !strings.Contains(string(b), CodeInvalid) {
			t.Errorf("recipients %s: %d %s", sel, code, b)
		}

		code, _ = h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", body)
		if code != http.StatusBadRequest {
			t.Errorf("hold recipients %s: %d", sel, code)
		}
	}

	// A version not in the form inspect shows is refused.
	for _, bad := range []string{"v", strings.Repeat("A", 16), strings.Repeat("0", 17), strings.Repeat("x", 4000)} {
		if code, _ := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "r", ExpectedVersion: bad}); code != http.StatusBadRequest {
			t.Errorf("version %.20q: %d", bad, code)
		}
	}

	// Trailing data after the object is refused too.
	for _, tail := range []string{`]`, ` {}`, `x`} {
		body := `{"reason":"r","expected_version":"` + v + `"}` + tail
		if code, _ := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", body); code != http.StatusBadRequest {
			t.Errorf("hold with trailing %q: %d", tail, code)
		}
	}

	if j, _, _ := h.store.Job(context.Background(), "Q1"); Version(j) != v {
		t.Fatal("a refused selection changed the job")
	}

	// An explicit empty array and an omitted field keep their documented
	// meaning: every open recipient.
	r := h.mutated("/v1/jobs/Q1/hold", Mutation{Reason: "r", ExpectedVersion: v, Recipients: []int{}}, []int{0})
	h.mutated("/v1/jobs/Q1/release", Mutation{Reason: "r", ExpectedVersion: r.Version}, []int{0})
}

// A change between inspect and the mutation makes the version stale in
// the store's own step: nothing is held.
func TestStaleBetweenInspectAndHold(t *testing.T) {
	h := newHarness(t)
	v := Version(testJob())

	if _, err := h.store.HoldRecipients(context.Background(), "Q1", []int{0}, queue.LockIntegrity); err != nil {
		t.Fatal(err)
	}

	code, b := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "r", ExpectedVersion: v})
	if code != http.StatusConflict || !strings.Contains(string(b), CodeStale) {
		t.Fatalf("stale hold: %d %s", code, b)
	}

	if j, _, _ := h.store.Job(context.Background(), "Q1"); slices.Contains(j.Rcpts[0].Locks, Lock) {
		t.Fatal("a stale hold set the operator lock")
	}
}

// The audit record is written even when logging.level is error.
func TestAuditBelowLogLevel(t *testing.T) {
	var logs, audit bytes.Buffer

	st := &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}
	s := &Server{
		Store: st, Instance: "mx1",
		Log:    slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError})),
		Audit:  slog.New(slog.NewJSONHandler(&audit, nil)),
		Grants: map[uint32][]string{300: {PermInspect, PermMutate}},
	}
	h := &harness{t: t, store: st, h: s.Handler(), logs: &logs}

	h.mutated("/v1/jobs/Q1/hold", Mutation{Reason: "ticket 1", ExpectedVersion: Version(testJob())}, []int{0})

	if !strings.Contains(audit.String(), `"msg":"admin audit"`) || !strings.Contains(audit.String(), `"outcome":"applied"`) {
		t.Fatalf("audit record missing: %q", audit.String())
	}

	if logs.Len() != 0 {
		t.Fatalf("diagnostic log written below its level: %q", logs.String())
	}
}

// Status reports the generation the accessor gives now, so it moves with
// each activated reload.
func TestStatusGeneration(t *testing.T) {
	var gen uint64 = 1

	s := &Server{Store: &fakeStore{}, Instance: "mx1", Generation: func() uint64 { return gen }, Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{100: {PermInspect}}}
	h := &harness{t: t, h: s.Handler()}

	for _, want := range []string{"1", "2"} {
		code, b := h.do(100, http.MethodGet, "/v1/status", nil)

		var st Status
		if code != http.StatusOK || json.Unmarshal(b, &st) != nil || st.Generation != want {
			t.Fatalf("status %d %s, want generation %s", code, b, want)
		}

		gen++
	}
}

// An automatic copy is marked hidden in inspect.
func TestInspectHidden(t *testing.T) {
	j := testJob()
	j.Env.Recipients[1].Via = []queue.Via{{Origin: queue.NoOrigin, Address: "archive@example.test", Hidden: true}}

	if v := view(j); v.Recipients[0].Hidden || !v.Recipients[1].Hidden {
		t.Fatalf("hidden flags: %+v", v.Recipients)
	}
}

// Format characters that reorder a line on display are refused in a
// reason.
func TestReasonFormatCharacters(t *testing.T) {
	h := newHarness(t)

	code, _ := h.do(300, http.MethodPost, "/v1/jobs/Q1/hold", Mutation{Reason: "ok \u202etxt.exe", ExpectedVersion: Version(testJob())})
	if code != http.StatusBadRequest {
		t.Fatalf("reason with U+202E: %d", code)
	}
}

// blockStore holds Job until release is closed.
type blockStore struct {
	*fakeStore

	entered chan struct{}
	release chan struct{}
}

func (b *blockStore) Job(ctx context.Context, qid queue.QueueID) (queue.Job, bool, error) {
	b.entered <- struct{}{}

	<-b.release

	return b.fakeStore.Job(ctx, qid)
}

// More than MaxInflight concurrent requests are refused as unavailable
// instead of queueing on the store.
func TestBusy(t *testing.T) {
	st := &blockStore{fakeStore: &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}, entered: make(chan struct{}, MaxInflight), release: make(chan struct{})}
	s := &Server{Store: st, Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{100: {PermInspect}}}
	h := &harness{t: t, h: s.Handler()}

	done := make(chan int, MaxInflight)

	for range MaxInflight {
		go func() {
			code, _ := h.do(100, http.MethodGet, "/v1/jobs/Q1", nil)
			done <- code
		}()
	}

	for range MaxInflight {
		<-st.entered
	}

	if code, b := h.do(100, http.MethodGet, "/v1/jobs/Q1", nil); code != http.StatusServiceUnavailable || !strings.Contains(string(b), CodeUnavailable) {
		t.Fatalf("request beyond the bound: %d %s", code, b)
	}

	close(st.release)

	for range MaxInflight {
		if code := <-done; code != http.StatusOK {
			t.Fatalf("bounded request: %d", code)
		}
	}
}

// Serve returns only after a running request left the store, so the
// role never closes the store under it.
func TestServeDrains(t *testing.T) {
	dir, err := os.MkdirTemp("", "adm")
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

	st := &blockStore{fakeStore: &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	s := &Server{Store: st, Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{self: {PermInspect}}}

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)

	go func() { served <- s.Serve(ctx, l) }()

	got := make(chan error, 1)

	go func() {
		_, err := (&Client{Socket: path, Server: self, Timeout: 10 * time.Second}).Job(context.Background(), "Q1")
		got <- err
	}()

	<-st.entered
	cancel()

	select {
	case err := <-served:
		t.Fatalf("Serve returned with a request in the store: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(st.release)

	if err := <-served; err != nil {
		t.Fatal(err)
	}

	if err := <-got; err != nil {
		t.Fatalf("the drained request failed: %v", err)
	}
}

// TestServeDrainsAfterListenerFailure: when the last listener fails, the
// server closes and joins the running handler before it returns, so the
// store is never closed under it.
func TestServeDrainsAfterListenerFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	st := &blockStore{fakeStore: &fakeStore{jobs: map[string]queue.Job{"Q1": testJob()}}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	s := &Server{Store: st, Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{7: {PermInspect}}}

	served := make(chan error, 1)

	go func() {
		served <- s.serve(t.Context(), l, func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, uidKey{}, uint32(7))
		})
	}()

	// The request's own answer does not matter: the HTTP shutdown closes
	// its connection after five seconds; the handler is joined anyway.
	got := make(chan struct{})

	go func() {
		defer close(got)

		if resp, err := http.Get("http://" + l.Addr().String() + "/v1/jobs/Q1"); err == nil {
			_ = resp.Body.Close()
		}
	}()

	<-st.entered

	_ = l.Close() // the listener fails while the handler is in the store

	// The HTTP shutdown waits up to five seconds for the connection.
	select {
	case err := <-served:
		t.Fatalf("serve returned with a request in the store: %v", err)
	case <-time.After(5500 * time.Millisecond):
	}

	close(st.release)

	if err := <-served; err == nil {
		t.Fatal("a failed listener was not reported")
	}

	<-got

	if !s.closed {
		t.Fatal("the server stays open after its last listener ended")
	}
}
