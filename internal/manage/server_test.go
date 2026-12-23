//go:build unix

package manage

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/lookup"
)

// TestServeDrainsAfterListenerFailure: when the last listener fails, the
// server closes and joins the running handler before it returns, so the
// store is never closed under it.
func TestServeDrainsAfterListenerFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}, 1), make(chan struct{})
	s := &Server{Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{7: {PermInspect}}}
	s.Add("GET /v1/jobs/{qid}", "inspect", PermInspect, func(w http.ResponseWriter, _ *http.Request, _ Peer) {
		entered <- struct{}{}

		<-release

		Answer(w, http.StatusOK, struct{}{})
	})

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

	<-entered

	_ = l.Close() // the listener fails while the handler is in the store

	// The HTTP shutdown waits up to five seconds for the connection.
	select {
	case err := <-served:
		t.Fatalf("serve returned with a request in the store: %v", err)
	case <-time.After(5500 * time.Millisecond):
	}

	close(release)

	if err := <-served; err == nil {
		t.Fatal("a failed listener was not reported")
	}

	<-got

	if !s.closed {
		t.Fatal("the server stays open after its last listener ended")
	}
}

// TestLimitListener: a remote listener holds at most its bound of open
// connections; the next is accepted once one closes.
func TestLimitListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	l := limit(raw, 1)
	defer func() { _ = l.Close() }()

	for range 2 {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = c.Close() }()
	}

	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)

	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()

	select {
	case <-accepted:
		t.Fatal("a second connection was accepted beyond the bound")
	case <-time.After(200 * time.Millisecond):
	}

	_ = first.Close()

	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the freed slot was not reused")
	}
}

// TestMaps (M16.1): a map of the active generation answers with a hit, a miss or
// that it failed; an unknown name, a missing key and a peer without the right are
// refused.
func TestMaps(t *testing.T) {
	s := &Server{Instance: "mx1", Role: "receive", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{7: {PermInspect}, 8: {PermActivate}}}
	s.AddMaps(func(_ context.Context, name, key string) (MapAnswer, bool) {
		if name != "users" {
			return MapAnswer{}, false
		}

		return map[string]MapAnswer{"a": Answered(lookup.Result{Kind: lookup.Hit, List: []string{"1", "2"}}, false), "b": Answered(lookup.Result{Kind: lookup.Miss}, true),
			"c": Answered(lookup.Result{Kind: lookup.Timeout, Detail: "timeout"}, true), "d": Answered(lookup.Result{Kind: lookup.Hit, Value: []byte("x")}, true)}[key], true
	})

	for _, tc := range []struct {
		uid  uint32
		path string
		code int
		want string
	}{
		{7, "users?key=a", 200, `{"map":"users","key":"a","result":"hit","values":["1","2"],"live":false}`}, {7, "users?key=b", 200, `{"map":"users","key":"b","result":"miss","live":true}`},
		{7, "users?key=c", 200, `{"map":"users","key":"c","result":"failed","live":true,"detail":"timeout"}`}, {7, "users?key=d", 200, `{"map":"users","key":"d","result":"hit","values":["x"],"live":true}`},
		{7, "other?key=a", 404, ""}, {7, "users", 400, ""}, {7, "users?key=%ff", 400, ""}, {8, "users?key=a", 403, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(WithUID(t.Context(), tc.uid), http.MethodGet, "/v1/maps/"+tc.path, nil)
		s.Handler().ServeHTTP(w, r)

		if got := strings.TrimSpace(w.Body.String()); w.Code != tc.code || tc.want != "" && got != tc.want {
			t.Errorf("%s by %d: %d %s", tc.path, tc.uid, w.Code, got)
		}
	}
}
