//go:build unix

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// M4.5 WP-2b: the job listing and the configuration plan and activation.

// The listing pages by queue ID and filters the scanned page by state and
// hold; next is set only when the page was full.
func TestList(t *testing.T) {
	h := newHarness(t)

	for _, q := range []string{"Q2", "Q3"} {
		j := testJob()
		j.QID = q
		h.store.jobs[q] = j
	}

	if _, err := h.store.HoldRecipients(t.Context(), "Q2", []int{0}, Lock); err != nil {
		t.Fatal(err)
	}

	// Released between the store's listing and the read: left out.
	released := testJob()
	released.QID, released.ContentReleased = "Q4", true
	h.store.jobs["Q4"] = released

	for _, c := range []struct {
		query string
		want  []string
		next  string
	}{
		{"", []string{"Q1", "Q2", "Q3"}, ""},
		{"?limit=2", []string{"Q1", "Q2"}, "Q2"},
		{"?limit=2&after=Q2", []string{"Q3"}, "Q4"},
		{"?held=true", []string{"Q2"}, ""},
		{"?held=false&limit=3", []string{"Q1", "Q3"}, "Q3"},
		{"?held=false&limit=4", []string{"Q1", "Q3"}, "Q4"},
		{"?state=delivered", []string{"Q1", "Q2", "Q3"}, ""},
		{"?state=failed", nil, ""},
	} {
		code, b := h.do(100, http.MethodGet, "/v1/jobs"+c.query, nil)

		var l JobList
		if code != http.StatusOK || json.Unmarshal(b, &l) != nil {
			t.Fatalf("%s: %d %s", c.query, code, b)
		}

		var got []string
		for _, j := range l.Jobs {
			got = append(got, j.QueueID)
		}

		if !slices.Equal(got, c.want) || l.Next != c.next {
			t.Errorf("%s: %v next %q, want %v next %q", c.query, got, l.Next, c.want, c.next)
		}
	}
}

// A summary counts recipients per state; invalid parameters are refused.
func TestListSummary(t *testing.T) {
	h := newHarness(t)

	code, b := h.do(100, http.MethodGet, "/v1/jobs?limit=1", nil)

	var l JobList
	if code != http.StatusOK || json.Unmarshal(b, &l) != nil || len(l.Jobs) != 1 {
		t.Fatalf("summary: %d %s", code, b)
	}

	if s := l.Jobs[0]; s.Recipients != 2 || s.States["deferred"] != 1 || s.States["delivered"] != 1 || s.Size != 1234 || s.Held {
		t.Fatalf("summary: %+v", s)
	}

	for _, q := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=a%20b", "?state=held", "?state=bogus", "?held=yes"} {
		if code, _ := h.do(100, http.MethodGet, "/v1/jobs"+q, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}
}

// A job that ends between the listing and its read is left out.
func TestListJobGone(t *testing.T) {
	h := newHarness(t)
	gone := &goneStore{fakeStore: h.store}
	s := &Server{Store: gone, Grants: map[uint32][]string{100: {PermInspect}}, Log: slog.New(slog.DiscardHandler)}
	h.h = s.Handler()

	code, b := h.do(100, http.MethodGet, "/v1/jobs", nil)
	if code != http.StatusOK || !strings.Contains(string(b), `"jobs":[]`) {
		t.Fatalf("listing with a vanished job: %d %s", code, b)
	}
}

type goneStore struct{ *fakeStore }

func (g *goneStore) Job(_ context.Context, _ queue.QueueID) (queue.Job, bool, error) {
	return queue.Job{}, false, nil
}

// A plan that needs a restart is answered as a plan; a candidate that
// does not compile is refused.
func TestConfigCheck(t *testing.T) {
	h := newHarness(t)
	h.cfg.plan = ConfigPlan{Generation: "1", Changed: []string{"core.instances.mx1.queue.retry.max_attempts"}, Restart: []string{"queue.retry"}}
	h.cfg.err = errors.New("changes need a restart of the queue role: queue.retry")

	code, b := h.do(400, http.MethodPost, "/v1/config/check", nil)

	var p ConfigPlan
	if code != http.StatusOK || json.Unmarshal(b, &p) != nil || p.Activated || !slices.Equal(p.Restart, []string{"queue.retry"}) {
		t.Fatalf("check with a restart change: %d %s", code, b)
	}

	h.cfg.plan = ConfigPlan{Generation: "1", Changed: []string{}, Restart: []string{}}
	h.cfg.err = errors.New("config: line 3: mapping expected")

	if code, b := h.do(400, http.MethodPost, "/v1/config/check", nil); code != http.StatusConflict || !strings.Contains(string(b), CodeRefused) {
		t.Fatalf("check of a broken candidate: %d %s", code, b)
	}

	if h.cfg.activated != 0 {
		t.Fatal("a check activated")
	}
}

// Activation needs a reason, is audited with its outcome and reports the
// new generation; a refusal is audited too.
func TestActivate(t *testing.T) {
	h := newHarness(t)

	activateMalformed(t, h)

	if h.cfg.activated != 0 {
		t.Fatal("a malformed request activated")
	}

	code, b := h.do(500, http.MethodPost, "/v1/config/activate", Activation{Reason: "change 17", ExpectedGeneration: "1"})

	var p ConfigPlan
	if code != http.StatusOK || json.Unmarshal(b, &p) != nil || !p.Activated || p.Generation != "2" || h.cfg.activated != 1 {
		t.Fatalf("activate: %d %s", code, b)
	}

	// Planned against generation 1, which is no longer active.
	if code, b := h.do(500, http.MethodPost, "/v1/config/activate", Activation{Reason: "change 17b", ExpectedGeneration: "1"}); code != http.StatusConflict || !strings.Contains(string(b), CodeStale) || h.cfg.activated != 1 {
		t.Fatalf("stale activation: %d %s", code, b)
	}

	h.cfg.err = errors.New("changes need a restart of the queue role: queue.store")

	if code, b := h.do(500, http.MethodPost, "/v1/config/activate", Activation{Reason: "change 18", ExpectedGeneration: "2"}); code != http.StatusConflict || !strings.Contains(string(b), "queue.store") {
		t.Fatalf("refused activation: %d %s", code, b)
	}

	logs := h.logs.String()
	if !strings.Contains(logs, `"reason":"change 17","outcome":"activated"`) || !strings.Contains(logs, `"reason":"change 17b","outcome":"stale_version"`) || !strings.Contains(logs, `"reason":"change 18","outcome":"reload_refused"`) {
		t.Fatalf("activation audit: %s", logs)
	}
}

// activateMalformed posts malformed activation bodies, each refused.
func activateMalformed(t *testing.T, h *harness) {
	t.Helper()

	for _, body := range []string{
		`{}`, `{"reason":"","expected_generation":"1"}`, `{"reason":"x","expected_generation":"1","force":true}`,
		`{"reason":"a\u202eb","expected_generation":"1"}`, `{"reason":"x"}`, `{"reason":"x","expected_generation":"1"}]`,
		`{"reason":"x","expected_generation":"1"} {}`,
	} {
		if code, _ := h.do(500, http.MethodPost, "/v1/config/activate", body); code != http.StatusBadRequest {
			t.Errorf("activate %s: %d, want 400", body, code)
		}
	}
}

// A reloader that did not take the request is unavailable, not a refusal:
// no candidate was judged.
func TestReloaderBusy(t *testing.T) {
	h := newHarness(t)
	h.cfg.err = fmt.Errorf("%w: queue manager stopping", ErrReloaderBusy)

	if code, b := h.do(400, http.MethodPost, "/v1/config/check", nil); code != http.StatusServiceUnavailable || !strings.Contains(string(b), CodeUnavailable) {
		t.Fatalf("busy check: %d %s", code, b)
	}

	if code, b := h.do(500, http.MethodPost, "/v1/config/activate", Activation{Reason: "busy", ExpectedGeneration: "1"}); code != http.StatusServiceUnavailable {
		t.Fatalf("busy activation: %d %s", code, b)
	}

	if !strings.Contains(h.logs.String(), `"reason":"busy","outcome":"unavailable"`) {
		t.Fatalf("busy audit: %s", h.logs.String())
	}
}

// TestHistory (M4.5 WP-2c): the history answers each recorded outcome
// with its evidence ID, oldest first, under the inspect permission.
func TestHistory(t *testing.T) {
	h := newHarness(t)
	at := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	h.store.events = map[string][]queue.Event{"Q1": {
		{Recipient: 0, Attempt: 7, At: at, Route: "mx", State: queue.StateDeferred, Code: 451, Enhanced: "4.7.1", Reason: "peer.deferred"},
		{Recipient: 1, State: queue.StateFailed, Reason: "expired"},
	}}

	code, b := h.do(100, http.MethodGet, "/v1/jobs/Q1/events", nil)
	if code != http.StatusOK {
		t.Fatalf("history: %d %s", code, b)
	}

	var got History
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}

	want := History{QueueID: "Q1", Events: []Event{
		{ID: "A7R0", Recipient: 0, Attempt: 7, At: at, Route: "mx", State: queue.StateDeferred, Code: 451, Enhanced: "4.7.1", Reason: "peer.deferred"},
		{ID: "L1", Recipient: 1, State: queue.StateFailed, Reason: "expired"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("history %+v, want %+v", got, want)
	}

	// A page of one recipient continues at the next one.
	code, b = h.do(100, http.MethodGet, "/v1/jobs/Q1/events?limit=1", nil)
	if err := json.Unmarshal(b, &got); code != http.StatusOK || err != nil || len(got.Events) != 1 || got.Events[0].ID != "A7R0" || got.Next != 1 {
		t.Fatalf("first page: %d %s", code, b)
	}

	for _, q := range []string{"?limit=0", "?limit=101", "?from=-1", "?from=x"} {
		if code, _ := h.do(100, http.MethodGet, "/v1/jobs/Q1/events"+q, nil); code != http.StatusBadRequest {
			t.Errorf("history %s: %d", q, code)
		}
	}

	if code, _ := h.do(300, http.MethodGet, "/v1/jobs/Q1/events", nil); code != http.StatusForbidden {
		t.Fatalf("history without inspect: %d", code)
	}

	if code, _ := h.do(100, http.MethodGet, "/v1/jobs/Q9/events", nil); code != http.StatusNotFound {
		t.Fatalf("history of an unknown job: %d", code)
	}
}
