package filestore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// A journal written before M2.3 holds a job-wide hold record without a
// lock or time; replay converts it to the integrity lock with no remaining
// budget.
func TestLegacyHoldRecord(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("hello\r\n", 2)

	f.s.mu.Lock()
	err := f.s.commit(&record{T: recHold, QID: string(qid)})
	f.s.mu.Unlock()

	if err != nil {
		t.Fatal(err)
	}

	f.reopen()

	j, _ := f.s.Job(qid)
	for i, r := range j.Rcpts {
		if len(r.Locks) != 1 || r.Locks[0] != queue.LockIntegrity || r.Remaining != 0 || !r.PausedAt.Equal(j.Expires) {
			t.Fatalf("recipient %d after a legacy hold: %+v", i, r)
		}
	}

	if !j.Held {
		t.Fatal("job not reported held")
	}
}

// A checkpoint written before M2.3 has no recipient lifetime and may carry
// the job-wide hold flag; loading it fills the lifetime and converts the
// hold.
func TestLegacyCheckpoint(t *testing.T) {
	f := newFixture(t)
	_, free := f.accept("one\r\n", 1)
	_, held := f.accept("two\r\n", 1)

	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(f.dir, checkpoint)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var snap map[string]json.RawMessage
	if err := json.Unmarshal(b, &snap); err != nil {
		t.Fatal(err)
	}

	var st state
	if err := json.Unmarshal(snap["state"], &st); err != nil {
		t.Fatal(err)
	}

	for _, j := range st.Jobs {
		for i := range j.Rcpts {
			j.Rcpts[i].Expires = time.Time{}
		}
	}

	st.Jobs[string(held)].Held = true

	if snap["state"], err = json.Marshal(&st); err != nil {
		t.Fatal(err)
	}

	if b, err = json.Marshal(snap); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	f.open(nil)

	if j, _ := f.s.Job(free); !j.Rcpts[0].Expires.Equal(j.Expires) || j.Held {
		t.Fatalf("legacy recipient: %+v", j.Rcpts[0])
	}

	if j, _ := f.s.Job(held); !j.Held || j.Rcpts[0].Locks[0] != queue.LockIntegrity || j.Rcpts[0].Remaining != 0 {
		t.Fatalf("legacy hold: %+v", j.Rcpts[0])
	}
}

// A failed store answers a job query as unavailable, never as an unknown
// job, so the management API reports 503 and not 404.
func TestFailedJobUnavailable(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("hello\r\n", 1)

	f.s.mu.Lock()
	_ = f.s.fail(errors.New("synthetic failure"))
	f.s.mu.Unlock()

	if _, ok, err := f.s.Contract().Job(context.Background(), qid); ok || !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("job of a failed store: %v %v", ok, err)
	}

	if _, _, err := f.s.Contract().HoldChecked(context.Background(), qid, nil, "operator", false, "v"); !errors.Is(err, queue.ErrFailed) {
		t.Fatalf("checked hold on a failed store: %v", err)
	}
}

// The listing keeps the smallest IDs of a large queue in order without
// sorting the whole queue.
func TestJobsBounded(t *testing.T) {
	f := newFixture(t)

	var all []queue.QueueID

	for range 40 {
		_, qid := f.accept("hello\r\n", 1)
		all = append(all, qid)
	}

	slices.Sort(all)

	for _, c := range []struct {
		after queue.QueueID
		limit int
		want  []queue.QueueID
	}{
		{"", 7, all[:7]}, {all[6], 7, all[7:14]}, {all[35], 10, all[36:]}, {"", 100, all}, {all[39], 5, nil},
	} {
		if got := f.s.Jobs(c.after, c.limit); !slices.Equal(got, c.want) {
			t.Errorf("after %q limit %d: %v, want %v", c.after, c.limit, got, c.want)
		}
	}
}

// A forgotten job takes its events along, also after a restart (M4.5
// WP-2c).
func TestEventsForgotten(t *testing.T) {
	f := newFixture(t)
	_, qid := f.accept("synthetic\r\n", 1)
	f.deliver(qid)

	if ev, err := f.s.Events(qid, 0, 10); err != nil || len(ev) != 1 || ev[0].State != queue.StateDelivered {
		t.Fatalf("events after the delivery: %+v %v", ev, err)
	}

	if _, err := f.s.Reclaim(); err != nil {
		t.Fatal(err)
	}

	f.clk.Advance(48*time.Hour + queue.OrphanGrace)

	if err := f.s.Sweep(); err != nil {
		t.Fatal(err)
	}

	for _, phase := range []string{"after the sweep", "after a restart"} {
		if f.s.st.Jobs[string(qid)] != nil {
			t.Fatalf("%s: job not forgotten", phase)
		}

		if _, ok := f.s.st.Events[string(qid)]; ok {
			t.Fatalf("%s: events kept", phase)
		}

		f.reopen()
	}
}
