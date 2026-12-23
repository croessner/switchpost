package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

type eventStore struct{ queue.Store }

func (eventStore) Events(_ context.Context, _ queue.QueueID, r, _ int) ([]queue.Event, error) {
	return []queue.Event{{Recipient: r, At: time.Now(), Evidence: strings.Repeat("e", 512)}}, nil
}

// TestHistoryFits (M14): the last attempts of a retry fill what is left of the
// control frame and never more; a lease always reaches its worker.
func TestHistoryFits(t *testing.T) {
	var (
		j queue.Job
		w queuewire.Lease
	)

	for i := range queue.MaxBundle {
		j.Rcpts = append(j.Rcpts, queue.RecipientInfo{Attempts: 2})
		w.Recipients = append(w.Recipients, queuewire.LeaseRecipient{Index: i, Address: fmt.Sprintf("%s%d@x.test", strings.Repeat("a", 900), i)})
	}

	(&Service{cfg: Config{Store: eventStore{}}}).history(t.Context(), j, &w)

	b, err := json.Marshal(w)
	if err != nil || len(b) > ipc.MaxControl {
		t.Errorf("lease of %d octets: %v", len(b), err)
	}

	if w.Recipients[0].Last == "" || w.Recipients[queue.MaxBundle-1].Last != "" {
		t.Errorf("history: first %d, last %d octets", len(w.Recipients[0].Last), len(w.Recipients[queue.MaxBundle-1].Last))
	}
}

// TestSameOverride (M14.3): recipients bound to different route properties never
// share a lease, and the positions kept stay together.
func TestSameOverride(t *testing.T) {
	j := queue.Job{Rcpts: []queue.RecipientInfo{{Override: "a"}, {Override: "b"}, {Override: "a"}, {}}}
	c := queue.Candidate{Rcpts: []int{0, 1, 2, 3}, Addrs: []string{"0", "1", "2", "3"}, Selected: []bool{true, true, false, false}}

	sameOverride(j, &c)

	if fmt.Sprint(c.Rcpts, c.Addrs, c.Selected) != "[0 2] [0 2] [true false]" {
		t.Errorf("%v %v %v", c.Rcpts, c.Addrs, c.Selected)
	}
}
