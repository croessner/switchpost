//go:build pgtest

package pgstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// TestReservedConnections (M15.3): however many messages are being accepted and
// however slowly, a lease finds a connection.
func TestReservedConnections(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Conn.PoolSize, cfg.ReservedDispatch = 3, 1
	s := open(t, cfg)

	qid := publishOne(t, s, "r", 1)
	release, entered := make(chan struct{}), make(chan struct{}, 10)

	s.beforeCommit = func(op string, _ pgx.Tx) {
		if op == "prepare" {
			entered <- struct{}{}

			<-release
		}
	}

	for range 5 {
		go func() { _, _ = s.Prepare(context.Background(), queue.NewAcceptanceID(), s.now().Add(time.Hour)) }()
	}

	<-entered

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	if _, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}}); err != nil && !errors.Is(err, queue.ErrUnavailable) {
		t.Errorf("lease: %v", err)
	} else if ctx.Err() != nil {
		t.Error("the lease waited for accepted mail")
	}

	close(release)

	for size, want := range map[[2]int]int{{8, 0}: 6, {2, 0}: 1, {16, 4}: 12, {2, 1}: 1, {3, 0}: 2} {
		if got := acceptingSlots(size[0], size[1]); got != want {
			t.Errorf("pool of %d with %d reserved: %d", size[0], size[1], got)
		}
	}
}
