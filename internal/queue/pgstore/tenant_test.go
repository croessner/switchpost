//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/storetest"
)

// sequence returns a test ID source that yields the same IDs, in the
// same order, for every store it is given to.
func sequence() func() string {
	n := 0

	return func() string {
		n++

		return fmt.Sprintf("%032x", n)
	}
}

// tenantMessage publishes content under acc and leases its only recipient.
func tenantMessage(t *testing.T, s *Store, acc queue.AcceptanceID, content string) (queue.QueueID, queue.Lease) {
	t.Helper()

	ctx := context.Background()

	if _, err := s.Prepare(ctx, acc, storetest.Start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader([]byte(content)))
	if err != nil {
		t.Fatal(err)
	}

	qid, err := s.Publish(ctx, acc, oneRecipient(), n, sum, policy)
	if err != nil {
		t.Fatal(err)
	}

	l, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "r", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	return qid, l
}

func content(t *testing.T, s *Store, token string) string {
	t.Helper()

	rc, _, _, err := s.OpenContent(context.Background(), queue.Token(token))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// TestTenantsReuseIDs (M4.5d, ARCHITECTURE "Independent instances with
// the same local identifier remain separate"): two tenants share one
// database in their own namespaces and reuse the same acceptance ID,
// queue ID and lease token. Each reads only its own content; a report,
// a hold, a deletion and the reclaim of one never touch the other; and a
// crash of one tenant's queue manager with a lease outstanding recovers
// that lease alone.
func TestTenantsReuseIDs(t *testing.T) {
	ctx := context.Background()
	cfgA := baseConfig(t)
	cfgB := cfgA
	cfgB.Namespace = namespace()

	a, b := open(t, cfgA), open(t, cfgB)
	a.newID, b.newID = sequence(), sequence()

	acc := queue.NewAcceptanceID()
	qa, la := tenantMessage(t, a, acc, "synthetic tenant A")
	qb, lb := tenantMessage(t, b, acc, "synthetic tenant B")

	if qa != qb || la.Token != lb.Token {
		t.Fatalf("the IDs were not reused: %s/%s, tokens equal %v", qa, qb, la.Token == lb.Token)
	}

	if got := content(t, a, la.Token); got != "synthetic tenant A" {
		t.Fatalf("tenant A read %q", got)
	}

	if got := content(t, b, lb.Token); got != "synthetic tenant B" {
		t.Fatalf("tenant B read %q", got)
	}

	// A delivers; B holds its recipient by hand.
	if err := a.Report(ctx, queue.Token(la.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeDelivered, Code: 250}}); err != nil {
		t.Fatal(err)
	}

	if _, err := b.HoldRecipients(ctx, qb, nil, "operator"); err != nil {
		t.Fatal(err)
	}

	checkTenantJobs(t, a, b, qa, qb)

	// A reclaims its released content; B's content with the same queue
	// ID stays readable.
	reclaimAll(t, a)

	if got := content(t, b, lb.Token); got != "synthetic tenant B" {
		t.Fatalf("tenant B after A's reclaim: %q", got)
	}

	checkTenantInventories(t, a, b)

	crashTenant(t, cfgB, a, b, qb, lb)
}

// crashTenant ends b's lock session with lease lb outstanding, opens its
// namespace anew and checks that only b sees the lease and that a refuses
// b's token.
func crashTenant(t *testing.T, cfgB Config, a, b *Store, qb queue.QueueID, lb queue.Lease) {
	t.Helper()

	ctx := context.Background()

	// B's queue manager crashes with the lease outstanding: its lock
	// session ends, a new process opens the namespace and sees the lease
	// with its token; A's namespace is untouched.
	execSQL(t, cfgB, "SELECT pg_terminate_backend($1)", b.lock.PgConn().PID())

	var b2 *Store

	eventually(t, func() bool {
		n, err := Open(ctx, cfgB)
		if err != nil {
			return false
		}

		b2 = n

		return true
	})
	t.Cleanup(func() { _ = b2.Close() })

	active, err := b2.Active(ctx)
	if err != nil || len(active) != 1 || active[0].QID != qb {
		t.Fatalf("tenant B after its restart: %+v %v", active, err)
	}

	if aa, err := a.Active(ctx); err != nil || len(aa) != 0 {
		t.Fatalf("tenant A saw B's lease: %+v %v", aa, err)
	}

	if err := a.Report(ctx, queue.Token(lb.Token), []queue.Result{{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550}}); err == nil {
		t.Fatal("tenant A accepted a report with B's token")
	}

	jb, _, err := b2.Job(ctx, qb)
	if err != nil || jb.Rcpts[0].State != queue.StateActive || !jb.Held {
		t.Fatalf("tenant B after A's foreign report: %+v %v", jb, err)
	}
}

func reclaimAll(t *testing.T, s *Store) {
	t.Helper()

	for {
		more, err := s.Reclaim(context.Background())
		if err != nil {
			t.Fatal(err)
		}

		if !more {
			return
		}
	}
}

// checkTenantJobs checks that A delivered and released its content while
// B's job with the same queue ID stays active and held.
func checkTenantJobs(t *testing.T, a, b *Store, qa, qb queue.QueueID) {
	t.Helper()

	ctx := context.Background()

	ja, _, err := a.Job(ctx, qa)
	if err != nil || ja.Rcpts[0].State != queue.StateDelivered || ja.Held || !ja.ContentReleased {
		t.Fatalf("tenant A after its report: %+v %v", ja, err)
	}

	jb, _, err := b.Job(ctx, qb)
	if err != nil || jb.Rcpts[0].State != queue.StateActive || !jb.Held || jb.ContentReleased {
		t.Fatalf("tenant B after A's report: %+v %v", jb, err)
	}
}

// checkTenantInventories checks that each tenant counts its own work.
func checkTenantInventories(t *testing.T, a, b *Store) {
	t.Helper()

	ctx := context.Background()

	ia, err := a.Inventory(ctx, storetest.Start)
	if err != nil || ia.Messages != 0 || ia.HeldMessages != 0 {
		t.Fatalf("tenant A inventory %+v %v", ia, err)
	}

	ib, err := b.Inventory(ctx, storetest.Start)
	if err != nil || ib.Messages != 1 || ib.HeldMessages != 1 || ib.Recipients[queue.StateHeld] != 1 {
		t.Fatalf("tenant B inventory %+v %v", ib, err)
	}
}
